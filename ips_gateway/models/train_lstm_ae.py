#!/usr/bin/env python3
"""Train LSTM Autoencoder for CAN traffic anomaly detection.

Usage:
    python train_lstm_ae.py --input logs/normal_traffic.csv \
                            --output models/trained/lstm_ae.onnx

The model learns to reconstruct normal CAN traffic patterns.
High reconstruction error indicates anomalous traffic.
"""
import sys
import os
# Project root (for common/*)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
# ips_gateway dir (for detectors/*) – needed when running inside Docker where /app == ips_gateway/
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import argparse
import logging
from pathlib import Path

import numpy as np
import pandas as pd

try:
    import torch
    import torch.nn as nn
    from torch.utils.data import DataLoader, TensorDataset
except ImportError:
    print("ERROR: PyTorch not installed. Run: pip install torch")
    sys.exit(1)

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s %(levelname)s: %(message)s')
logger = logging.getLogger(__name__)


class LSTMAutoencoder(nn.Module):
    """LSTM-based autoencoder for CAN traffic anomaly detection.

    Architecture:
    - Encoder: LSTM that compresses input sequence
    - Bottleneck: Linear layer for latent representation
    - Decoder: LSTM that reconstructs the sequence
    """

    def __init__(self, input_dim: int = 16, hidden_dim: int = 32,
                 latent_dim: int = 16, num_layers: int = 1):
        super().__init__()

        self.encoder = nn.LSTM(
            input_dim, hidden_dim,
            num_layers=num_layers,
            batch_first=True
        )
        self.compress = nn.Linear(hidden_dim, latent_dim)
        self.decompress = nn.Linear(latent_dim, hidden_dim)
        self.decoder = nn.LSTM(
            hidden_dim, input_dim,
            num_layers=num_layers,
            batch_first=True
        )

    def forward(self, x):
        # x shape: (batch, seq_len, input_dim)
        batch_size = x.size(0)
        seq_len = x.size(1)

        # Encode
        enc_out, (h, c) = self.encoder(x)
        # Use last hidden state
        latent = self.compress(h[-1])

        # Decode
        dec_input = self.decompress(latent).unsqueeze(1).repeat(1, seq_len, 1)
        dec_out, _ = self.decoder(dec_input)

        return dec_out


def prepare_data(csv_path: str, window_size: int = 20) -> np.ndarray:
    """Load CAN CSV and create feature sequences using the same extractor as runtime.

    Mirrors what MLDetector does: every window_size frames, extract per-ID
    features via CANFeatureExtractor and add the vector to a history buffer.
    Once the buffer holds window_size vectors, emit a training sequence.

    Args:
        csv_path: Path to CSV file with timestamp, arbitration_id, data_hex
        window_size: Must match CANConfig.window_size (default 20)

    Returns:
        Array of shape (num_sequences, window_size, FEATURE_DIM)
    """
    import importlib.util
    _fe_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "detectors", "feature_extractor.py"
    )
    _spec = importlib.util.spec_from_file_location("feature_extractor", _fe_path)
    _mod = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_mod)
    CANFeatureExtractor = _mod.CANFeatureExtractor

    logger.info(f"Loading data from {csv_path}")
    df = pd.read_csv(csv_path)

    required_cols = ['timestamp', 'arbitration_id', 'data_hex']
    for col in required_cols:
        if col not in df.columns:
            raise ValueError(f"Missing required column: {col}")

    extractor = CANFeatureExtractor(window_size=window_size)
    feature_history = []  # one vector per inference cycle

    frame_count = 0
    for _, row in df.iterrows():
        try:
            arb_id = (int(row['arbitration_id'], 16)
                      if isinstance(row['arbitration_id'], str)
                      else int(row['arbitration_id']))
            data = bytes.fromhex(str(row['data_hex']))
            timestamp = float(row['timestamp'])
        except Exception as e:
            logger.warning(f"Skipping malformed row: {e}")
            continue

        extractor.add_message(arb_id, data, timestamp)
        frame_count += 1

        # Same trigger as MLDetector.check()
        if frame_count % window_size != 0:
            continue

        features = extractor.extract_features(arb_id)
        if features is None or np.all(features == 0):
            continue
        feature_history.append(features)

    logger.info(f"Extracted {len(feature_history)} feature vectors")

    # Sliding windows over the feature-vector timeline
    sequences = []
    for i in range(len(feature_history) - window_size):
        sequences.append(feature_history[i:i + window_size])

    logger.info(f"Created {len(sequences)} sequences")
    return np.array(sequences, dtype=np.float32)


def train(X_train: np.ndarray, epochs: int = 50,
          batch_size: int = 64, lr: float = 0.001) -> tuple:
    """Train the autoencoder.

    Args:
        X_train: Training data
        epochs: Number of training epochs
        batch_size: Batch size
        lr: Learning rate

    Returns:
        Tuple of (model, mean, std, threshold)
    """
    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    logger.info(f"Training on {device}")

    # Normalize
    mean = X_train.mean(axis=(0, 1))
    std = X_train.std(axis=(0, 1)) + 1e-8
    X_norm = (X_train - mean) / std

    dataset = TensorDataset(torch.FloatTensor(X_norm))
    loader = DataLoader(dataset, batch_size=batch_size, shuffle=True)

    model = LSTMAutoencoder(
        input_dim=X_train.shape[2],
        hidden_dim=32,
        latent_dim=16
    ).to(device)

    optimizer = torch.optim.Adam(model.parameters(), lr=lr)
    criterion = nn.MSELoss()

    # Training loop
    for epoch in range(epochs):
        model.train()
        total_loss = 0
        for (batch,) in loader:
            batch = batch.to(device)
            output = model(batch)
            loss = criterion(output, batch)

            optimizer.zero_grad()
            loss.backward()
            optimizer.step()

            total_loss += loss.item()

        avg_loss = total_loss / len(loader)
        if (epoch + 1) % 10 == 0:
            logger.info(f"Epoch {epoch+1}/{epochs}, Loss: {avg_loss:.6f}")

    # Calculate threshold on training data
    model.eval()
    with torch.no_grad():
        all_data = torch.FloatTensor(X_norm).to(device)
        reconstructed = model(all_data)
        errors = ((all_data - reconstructed) ** 2).mean(dim=(1, 2)).cpu().numpy()

    threshold = float(np.percentile(errors, 95))
    logger.info(f"Anomaly threshold (95th percentile): {threshold:.6f}")

    return model.cpu(), mean, std, threshold


def export_onnx(model: nn.Module, output_path: str,
                input_dim: int = 16, window_size: int = 20):
    """Export trained model to ONNX format.

    Args:
        model: Trained PyTorch model
        output_path: Output ONNX file path
        input_dim: Feature dimension
        window_size: Sequence length
    """
    model.eval()
    dummy_input = torch.randn(1, window_size, input_dim)

    torch.onnx.export(
        model, dummy_input, output_path,
        input_names=['input'],
        output_names=['output'],
        dynamic_axes={
            'input': {0: 'batch'},
            'output': {0: 'batch'}
        },
        opset_version=11
    )
    logger.info(f"Model exported to {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Train LSTM Autoencoder for CAN anomaly detection"
    )
    parser.add_argument(
        "--input", "-i",
        required=True,
        help="Path to CSV file with normal CAN traffic"
    )
    parser.add_argument(
        "--output", "-o",
        default="models/trained/lstm_ae.onnx",
        help="Output path for ONNX model"
    )
    parser.add_argument(
        "--epochs", "-e",
        type=int,
        default=50,
        help="Number of training epochs"
    )
    parser.add_argument(
        "--window", "-w",
        type=int,
        default=20,
        help="Sequence window size"
    )
    parser.add_argument(
        "--batch-size", "-b",
        type=int,
        default=64,
        help="Training batch size"
    )
    args = parser.parse_args()

    # Prepare data
    logger.info("Loading and preparing data...")
    X = prepare_data(args.input, window_size=args.window)
    logger.info(f"Dataset: {X.shape[0]} sequences, "
               f"seq_len={X.shape[1]}, features={X.shape[2]}")

    # Train/validation split (80/20, temporal)
    split = int(len(X) * 0.8)
    X_train = X[:split]
    X_val = X[split:]
    logger.info(f"Train: {len(X_train)}, Validation: {len(X_val)}")

    # Train model
    logger.info("Training LSTM Autoencoder...")
    model, mean, std, threshold = train(
        X_train,
        epochs=args.epochs,
        batch_size=args.batch_size
    )

    # Create output directory
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Export to ONNX
    logger.info("Exporting to ONNX...")
    export_onnx(model, str(output_path), X.shape[2], args.window)

    # Save normalization parameters
    params_path = str(output_path).replace('.onnx', '_params.npz')
    np.savez(params_path, mean=mean, std=std, threshold=threshold)
    logger.info(f"Parameters saved to {params_path}")

    logger.info("Training complete!")


if __name__ == "__main__":
    main()

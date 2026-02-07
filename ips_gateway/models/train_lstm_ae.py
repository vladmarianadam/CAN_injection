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
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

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


def extract_features_from_row(row, feature_dim: int = 16) -> np.ndarray:
    """Extract features from a single CSV row.

    Args:
        row: DataFrame row with arbitration_id, data_hex, timestamp
        feature_dim: Output feature dimension

    Returns:
        Feature vector
    """
    # Parse data
    if isinstance(row['arbitration_id'], str):
        arb_id = int(row['arbitration_id'], 16)
    else:
        arb_id = int(row['arbitration_id'])

    data = bytes.fromhex(row['data_hex'])
    timestamp = float(row['timestamp'])

    # Basic features
    byte_vals = list(data) + [0] * (8 - len(data))  # Pad to 8

    # Entropy
    counts = np.bincount(np.array(byte_vals, dtype=np.int32), minlength=256)
    probs = counts[counts > 0] / len(byte_vals)
    entropy = -np.sum(probs * np.log2(probs + 1e-10))

    features = np.array([
        arb_id / 2047.0,  # Normalized ID
        len(data) / 8.0,   # Normalized DLC
        entropy / 8.0,     # Normalized entropy
        *[b / 255.0 for b in byte_vals],  # 8 normalized bytes
        np.std(byte_vals) / 128.0,  # Normalized std
        np.sum(byte_vals) / 2040.0,  # Normalized sum
        (timestamp % 1.0),  # Sub-second timing
        0.0,  # Placeholder for padding
    ], dtype=np.float32)

    return features[:feature_dim]


def prepare_data(csv_path: str, window_size: int = 20,
                 feature_dim: int = 16) -> np.ndarray:
    """Load CAN CSV and create feature sequences.

    Args:
        csv_path: Path to CSV file
        window_size: Sequence length for LSTM
        feature_dim: Feature vector dimension

    Returns:
        Array of shape (num_sequences, window_size, feature_dim)
    """
    logger.info(f"Loading data from {csv_path}")
    df = pd.read_csv(csv_path)

    # Expected columns: timestamp, arbitration_id, data_hex
    required_cols = ['timestamp', 'arbitration_id', 'data_hex']
    for col in required_cols:
        if col not in df.columns:
            raise ValueError(f"Missing required column: {col}")

    # Extract features for each row
    features_list = []
    for _, row in df.iterrows():
        try:
            features = extract_features_from_row(row, feature_dim)
            features_list.append(features)
        except Exception as e:
            logger.warning(f"Failed to process row: {e}")
            continue

    logger.info(f"Extracted {len(features_list)} feature vectors")

    # Create sliding windows
    sequences = []
    for i in range(len(features_list) - window_size):
        seq = features_list[i:i+window_size]
        sequences.append(seq)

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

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


STD_FLOOR = 1e-2
STD_DEAD_THRESHOLD = 1e-3


def compute_normalization(X: np.ndarray) -> tuple:
    """Compute mean, std, and active-feature mask.

    Features with std below STD_DEAD_THRESHOLD are flagged inactive (will be
    dropped). Surviving features have their std clamped to STD_FLOOR so that
    minor distribution shifts at inference cannot blow up.

    Args:
        X: shape (N, window_size, FEATURE_DIM)

    Returns:
        (mean, std, active) — mean and std are shape (FEATURE_DIM,); active
        is a boolean mask of shape (FEATURE_DIM,).
    """
    mean = X.mean(axis=(0, 1))
    raw_std = X.std(axis=(0, 1))
    active = raw_std >= STD_DEAD_THRESHOLD
    std = np.maximum(raw_std, STD_FLOOR).astype(np.float32)
    logger.info(
        f"Active features: {int(active.sum())}/{len(active)} "
        f"(dropped indices: {np.where(~active)[0].tolist()})"
    )
    return mean.astype(np.float32), std, active


VAL_FPR_GUARDRAIL = 0.10  # abort export if validation FPR exceeds this


def apply_active_mask(X: np.ndarray, active: np.ndarray) -> np.ndarray:
    """Drop inactive feature columns from X.

    Args:
        X: shape (N, window_size, FEATURE_DIM)
        active: boolean mask of shape (FEATURE_DIM,)

    Returns:
        X with shape (N, window_size, active.sum())
    """
    return X[..., active]


def calibrate_threshold(val_errors: np.ndarray) -> tuple:
    """Pick threshold = 99th percentile of validation reconstruction errors.

    Returns:
        (threshold, fpr) where fpr is the fraction of validation errors that
        exceed the threshold.
    """
    threshold = float(np.percentile(val_errors, 99))
    fpr = float(np.mean(val_errors > threshold))
    return threshold, fpr


def reconstruction_errors(model, X: np.ndarray, device) -> np.ndarray:
    """Compute per-sequence MSE between input and reconstruction."""
    model.eval()
    with torch.no_grad():
        t = torch.FloatTensor(X).to(device)
        out = model(t)
        err = ((t - out) ** 2).mean(dim=(1, 2)).cpu().numpy()
    return err


def train(X_train: np.ndarray, X_val: np.ndarray,
          epochs: int = 50, batch_size: int = 64, lr: float = 0.001):
    """Train the autoencoder on already-normalized data.

    Returns:
        (model, val_errors)  — model on CPU, errors per validation sequence
    """
    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    logger.info(f"Training on {device}")

    dataset = TensorDataset(torch.FloatTensor(X_train))
    loader = DataLoader(dataset, batch_size=batch_size, shuffle=True)

    model = LSTMAutoencoder(
        input_dim=X_train.shape[2], hidden_dim=32, latent_dim=16
    ).to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=lr)
    criterion = nn.MSELoss()

    for epoch in range(epochs):
        model.train()
        total_loss = 0.0
        for (batch,) in loader:
            batch = batch.to(device)
            output = model(batch)
            loss = criterion(output, batch)
            optimizer.zero_grad()
            loss.backward()
            optimizer.step()
            total_loss += loss.item()
        avg_loss = total_loss / max(1, len(loader))
        if (epoch + 1) % 10 == 0:
            logger.info(f"Epoch {epoch+1}/{epochs}, Loss: {avg_loss:.6f}")

    val_errors = reconstruction_errors(model, X_val, device)
    return model.cpu(), val_errors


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

    # Temporal split: 80% train / 10% val / 10% test (test is reserved future use)
    n = len(X)
    n_train = int(n * 0.8)
    n_val = int(n * 0.1)
    X_train_raw = X[:n_train]
    X_val_raw = X[n_train:n_train + n_val]
    logger.info(f"Train: {len(X_train_raw)}, Val: {len(X_val_raw)}")

    # Normalize — drop dead features, floor std
    mean, std, active = compute_normalization(X_train_raw)
    X_train_n = (apply_active_mask(X_train_raw, active) - mean[active]) / std[active]
    X_val_n   = (apply_active_mask(X_val_raw,   active) - mean[active]) / std[active]

    logger.info(f"Training LSTM Autoencoder on {X_train_n.shape[2]} features...")
    model, val_errors = train(
        X_train_n, X_val_n,
        epochs=args.epochs, batch_size=args.batch_size,
    )

    threshold, val_fpr = calibrate_threshold(val_errors)
    logger.info(
        f"Validation: mean_err={val_errors.mean():.4f} "
        f"std_err={val_errors.std():.4f} threshold={threshold:.4f} fpr={val_fpr:.4f}"
    )
    if val_fpr > VAL_FPR_GUARDRAIL:
        logger.error(
            f"Refusing to export: validation FPR {val_fpr:.2%} > "
            f"{VAL_FPR_GUARDRAIL:.0%}. Re-train with more or cleaner data."
        )
        sys.exit(2)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    logger.info("Exporting to ONNX...")
    export_onnx(model, str(output_path),
                input_dim=int(active.sum()), window_size=args.window)

    params_path = str(output_path).replace(".onnx", "_params.npz")
    np.savez(params_path,
             mean=mean, std=std, threshold=threshold, active_features=active)
    logger.info(f"Parameters saved to {params_path}")
    logger.info("Training complete!")


if __name__ == "__main__":
    main()

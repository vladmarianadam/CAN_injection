#!/usr/bin/env python3
"""Train Random Forest classifier for CAN traffic classification.

Usage:
    python train_random_forest.py \
        --normal logs/normal_traffic.csv \
        --attack logs/attack_traffic.csv \
        --output models/trained/rf_model.onnx

Supervised learning approach - requires labeled normal and attack data.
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
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import (classification_report, confusion_matrix,
                                  matthews_corrcoef, precision_recall_curve)
except ImportError:
    print("ERROR: scikit-learn not installed. Run: pip install scikit-learn")
    sys.exit(1)

try:
    from skl2onnx import convert_sklearn
    from skl2onnx.common.data_types import FloatTensorType
except ImportError:
    print("ERROR: skl2onnx not installed. Run: pip install skl2onnx")
    sys.exit(1)

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s %(levelname)s: %(message)s')
logger = logging.getLogger(__name__)


def extract_frame_features(row) -> np.ndarray:
    """Extract features from a single CAN frame row.

    Args:
        row: DataFrame row with arbitration_id, data_hex

    Returns:
        Feature vector
    """
    # Parse data
    if isinstance(row['arbitration_id'], str):
        if row['arbitration_id'].startswith('0x'):
            arb_id = int(row['arbitration_id'], 16)
        else:
            arb_id = int(row['arbitration_id'], 16)
    else:
        arb_id = int(row['arbitration_id'])

    data = bytes.fromhex(row['data_hex'])
    byte_vals = list(data) + [0] * (8 - len(data))  # Pad to 8

    # Calculate entropy
    counts = np.bincount(np.array(byte_vals, dtype=np.int32), minlength=256)
    probs = counts[counts > 0] / len(byte_vals)
    entropy = -np.sum(probs * np.log2(probs + 1e-10))

    # Feature vector
    features = np.array([
        arb_id,                    # CAN ID
        len(data),                 # DLC
        entropy,                   # Payload entropy
        *byte_vals,                # 8 byte values
        np.std(byte_vals),         # Payload standard deviation
        np.sum(byte_vals),         # Payload sum
        np.max(byte_vals),         # Max byte value
        np.min(byte_vals),         # Min byte value
    ], dtype=np.float32)

    return features


def load_and_label(csv_path: str, label: int) -> pd.DataFrame:
    """Load CSV and add label column.

    Args:
        csv_path: Path to CSV file
        label: Label to assign (0=normal, 1=attack)

    Returns:
        DataFrame with label column
    """
    df = pd.read_csv(csv_path)
    df['label'] = label
    return df


def train_model(X_train: np.ndarray, y_train: np.ndarray,
                X_test: np.ndarray, y_test: np.ndarray) -> RandomForestClassifier:
    """Train and evaluate Random Forest classifier.

    Args:
        X_train: Training features
        y_train: Training labels
        X_test: Test features
        y_test: Test labels

    Returns:
        Trained RandomForestClassifier
    """
    logger.info("Training Random Forest...")

    rf = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_split=5,
        min_samples_leaf=2,
        n_jobs=-1,
        random_state=42,
        class_weight='balanced'  # Handle class imbalance
    )

    rf.fit(X_train, y_train)

    # Evaluate
    y_pred = rf.predict(X_test)
    y_proba = rf.predict_proba(X_test)[:, 1]

    logger.info("\n" + classification_report(
        y_test, y_pred,
        target_names=['Normal', 'Attack']
    ))

    mcc = matthews_corrcoef(y_test, y_pred)
    logger.info(f"Matthews Correlation Coefficient: {mcc:.4f}")

    # Confusion matrix
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()
    logger.info(f"Confusion Matrix: TN={tn}, FP={fp}, FN={fn}, TP={tp}")

    # Feature importance
    feature_names = ['arb_id', 'dlc', 'entropy'] + \
                   [f'byte_{i}' for i in range(8)] + \
                   ['std', 'sum', 'max', 'min']
    importances = sorted(zip(feature_names, rf.feature_importances_),
                        key=lambda x: -x[1])
    logger.info("Top feature importances:")
    for name, imp in importances[:5]:
        logger.info(f"  {name}: {imp:.4f}")

    return rf


def export_onnx(model: RandomForestClassifier, output_path: str,
                num_features: int):
    """Export trained model to ONNX format.

    Args:
        model: Trained sklearn model
        output_path: Output ONNX file path
        num_features: Number of input features
    """
    initial_type = [('features', FloatTensorType([None, num_features]))]
    onnx_model = convert_sklearn(model, initial_types=initial_type)

    with open(output_path, 'wb') as f:
        f.write(onnx_model.SerializeToString())

    logger.info(f"Model exported to {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Train Random Forest for CAN traffic classification"
    )
    parser.add_argument(
        "--normal", "-n",
        required=True,
        help="Path to CSV with normal traffic"
    )
    parser.add_argument(
        "--attack", "-a",
        required=True,
        help="Path to CSV with attack traffic"
    )
    parser.add_argument(
        "--output", "-o",
        default="models/trained/rf_model.onnx",
        help="Output path for ONNX model"
    )
    parser.add_argument(
        "--test-split",
        type=float,
        default=0.2,
        help="Fraction of data for testing"
    )
    args = parser.parse_args()

    # Load data
    logger.info("Loading data...")
    df_normal = load_and_label(args.normal, 0)
    df_attack = load_and_label(args.attack, 1)

    logger.info(f"Normal samples: {len(df_normal)}")
    logger.info(f"Attack samples: {len(df_attack)}")

    # Combine and shuffle (but keep temporal order within classes)
    df = pd.concat([df_normal, df_attack], ignore_index=True)

    # Extract features
    logger.info("Extracting features...")
    features = []
    labels = []
    for _, row in df.iterrows():
        try:
            feat = extract_frame_features(row)
            features.append(feat)
            labels.append(row['label'])
        except Exception as e:
            logger.warning(f"Failed to process row: {e}")
            continue

    X = np.array(features)
    y = np.array(labels)
    logger.info(f"Total samples: {len(X)}")

    # Temporal split (NOT random - critical for time-series)
    split_idx = int(len(X) * (1 - args.test_split))
    X_train, X_test = X[:split_idx], X[split_idx:]
    y_train, y_test = y[:split_idx], y[split_idx:]

    logger.info(f"Train: {len(X_train)} (attacks: {sum(y_train)})")
    logger.info(f"Test: {len(X_test)} (attacks: {sum(y_test)})")

    # Train model
    rf = train_model(X_train, y_train, X_test, y_test)

    # Create output directory
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Export to ONNX
    logger.info("Exporting to ONNX...")
    export_onnx(rf, str(output_path), X.shape[1])

    # Save feature stats for normalization
    params_path = str(output_path).replace('.onnx', '_params.npz')
    np.savez(
        params_path,
        mean=X_train.mean(axis=0),
        std=X_train.std(axis=0) + 1e-8,
        threshold=0.5  # Classification threshold
    )
    logger.info(f"Parameters saved to {params_path}")

    logger.info("Training complete!")


if __name__ == "__main__":
    main()

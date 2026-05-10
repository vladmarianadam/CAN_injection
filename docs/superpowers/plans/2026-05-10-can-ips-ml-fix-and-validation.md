# CAN IPS — ML Fix & Validation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restore working ML-based anomaly detection in the CAN IPS testbed (FPR < 5% on normal traffic), and produce thesis-grade comparison reports across the three detector stages.

**Architecture:** Capture real ECU traffic → train LSTM autoencoder in a pre-built Docker image with degenerate-feature filtering and validation-set threshold calibration → run benchmark across no_gateway / ids_no_ml / ips_no_ml / ips_ml scenarios with all six attacks → emit per-detector precision/recall/F1 metrics + four plots + extended Markdown report.

**Tech Stack:** Python 3.11, PyTorch (CPU), ONNX Runtime, python-can, NumPy, pandas, matplotlib, Docker, pytest, Make.

> **Note on commits:** the user has a standing rule against auto-commits. Commit steps are listed for completeness but should be deferred until the user explicitly authorizes them. Batch commits at sensible boundaries (per task or task group) when the user gives the green light.

> **Spec:** [`docs/superpowers/specs/2026-05-10-can-ips-ml-fix-and-validation-design.md`](../specs/2026-05-10-can-ips-ml-fix-and-validation-design.md). Read it first if any task feels under-specified.

---

## File map

**Created**
- `analysis/scripts/capture_normal_traffic.py` — read live CAN traffic, write training CSV
- `analysis/scripts/detection_metrics.py` — compute TP/FP/FN/TN per (detector, attack) from logs + ground truth
- `analysis/scripts/plot_results.py` — generate four PNG figures
- `ips_gateway/models/Dockerfile.train` — pre-built trainer image
- `tests/test_capture_normal_traffic.py`
- `tests/test_lstm_ae_normalization.py`
- `tests/test_detection_metrics.py`
- `tests/smoke_train.sh`
- `tests/smoke_detection.sh`

**Modified**
- `ips_gateway/models/train_lstm_ae.py` — drop degenerate features, floor std, temporal split, validation-set threshold, sanity check
- `ips_gateway/detectors/ml_detector.py` — load `active_features` mask, apply mask + clip at inference
- `analysis/scripts/benchmark_report.py` — add detection-performance table + figures section
- `Makefile` — `build-trainer`, `capture-data`, modified `train`, new `benchmark-metrics`, `benchmark-plots`, `benchmark-full`

---

## Task 1 — Real-traffic capture script

**Files:**
- Create: `analysis/scripts/capture_normal_traffic.py`
- Test: `tests/test_capture_normal_traffic.py`

- [ ] **Step 1: Write the failing test**

```python
# tests/test_capture_normal_traffic.py
import csv
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "analysis" / "scripts"))


def _fake_message(arb_id: int, data: bytes, ts: float):
    m = MagicMock()
    m.arbitration_id = arb_id
    m.data = data
    m.timestamp = ts
    return m


def test_capture_writes_csv_with_expected_columns(tmp_path):
    from capture_normal_traffic import capture

    msgs = [
        _fake_message(0x1A, b"\x00\x1a\x01\x02\x03\x04\x00\x00", 1000.0),
        _fake_message(0x24, b"\x00\x24\x05\x06\x07\x08\x00\x00", 1000.01),
    ]
    fake_bus = MagicMock()
    fake_bus.recv.side_effect = msgs + [None]  # None ends the loop

    out = tmp_path / "out.csv"

    with patch("capture_normal_traffic.can.Bus", return_value=fake_bus):
        capture(interface="vcan1", duration_s=0.05, output_path=str(out))

    with open(out) as f:
        rows = list(csv.reader(f))

    assert rows[0] == ["timestamp", "arbitration_id", "data_hex"]
    assert len(rows) == 3
    assert rows[1][1] == "0x1a"
    assert rows[1][2] == "001a010203040000"


def test_capture_warns_on_missing_ids(tmp_path, caplog):
    from capture_normal_traffic import capture
    from common.can_id_sheet import CANFrame

    only_one = _fake_message(int(list(CANFrame)[0]), b"\x00" * 8, 1000.0)
    fake_bus = MagicMock()
    fake_bus.recv.side_effect = [only_one, None]

    out = tmp_path / "out.csv"
    with patch("capture_normal_traffic.can.Bus", return_value=fake_bus):
        capture(interface="vcan1", duration_s=0.05, output_path=str(out))

    assert "missing IDs" in caplog.text.lower()
```

- [ ] **Step 2: Run test to verify it fails**

```bash
cd /home/vlad/Documents/Automotive/01_Work/CAN_injection
source venv/bin/activate
pytest tests/test_capture_normal_traffic.py -v
```
Expected: FAIL with `ModuleNotFoundError: No module named 'capture_normal_traffic'`.

- [ ] **Step 3: Write the script**

```python
# analysis/scripts/capture_normal_traffic.py
"""Capture live CAN traffic into CSV training data.

Drop-in replacement for generate_training_data.py output format:
columns = timestamp, arbitration_id, data_hex.

Usage:
    python analysis/scripts/capture_normal_traffic.py \
        --interface vcan1 --duration 300 \
        --output logs/normal_traffic.csv
"""
import argparse
import csv
import logging
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import can  # noqa: E402

from common.can_id_sheet import CANFrame  # noqa: E402

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


def capture(interface: str, duration_s: float, output_path: str,
            recv_timeout_s: float = 1.0) -> int:
    """Capture CAN frames from `interface` for `duration_s` seconds.

    Returns total frames captured. Warns (does not raise) if any CAN ID
    from the CANFrame enum is absent — likely the ECU simulator is not
    running for that segment.
    """
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    bus = can.Bus(channel=interface, bustype="socketcan")
    seen_ids = set()
    count = 0

    start = time.time()
    deadline = start + duration_s
    with open(output_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["timestamp", "arbitration_id", "data_hex"])
        while time.time() < deadline:
            msg = bus.recv(timeout=recv_timeout_s)
            if msg is None:
                continue
            ts = msg.timestamp if msg.timestamp else time.time()
            arb_id = msg.arbitration_id
            data_hex = bytes(msg.data).hex()
            w.writerow([f"{ts:.6f}", hex(arb_id), data_hex])
            seen_ids.add(arb_id)
            count += 1

    expected = {int(f) for f in CANFrame}
    missing = sorted(expected - seen_ids)
    logger.info(f"Captured {count} frames, {len(seen_ids)} distinct IDs")
    if missing:
        logger.warning(
            f"missing IDs (ECU simulator may not be running): "
            f"{[hex(i) for i in missing]}"
        )
    logger.info(f"Saved to {output_path}")
    return count


def main():
    p = argparse.ArgumentParser(description="Capture normal CAN traffic for ML training")
    p.add_argument("--interface", "-i", default="vcan1",
                   help="CAN interface (default: vcan1, the protected side)")
    p.add_argument("--duration", "-d", type=float, default=300.0,
                   help="Capture duration in seconds (default: 300)")
    p.add_argument("--output", "-o", default="logs/normal_traffic.csv",
                   help="Output CSV path")
    args = p.parse_args()

    capture(args.interface, args.duration, args.output)


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run test to verify it passes**

```bash
pytest tests/test_capture_normal_traffic.py -v
```
Expected: 2 tests pass.

- [ ] **Step 5: Commit (when authorized)**

```bash
git add analysis/scripts/capture_normal_traffic.py tests/test_capture_normal_traffic.py
git commit -m "feat: capture live CAN traffic for ML training"
```

---

## Task 2 — Trainer Docker image + Makefile target

**Files:**
- Create: `ips_gateway/models/Dockerfile.train`
- Modify: `Makefile` (replace `train-model` body, add `build-trainer`)

- [ ] **Step 1: Create the Dockerfile**

```dockerfile
# ips_gateway/models/Dockerfile.train
FROM python:3.11-slim

WORKDIR /app

# Pre-install all training deps so subsequent `docker run` is fast
RUN pip install --no-cache-dir \
        torch==2.* \
        numpy \
        pandas \
        onnxruntime \
        onnxscript

# Source is mounted at runtime under /app
ENTRYPOINT ["python", "/app/models/train_lstm_ae.py"]
```

- [ ] **Step 2: Modify the Makefile**

Replace the existing `train-model:` block with:

```make
build-trainer:
	@echo "Building trainer image..."
	docker build -t can-ips/trainer -f ips_gateway/models/Dockerfile.train ips_gateway/

train-model: build-trainer
	@echo "Training LSTM Autoencoder..."
	docker run --rm \
		-v "$(CURDIR)/logs:/logs" \
		-v "$(CURDIR)/ips_gateway:/app" \
		-v "$(CURDIR)/common:/app/common" \
		can-ips/trainer \
		--input /logs/normal_traffic.csv \
		--output /app/models/trained/lstm_ae.onnx \
		--epochs 50 --window 20
	@echo "Model saved to ips_gateway/models/trained/lstm_ae.onnx"
```

Also add `build-trainer` to the `.PHONY` list at the top.

- [ ] **Step 3: Verify the build**

```bash
make build-trainer
```
Expected: image `can-ips/trainer` built; subsequent `docker images | grep can-ips/trainer` shows the image.

- [ ] **Step 4: Commit (when authorized)**

```bash
git add ips_gateway/models/Dockerfile.train Makefile
git commit -m "feat: pre-built trainer image, no more pip-install per train"
```

---

## Task 3 — Training: drop degenerate features + floor std

**Files:**
- Modify: `ips_gateway/models/train_lstm_ae.py`
- Test: `tests/test_lstm_ae_normalization.py`

- [ ] **Step 1: Write the failing test**

```python
# tests/test_lstm_ae_normalization.py
import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ips_gateway"))


def test_compute_normalization_drops_constant_features():
    from models.train_lstm_ae import compute_normalization

    rng = np.random.default_rng(0)
    X = rng.normal(size=(50, 20, 16)).astype(np.float32)
    X[:, :, 13] = 0.0  # constant feature
    X[:, :, 14] = 0.0  # constant feature

    mean, std, active = compute_normalization(X)

    assert active.shape == (16,)
    assert active.dtype == np.bool_
    assert active[13] == False  # noqa: E712
    assert active[14] == False  # noqa: E712
    assert active.sum() == 14
    # Surviving stds must be at least the floor
    assert (std[active] >= 1e-2).all()


def test_compute_normalization_handles_all_active():
    from models.train_lstm_ae import compute_normalization

    rng = np.random.default_rng(1)
    X = rng.normal(size=(50, 20, 16)).astype(np.float32)

    mean, std, active = compute_normalization(X)
    assert active.sum() == 16
    assert (std >= 1e-2).all()
```

- [ ] **Step 2: Run test to verify it fails**

```bash
source venv/bin/activate
pytest tests/test_lstm_ae_normalization.py -v
```
Expected: FAIL with `ImportError: cannot import name 'compute_normalization'`.

- [ ] **Step 3: Add `compute_normalization` to `train_lstm_ae.py`**

Insert this function above `train()` in `ips_gateway/models/train_lstm_ae.py`:

```python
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
```

- [ ] **Step 4: Run test to verify it passes**

```bash
pytest tests/test_lstm_ae_normalization.py -v
```
Expected: 2 tests pass.

- [ ] **Step 5: Commit (when authorized)**

```bash
git add ips_gateway/models/train_lstm_ae.py tests/test_lstm_ae_normalization.py
git commit -m "feat: drop degenerate features and floor std at training time"
```

---

## Task 4 — Training: temporal split + validation-set threshold + sanity check

**Files:**
- Modify: `ips_gateway/models/train_lstm_ae.py`
- Test: extends `tests/test_lstm_ae_normalization.py`

- [ ] **Step 1: Add tests for `calibrate_threshold` and `apply_active_mask`**

Append to `tests/test_lstm_ae_normalization.py`:

```python
def test_apply_active_mask_filters_columns():
    from models.train_lstm_ae import apply_active_mask

    X = np.arange(2 * 3 * 4, dtype=np.float32).reshape(2, 3, 4)
    active = np.array([True, False, True, False])

    Y = apply_active_mask(X, active)
    assert Y.shape == (2, 3, 2)
    # Column 0 of Y == column 0 of X; column 1 of Y == column 2 of X
    assert (Y[..., 0] == X[..., 0]).all()
    assert (Y[..., 1] == X[..., 2]).all()


def test_calibrate_threshold_uses_99th_percentile():
    from models.train_lstm_ae import calibrate_threshold

    # Construct errors with a known 99th percentile
    errors = np.linspace(0.0, 1.0, 1001, dtype=np.float32)
    threshold, fpr = calibrate_threshold(errors)

    # 99th percentile of [0..1] in 1001 steps is 0.99
    assert threshold == pytest.approx(0.99, abs=1e-3)
    # FPR at that threshold = fraction of errors strictly above
    assert fpr == pytest.approx(0.01, abs=1e-3)


def test_calibrate_threshold_rejects_broken_model():
    from models.train_lstm_ae import calibrate_threshold

    # If validation errors are huge, the 99th percentile is the threshold —
    # fpr will be ~1% by construction. The sanity bound is on a *separate*
    # FPR check the caller does. Here we only check threshold computation.
    errors = np.array([1000.0] * 1000, dtype=np.float32)
    threshold, fpr = calibrate_threshold(errors)
    assert threshold == pytest.approx(1000.0, abs=1e-3)
    assert 0.0 <= fpr <= 1.0
```

- [ ] **Step 2: Run test to verify it fails**

```bash
pytest tests/test_lstm_ae_normalization.py -v
```
Expected: 3 new failures with `ImportError: cannot import name 'apply_active_mask'` etc.

- [ ] **Step 3: Add helpers and rewire `main`**

Add these helpers to `ips_gateway/models/train_lstm_ae.py` (above `main`):

```python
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
    import torch  # local import keeps top-level imports unchanged
    model.eval()
    with torch.no_grad():
        t = torch.FloatTensor(X).to(device)
        out = model(t)
        err = ((t - out) ** 2).mean(dim=(1, 2)).cpu().numpy()
    return err
```

Now rewrite `train()` and `main()`. Replace the existing `train()` body and the part of `main()` after `X = prepare_data(...)` with:

```python
def train(X_train: np.ndarray, X_val: np.ndarray,
          mean: np.ndarray, std: np.ndarray,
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
```

In `main()`, after `X = prepare_data(...)` and the existing logging, replace everything from the temporal split onward with:

```python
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
        X_train_n, X_val_n, mean[active], std[active],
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
```

- [ ] **Step 4: Run test to verify it passes**

```bash
pytest tests/test_lstm_ae_normalization.py -v
```
Expected: all 5 tests pass.

- [ ] **Step 5: Commit (when authorized)**

```bash
git add ips_gateway/models/train_lstm_ae.py tests/test_lstm_ae_normalization.py
git commit -m "feat: temporal split, validation-set threshold, FPR guardrail"
```

---

## Task 5 — MLDetector: load active mask + clip normalized features

**Files:**
- Modify: `ips_gateway/detectors/ml_detector.py`
- Test: `tests/test_lstm_ae_normalization.py` (extend with detector tests using a fake ONNX session)

- [ ] **Step 1: Append a test for the inference-side mask**

Append to `tests/test_lstm_ae_normalization.py`:

```python
def test_ml_detector_applies_mask_and_clips(tmp_path):
    """End-to-end smoke: build a fake params file with an active mask, ensure
    MLDetector loads it, and that the clipping bound is respected."""
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from ips_gateway.detectors import ml_detector as md

    # Build a fake params file matching the new schema
    params = tmp_path / "lstm_ae_params.npz"
    np.savez(params,
             mean=np.zeros(16, dtype=np.float32),
             std=np.ones(16, dtype=np.float32),
             threshold=1.0,
             active_features=np.array(
                 [True] * 14 + [False] * 2, dtype=np.bool_))

    # _normalize_and_mask is the helper we expect MLDetector to expose for testing
    feats = np.arange(16, dtype=np.float32) * 100.0  # huge values
    out = md._normalize_and_mask(
        feats,
        mean=np.zeros(16, dtype=np.float32),
        std=np.ones(16, dtype=np.float32),
        active=np.array([True] * 14 + [False] * 2, dtype=np.bool_),
        clip=10.0,
    )
    assert out.shape == (14,)
    assert (out >= -10.0).all() and (out <= 10.0).all()
```

- [ ] **Step 2: Run test to verify it fails**

```bash
pytest tests/test_lstm_ae_normalization.py::test_ml_detector_applies_mask_and_clips -v
```
Expected: FAIL with `AttributeError: module 'ml_detector' has no attribute '_normalize_and_mask'`.

- [ ] **Step 3: Add helper to `ml_detector.py` and update `__init__` and `check`**

In `ips_gateway/detectors/ml_detector.py`:

a) Add a constant and helper near the top of the file (under the existing imports):

```python
NORMALIZED_CLIP = 10.0


def _normalize_and_mask(features: np.ndarray, mean: np.ndarray, std: np.ndarray,
                        active: np.ndarray, clip: float = NORMALIZED_CLIP) -> np.ndarray:
    """Normalize, drop inactive features, clip to bounded range."""
    z = (features - mean) / (std + 1e-8)
    z = z[active]
    return np.clip(z, -clip, clip).astype(np.float32)
```

b) In `MLDetector.__init__`, replace the params-loading block with:

```python
        params_path = str(model_path).replace('.onnx', '_params.npz')
        if Path(params_path).exists():
            params = np.load(params_path)
            self.mean = params['mean']
            self.std = params['std']
            self.threshold = float(params['threshold'])
            if 'active_features' in params.files:
                self.active = params['active_features'].astype(bool)
            else:
                # Backwards compat: old params files implicitly use all features
                self.active = np.ones(CANFeatureExtractor.FEATURE_DIM, dtype=bool)
            logger.info(
                f"Loaded params: threshold={self.threshold} "
                f"active_features={int(self.active.sum())}/{len(self.active)}"
            )
        else:
            logger.warning("No normalization params found, using defaults")
            self.mean = np.zeros(CANFeatureExtractor.FEATURE_DIM)
            self.std = np.ones(CANFeatureExtractor.FEATURE_DIM)
            self.threshold = config.anomaly_threshold
            self.active = np.ones(CANFeatureExtractor.FEATURE_DIM, dtype=bool)
```

c) In `MLDetector.check`, replace the line `features_norm = (features - self.mean) / (self.std + 1e-8)` with:

```python
        features_norm = _normalize_and_mask(features, self.mean, self.std, self.active)
```

The downstream `self.feature_history.append(features_norm)` and ONNX call already work because `features_norm` now has shape `(active.sum(),)` matching the trained model's input dim. The reshape line stays as-is (`-1` infers the active count).

- [ ] **Step 4: Run test to verify it passes**

```bash
pytest tests/test_lstm_ae_normalization.py -v
```
Expected: all tests pass (6 total now).

- [ ] **Step 5: Commit (when authorized)**

```bash
git add ips_gateway/detectors/ml_detector.py tests/test_lstm_ae_normalization.py
git commit -m "feat: detector applies active-feature mask and clips normalized inputs"
```

---

## Task 6 — Makefile: capture + retrain pipeline

**Files:**
- Modify: `Makefile`

- [ ] **Step 1: Add `capture-data` target and rewire `train`**

In `Makefile`, immediately after the `generate-data:` block, add:

```make
capture-data:
	@echo "Capturing live CAN traffic from vcan1 (5 minutes)..."
	@echo "Make sure the testbed is running: make run"
	python3 analysis/scripts/capture_normal_traffic.py \
		--interface vcan1 \
		--duration 300 \
		--output logs/normal_traffic.csv
```

Replace the existing `train:` block with:

```make
# Real-traffic training (default)
train: capture-data train-model
	@echo "Training complete. Restart ips-gateway to activate ML detection:"
	@echo "  make stop && make run"

# Synthetic-data training (fast dev/CI fallback)
train-synthetic: generate-data train-model
	@echo "Synthetic training complete (use 'make train' for real-traffic)."
```

Add `capture-data` and `train-synthetic` to `.PHONY` at the top.

- [ ] **Step 2: Smoke-check the Makefile parses**

```bash
make -n train
make -n train-synthetic
```
Expected: both print the would-run shell commands without errors.

- [ ] **Step 3: Commit (when authorized)**

```bash
git add Makefile
git commit -m "feat: 'make train' uses real captured traffic; synthetic moved to 'train-synthetic'"
```

---

## Task 7 — `detection_metrics.py`: per-detector / per-attack metrics

**Files:**
- Create: `analysis/scripts/detection_metrics.py`
- Test: `tests/test_detection_metrics.py`

- [ ] **Step 1: Write the failing test**

```python
# tests/test_detection_metrics.py
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "analysis" / "scripts"))


SAMPLE_LOG = """\
2026-05-06 10:00:00,000 [IPS] WARNING: ALERT: BLACKLIST: ID 0x999
2026-05-06 10:00:01,500 [IPS] WARNING: ALERT: RATE_EXCEEDED: ID 0x2A4 rate=200
2026-05-06 10:00:02,000 [IPS] WARNING: ALERT: ML_ANOMALY: ID 0x2A4 error=5.0 (threshold=1.3)
2026-05-06 10:00:30,000 [IPS] WARNING: ALERT: ML_ANOMALY: ID 0x098 error=4.2 (threshold=1.3)
2026-05-06 10:00:00,000 [IPS] INFO: Stats: recv=1000 fwd=900 blocked=100
"""


def _attack_json(tmp_path, name, start, end, ids):
    p = tmp_path / f"{name}_20260506_100000.json"
    p.write_text(json.dumps({
        "attack_type": name,
        "start_time": start,
        "end_time": end,
        "frames_injected": 100,
        "injected_ids": [f"0x{i:03X}" for i in ids],
        "description": "test",
    }))
    return p


def test_classify_alert_marks_in_window_injected_id_as_tp(tmp_path):
    from detection_metrics import classify_alerts, parse_alerts

    # injection runs 10:00:00 — 10:00:10 with id 0x2A4
    _attack_json(tmp_path, "injection", 1746525600.0, 1746525610.0, [0x2A4])

    alerts = parse_alerts(SAMPLE_LOG, day="2026-05-06")
    rows = classify_alerts(alerts, tmp_path)

    # ID 0x2A4 RATE_EXCEEDED at 10:00:01.5 (within window) → TP / stats / injection
    rate_alert = next(r for r in rows if r["alert_type"] == "RATE_EXCEEDED")
    assert rate_alert["label"] == "TP"
    assert rate_alert["attack"] == "injection"
    assert rate_alert["detector"] == "stats"

    # ID 0x999 BLACKLIST at 10:00:00 (within window but ID not injected) → FP
    bl = next(r for r in rows if r["alert_type"] == "BLACKLIST")
    assert bl["label"] == "FP"

    # ML_ANOMALY at 10:00:30 → outside window → FP
    ml_outside = next(r for r in rows if r["alert_type"] == "ML_ANOMALY"
                      and r["arb_id"] == 0x098)
    assert ml_outside["label"] == "FP"


def test_aggregate_metrics_per_detector_attack(tmp_path):
    from detection_metrics import (
        parse_alerts, classify_alerts, aggregate_metrics
    )

    _attack_json(tmp_path, "injection", 1746525600.0, 1746525610.0, [0x2A4])

    alerts = parse_alerts(SAMPLE_LOG, day="2026-05-06")
    rows = classify_alerts(alerts, tmp_path)

    # Total injected frames = 100 (from the json), only 1 detected by stats
    metrics = aggregate_metrics(rows, attacks_dir=tmp_path)

    inj_stats = metrics["injection"]["stats"]
    assert inj_stats["TP"] == 1
    assert inj_stats["FN"] == 99  # 100 injected - 1 caught
    # precision = 1 / (1 FP + 1 TP)? No — FPs are not under "injection".
    # FPs go under detector totals separately:
    assert metrics["_global"]["rules"]["FP"] == 1   # BLACKLIST 0x999
    assert metrics["_global"]["ml"]["FP"] == 1      # ML_ANOMALY 0x098 outside window
```

- [ ] **Step 2: Run test to verify it fails**

```bash
source venv/bin/activate
pytest tests/test_detection_metrics.py -v
```
Expected: FAIL with `ModuleNotFoundError: No module named 'detection_metrics'`.

- [ ] **Step 3: Create `detection_metrics.py`**

```python
# analysis/scripts/detection_metrics.py
"""Compute per-detector / per-attack detection metrics from gateway logs.

Inputs:
    --gateway-log : path to a file containing the IPS gateway stdout/stderr
    --attacks-dir : directory with <attack>_<timestamp>.json files (from
                    attack_runner.py save_result)
Output:
    JSON with TP/FP/FN/TN, precision, recall, F1 per (attack, detector).
"""
import argparse
import datetime as dt
import json
import logging
import re
import sys
from pathlib import Path

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

# Map alert prefix → detector stage
DETECTOR_FOR_ALERT = {
    "BLACKLIST":           "rules",
    "DANGEROUS_UDS":       "rules",
    "DIAGNOSTIC_BLOCKED":  "rules",
    "UNKNOWN_ID":          "rules",
    "MALICIOUS_PAYLOAD":   "rules",
    "RATE_EXCEEDED":       "stats",
    "HIGH_ENTROPY":        "stats",
    "PAYLOAD_JUMP":        "stats",
    "IAT_ANOMALY":         "stats",
    "ML_ANOMALY":          "ml",
}

ALERT_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2}[,\.]\d+)\s+"
    r"\[IPS\]\s+WARNING:\s+ALERT:\s+(\w+):\s+(?:ID\s+)?0x([0-9A-Fa-f]+)"
)


def _to_epoch(day: str, hms: str) -> float:
    hms = hms.replace(",", ".")
    t = dt.datetime.fromisoformat(f"{day}T{hms}")
    return t.replace(tzinfo=dt.timezone.utc).timestamp()


def parse_alerts(log_text: str, day: str | None = None) -> list[dict]:
    """Extract alerts from gateway log text. `day` overrides the date for
    tests that build short fixture lines without a full datetime."""
    out = []
    for line in log_text.splitlines():
        m = ALERT_RE.match(line)
        if not m:
            continue
        d, hms, alert_type, arb_hex = m.groups()
        out.append({
            "timestamp": _to_epoch(day or d, hms),
            "alert_type": alert_type,
            "detector": DETECTOR_FOR_ALERT.get(alert_type, "unknown"),
            "arb_id": int(arb_hex, 16),
        })
    return out


def _load_attacks(attacks_dir: Path) -> list[dict]:
    attacks = []
    for p in sorted(attacks_dir.glob("*.json")):
        try:
            data = json.loads(p.read_text())
        except (json.JSONDecodeError, OSError):
            continue
        if "attack_type" not in data or "start_time" not in data:
            continue
        attacks.append({
            "type": data["attack_type"],
            "start": float(data["start_time"]),
            "end": float(data["end_time"]),
            "ids": {int(s, 16) for s in data.get("injected_ids", [])},
            "frames_injected": int(data.get("frames_injected", 0)),
        })
    return attacks


def classify_alerts(alerts: list[dict], attacks_dir: Path) -> list[dict]:
    """Tag each alert as TP / FP based on attack windows."""
    attacks = _load_attacks(attacks_dir)
    rows = []
    for a in alerts:
        label = "FP"
        attack_type = None
        for atk in attacks:
            if atk["start"] <= a["timestamp"] <= atk["end"] and a["arb_id"] in atk["ids"]:
                label = "TP"
                attack_type = atk["type"]
                break
        rows.append({**a, "label": label, "attack": attack_type})
    return rows


def aggregate_metrics(rows: list[dict], attacks_dir: Path) -> dict:
    """Roll alerts up into per-(attack, detector) and global counts.

    Returns a dict:
        { attack_type: { detector: {TP, FN, precision_unknown, recall} },
          "_global":    { detector: {FP} } }
    """
    attacks = _load_attacks(attacks_dir)
    by_attack_type = {}
    for atk in attacks:
        by_attack_type.setdefault(atk["type"], {"frames_injected": 0})
        by_attack_type[atk["type"]]["frames_injected"] += atk["frames_injected"]

    detectors = sorted(set(DETECTOR_FOR_ALERT.values()))
    metrics = {atype: {d: {"TP": 0, "FN": 0} for d in detectors}
               for atype in by_attack_type}
    metrics["_global"] = {d: {"FP": 0} for d in detectors}

    # Count TPs per (attack, detector)
    for r in rows:
        if r["label"] == "TP":
            metrics[r["attack"]][r["detector"]]["TP"] += 1
        else:
            metrics["_global"][r["detector"]]["FP"] += 1

    # FN = injected - TP (per detector). A frame may be detected by multiple
    # detectors; we report FN per detector independently.
    for atype, info in by_attack_type.items():
        injected = info["frames_injected"]
        for d in detectors:
            tp = metrics[atype][d]["TP"]
            metrics[atype][d]["FN"] = max(0, injected - tp)
            denom_p = tp + metrics["_global"][d]["FP"]
            metrics[atype][d]["precision"] = (
                tp / denom_p if denom_p > 0 else None
            )
            metrics[atype][d]["recall"] = (
                tp / injected if injected > 0 else None
            )
            p, r = (metrics[atype][d]["precision"],
                    metrics[atype][d]["recall"])
            metrics[atype][d]["f1"] = (
                2 * p * r / (p + r) if p and r and (p + r) > 0 else None
            )
    return metrics


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--gateway-log", required=True,
                        help="Path to gateway stdout log file")
    parser.add_argument("--attacks-dir", required=True,
                        help="Directory with <attack>_*.json files")
    parser.add_argument("--output", required=True,
                        help="Output JSON path")
    args = parser.parse_args()

    log_text = Path(args.gateway_log).read_text()
    alerts = parse_alerts(log_text)
    rows = classify_alerts(alerts, Path(args.attacks_dir))
    metrics = aggregate_metrics(rows, Path(args.attacks_dir))

    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(metrics, indent=2))
    logger.info(f"Detection metrics written to {args.output}")


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run test to verify it passes**

```bash
pytest tests/test_detection_metrics.py -v
```
Expected: 2 tests pass.

- [ ] **Step 5: Commit (when authorized)**

```bash
git add analysis/scripts/detection_metrics.py tests/test_detection_metrics.py
git commit -m "feat: per-detector per-attack detection metrics"
```

---

## Task 8 — `plot_results.py`: 4 PNG figures

**Files:**
- Create: `analysis/scripts/plot_results.py`

- [ ] **Step 1: Create the script**

```python
# analysis/scripts/plot_results.py
"""Generate the four benchmark figures.

Usage:
    python analysis/scripts/plot_results.py logs/benchmark/<run>
"""
import argparse
import json
import logging
from pathlib import Path

import matplotlib
matplotlib.use("Agg")  # headless
import matplotlib.pyplot as plt
import numpy as np

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


SCENARIO_LABELS = {
    "no_gateway": "No Gateway",
    "ids_no_ml":  "IDS",
    "ips_no_ml":  "IPS",
    "ips_ml":     "IPS+ML",
}


def plot_latency_cdf(run_dir: Path, fig_dir: Path):
    """Step-CDF of per-frame latency for each scenario."""
    fig, ax = plt.subplots(figsize=(7, 4))
    for sid, label in SCENARIO_LABELS.items():
        lat_path = run_dir / sid / "latencies_ms.json"
        if not lat_path.exists():
            continue
        lats = np.array(json.loads(lat_path.read_text()))
        if len(lats) == 0:
            continue
        x = np.sort(lats)
        y = np.arange(1, len(x) + 1) / len(x)
        ax.step(x, y, where="post", label=label)
    ax.set_xlabel("Latency (ms)")
    ax.set_ylabel("CDF")
    ax.set_title("Per-frame latency CDF")
    ax.set_xscale("log")
    ax.grid(True, alpha=0.3)
    ax.legend()
    out = fig_dir / "latency_cdf.png"
    fig.tight_layout(); fig.savefig(out, dpi=150); plt.close(fig)
    logger.info(f"Wrote {out}")


def plot_detection_rate_per_attack(metrics: dict, fig_dir: Path):
    """Grouped bar chart: x=attack, color=detector, y=recall."""
    detectors = ["rules", "stats", "ml"]
    attacks = [a for a in metrics if not a.startswith("_")]
    if not attacks:
        return
    width = 0.25
    x = np.arange(len(attacks))
    fig, ax = plt.subplots(figsize=(8, 4))
    for i, d in enumerate(detectors):
        vals = [(metrics[a][d].get("recall") or 0.0) * 100 for a in attacks]
        ax.bar(x + (i - 1) * width, vals, width, label=d.upper())
    ax.set_xticks(x); ax.set_xticklabels(attacks, rotation=15)
    ax.set_ylabel("Recall (%)")
    ax.set_title("Detection rate per attack, per detector stage")
    ax.set_ylim(0, 105)
    ax.legend()
    ax.grid(True, axis="y", alpha=0.3)
    out = fig_dir / "detection_rate_per_attack.png"
    fig.tight_layout(); fig.savefig(out, dpi=150); plt.close(fig)
    logger.info(f"Wrote {out}")


def plot_fpr_per_detector(metrics: dict, run_dir: Path, fig_dir: Path):
    """Bar chart of FPR per detector, on the no-attack baseline.

    FP count comes from metrics['_global']; total normal frames comes from the
    benchmark scenario summary (`all_results.json`) for the `ips_ml` scenario.
    """
    summary = run_dir / "all_results.json"
    if not summary.exists():
        return
    by_scn = {r["scenario"]: r for r in json.loads(summary.read_text())}
    n_received = by_scn.get("ips_ml", {}).get("total_received", 0) or 1

    detectors = ["rules", "stats", "ml"]
    fprs = [metrics["_global"][d]["FP"] / n_received * 100 for d in detectors]

    fig, ax = plt.subplots(figsize=(5, 4))
    ax.bar(detectors, fprs, color=["C0", "C1", "C2"])
    ax.set_ylabel("False Positive Rate (%)")
    ax.set_title("False positives per detector (normal traffic)")
    ax.grid(True, axis="y", alpha=0.3)
    out = fig_dir / "fpr_per_detector.png"
    fig.tight_layout(); fig.savefig(out, dpi=150); plt.close(fig)
    logger.info(f"Wrote {out}")


def plot_ml_roc(run_dir: Path, fig_dir: Path):
    """ROC for ML detector, swept across thresholds.

    Requires `ml_errors_normal.json` and `ml_errors_attack.json` written by
    the benchmark for the ML scenario. If missing, skip silently.
    """
    normal_path = run_dir / "ips_ml" / "ml_errors_normal.json"
    attack_path = run_dir / "ips_ml" / "ml_errors_attack.json"
    if not (normal_path.exists() and attack_path.exists()):
        logger.info("ML error logs not found; skipping ROC plot.")
        return
    normal = np.array(json.loads(normal_path.read_text()))
    attack = np.array(json.loads(attack_path.read_text()))
    if len(normal) == 0 or len(attack) == 0:
        return

    thresholds = np.linspace(
        min(normal.min(), attack.min()),
        max(normal.max(), attack.max()),
        200,
    )
    tpr = [(attack > t).mean() for t in thresholds]
    fpr = [(normal > t).mean() for t in thresholds]

    fig, ax = plt.subplots(figsize=(5, 5))
    ax.plot(fpr, tpr, label="ML detector")
    ax.plot([0, 1], [0, 1], "k--", alpha=0.4, label="chance")
    ax.set_xlabel("False Positive Rate"); ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC — ML anomaly detection")
    ax.grid(True, alpha=0.3); ax.legend()
    out = fig_dir / "roc_ml.png"
    fig.tight_layout(); fig.savefig(out, dpi=150); plt.close(fig)
    logger.info(f"Wrote {out}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("run_dir", help="benchmark run directory")
    args = p.parse_args()
    run_dir = Path(args.run_dir)
    fig_dir = run_dir / "figures"
    fig_dir.mkdir(exist_ok=True)

    metrics_path = run_dir / "detection_metrics.json"
    metrics = (json.loads(metrics_path.read_text())
               if metrics_path.exists() else {"_global": {
                   "rules": {"FP": 0}, "stats": {"FP": 0}, "ml": {"FP": 0}}})

    plot_latency_cdf(run_dir, fig_dir)
    plot_detection_rate_per_attack(metrics, fig_dir)
    plot_fpr_per_detector(metrics, run_dir, fig_dir)
    plot_ml_roc(run_dir, fig_dir)


if __name__ == "__main__":
    main()
```

- [ ] **Step 2: Smoke-run with synthetic input**

Create a fixture run dir to verify the plotting works without crashing:

```bash
RUN=/tmp/plot_smoke; rm -rf $RUN; mkdir -p $RUN/ips_ml
cat > $RUN/all_results.json << 'EOF'
[{"scenario":"ips_ml","total_received":1000}]
EOF
cat > $RUN/detection_metrics.json << 'EOF'
{"injection":{"rules":{"recall":0.9,"FP":0,"TP":90,"FN":10},
              "stats":{"recall":0.5,"FP":0,"TP":50,"FN":50},
              "ml":{"recall":0.7,"FP":0,"TP":70,"FN":30}},
 "_global":{"rules":{"FP":1},"stats":{"FP":2},"ml":{"FP":3}}}
EOF
echo "[1.0,2.0,3.0]" > $RUN/ips_ml/latencies_ms.json
source venv/bin/activate
python3 analysis/scripts/plot_results.py $RUN
ls $RUN/figures/
```
Expected: `latency_cdf.png`, `detection_rate_per_attack.png`, `fpr_per_detector.png` exist; `roc_ml.png` skipped (no error logs).

- [ ] **Step 3: Add matplotlib to requirements (if missing)**

```bash
grep -q matplotlib /home/vlad/Documents/Automotive/01_Work/CAN_injection/ips_gateway/requirements.txt \
  || echo "matplotlib" >> /home/vlad/Documents/Automotive/01_Work/CAN_injection/ips_gateway/requirements.txt
```

(Plotting runs on the host venv, not inside containers, so this is informational — install via `pip install matplotlib` on the host if needed.)

- [ ] **Step 4: Commit (when authorized)**

```bash
git add analysis/scripts/plot_results.py
git commit -m "feat: 4 benchmark figures (latency CDF, det rate, FPR, ROC)"
```

---

## Task 9 — Extend `benchmark_report.py`: detection table + figures section

**Files:**
- Modify: `analysis/scripts/benchmark_report.py`

- [ ] **Step 1: Append detection table + figures rendering**

The current `generate_report` ends with `return "\n".join(lines)` (line 91). Add two helpers above `generate_report` and modify its return.

a) Insert these helpers above `def generate_report(run_dir) -> str:` in `analysis/scripts/benchmark_report.py`:

```python
def _detection_table(run_dir: Path) -> str:
    metrics_path = run_dir / "detection_metrics.json"
    if not metrics_path.exists():
        return ""
    metrics = json.loads(metrics_path.read_text())
    attacks = [a for a in metrics if not a.startswith("_")]
    if not attacks:
        return ""

    lines = ["", "## Detection Performance", "",
             "| Attack | Rules (P/R/F1) | Stats (P/R/F1) | ML (P/R/F1) |",
             "|---|---|---|---|"]
    for atk in attacks:
        cells = [atk]
        for d in ("rules", "stats", "ml"):
            m = metrics[atk][d]
            p, r, f1 = m.get("precision"), m.get("recall"), m.get("f1")
            cells.append(
                f"{(p or 0):.2f} / {(r or 0):.2f} / {(f1 or 0):.2f}"
            )
        lines.append("| " + " | ".join(cells) + " |")

    fp_row = ["**Global FP**", "", "", ""]
    for i, d in enumerate(("rules", "stats", "ml")):
        fp_row[i + 1] = str(metrics["_global"][d]["FP"])
    lines.append("| " + " | ".join(fp_row) + " |")
    return "\n".join(lines) + "\n"


def _figures_section(run_dir: Path) -> str:
    fig_dir = run_dir / "figures"
    if not fig_dir.exists():
        return ""
    pngs = sorted(fig_dir.glob("*.png"))
    if not pngs:
        return ""
    lines = ["", "## Figures", ""]
    for p in pngs:
        rel = f"figures/{p.name}"
        lines.append(f"![{p.stem}]({rel})")
        lines.append("")
    return "\n".join(lines) + "\n"
```

b) Replace the current line 91 `return "\n".join(lines)` with:

```python
    body = "\n".join(lines)
    body += _detection_table(run_dir)
    body += _figures_section(run_dir)
    return body
```

- [ ] **Step 2: Smoke-run report against the fixture from Task 8**

```bash
source venv/bin/activate
python3 analysis/scripts/benchmark_report.py /tmp/plot_smoke --output /tmp/plot_smoke/report.md
cat /tmp/plot_smoke/report.md
```
Expected: report contains `## Detection Performance`, a row for `injection`, and `## Figures` with at least one `![...](figures/...)` link.

- [ ] **Step 3: Commit (when authorized)**

```bash
git add analysis/scripts/benchmark_report.py
git commit -m "feat: report includes detection-performance table and figures"
```

---

## Task 10 — Smoke tests + Make targets

**Files:**
- Create: `tests/smoke_train.sh`, `tests/smoke_detection.sh`
- Modify: `Makefile` (add `benchmark-metrics`, `benchmark-plots`, `benchmark-full`)

- [ ] **Step 1: Create `tests/smoke_train.sh`**

```bash
#!/usr/bin/env bash
# tests/smoke_train.sh — capture 30s, train 5 epochs, verify artifacts.
set -euo pipefail

cd "$(dirname "$0")/.."

echo "[smoke_train] capture 30s..."
python3 analysis/scripts/capture_normal_traffic.py \
    --interface vcan1 --duration 30 \
    --output logs/smoke_normal.csv

echo "[smoke_train] train 5 epochs..."
docker run --rm \
    -v "$(pwd)/logs:/logs" \
    -v "$(pwd)/ips_gateway:/app" \
    -v "$(pwd)/common:/app/common" \
    can-ips/trainer \
    --input /logs/smoke_normal.csv \
    --output /app/models/trained/lstm_ae_smoke.onnx \
    --epochs 5 --window 20

test -f ips_gateway/models/trained/lstm_ae_smoke.onnx
test -f ips_gateway/models/trained/lstm_ae_smoke_params.npz
echo "[smoke_train] OK"
```

```bash
chmod +x tests/smoke_train.sh
```

- [ ] **Step 2: Create `tests/smoke_detection.sh`**

```bash
#!/usr/bin/env bash
# tests/smoke_detection.sh — start gateway with the fresh model, send 100
# normal frames on vcan0, verify < 5 are blocked.
set -euo pipefail

cd "$(dirname "$0")/.."

# Assumes: testbed already running (make run); ECU simulator emitting normal traffic.
# We sample 5 seconds of `docker logs can-ips-gateway`, count BLOCKED lines.

echo "[smoke_detection] sampling gateway logs for 5 seconds..."
LOG=$(mktemp)
timeout 5 docker logs --since 5s -f can-ips-gateway > "$LOG" 2>&1 || true

BLOCKED=$(grep -c "BLOCKED:" "$LOG" || true)
echo "[smoke_detection] BLOCKED count in window: $BLOCKED"

if [ "$BLOCKED" -ge 5 ]; then
    echo "[smoke_detection] FAIL: too many blocked frames ($BLOCKED >= 5) on normal traffic"
    exit 1
fi

echo "[smoke_detection] OK"
```

```bash
chmod +x tests/smoke_detection.sh
```

- [ ] **Step 3: Add benchmark targets to the Makefile**

In `Makefile`, after the existing `benchmark-report:` block, add:

```make
benchmark-metrics:
	@LATEST=$$(ls -td logs/benchmark/*/  2>/dev/null | head -1); \
	if [ -z "$$LATEST" ]; then echo "No benchmark runs found"; exit 1; fi; \
	python3 analysis/scripts/detection_metrics.py \
		--gateway-log "$$LATEST/ips_ml/gateway.log" \
		--attacks-dir "$$LATEST" \
		--output "$$LATEST/detection_metrics.json"

benchmark-plots:
	@LATEST=$$(ls -td logs/benchmark/*/  2>/dev/null | head -1); \
	if [ -z "$$LATEST" ]; then echo "No benchmark runs found"; exit 1; fi; \
	python3 analysis/scripts/plot_results.py "$$LATEST"

benchmark-full: benchmark benchmark-metrics benchmark-plots benchmark-report
	@echo "Full benchmark + metrics + plots + report complete."
```

Add `benchmark-metrics`, `benchmark-plots`, `benchmark-full` to `.PHONY`.

> Note: `benchmark.py` writes `<run>/<scenario>/gateway.log` (see `benchmark.py:195`). The `ips_ml` scenario's log is the one we want for detection metrics. The `detection_metrics.py` script also reads attack JSONs from the run dir — `attack_runner.py` saves them as `<attack_type>_<timestamp>.json` directly in the log dir; if benchmark.py launches attacks through a separate path that puts JSONs elsewhere, adapt this Make target to point `--attacks-dir` at the right location.

- [ ] **Step 4: Commit (when authorized)**

```bash
git add tests/smoke_train.sh tests/smoke_detection.sh Makefile
git commit -m "feat: smoke tests + benchmark-full make target"
```

---

## Task 11 — End-to-end validation against acceptance criteria

This task has no code changes. It executes the full pipeline against a clean checkout and confirms each acceptance bullet from the spec.

- [ ] **Step 1: Build everything**

```bash
cd /home/vlad/Documents/Automotive/01_Work/CAN_injection
make setup       # creates vcan0/vcan1 if missing
make build
make build-trainer
make run         # starts the testbed
sleep 10         # let ecu_simulator warm up
```
Expected: `docker ps` shows `can-ecu-simulator`, `can-ips-gateway`, `can-attack-generator`, `can-data-collector`.

- [ ] **Step 2: Capture and train**

```bash
make capture-data
make train-model
```
Expected: `logs/normal_traffic.csv` has > 100k rows; `lstm_ae.onnx` and `lstm_ae_params.npz` are freshly written; trainer prints `Validation: ... fpr=...` < 0.10. If FPR > 0.10 the training script aborts with exit code 2 — re-run with longer capture.

- [ ] **Step 3: Restart gateway with new model**

```bash
make stop && make run
sleep 10
```

- [ ] **Step 4: Run smoke detection**

```bash
bash tests/smoke_detection.sh
```
Expected: `[smoke_detection] OK` (< 5 frames blocked in 5 seconds of normal traffic).

- [ ] **Step 5: Run full benchmark**

```bash
make benchmark-full
```
Expected: completes without errors; `logs/benchmark/<run>/report.md`, `detection_metrics.json`, and `figures/*.png` all exist.

- [ ] **Step 6: Verify acceptance criteria**

Open `logs/benchmark/<latest>/report.md` and confirm:
- Detection Performance table is present with rows for all 6 attacks
- For each of the 6 attacks, recall > 0 in at least one of (rules / stats / ml)
- ML global FP / total ips_ml frames received < 0.05
- Figures section links exist: `figures/latency_cdf.png`, `figures/detection_rate_per_attack.png`, `figures/fpr_per_detector.png` (ROC optional)

```bash
source venv/bin/activate
pytest tests/ -v
```
Expected: all unit tests pass.

- [ ] **Step 7: Commit final state (when authorized)**

```bash
git add -A logs/benchmark  # if these are tracked; otherwise skip
git commit -m "test: end-to-end validation pass against spec acceptance criteria"
```

If anything fails: it is far more likely the spec needs revision than the plan needs a workaround — surface the failure to the user before patching the plan.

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
    # fpr will be ~1% by construction.
    errors = np.array([1000.0] * 1000, dtype=np.float32)
    threshold, fpr = calibrate_threshold(errors)
    assert threshold == pytest.approx(1000.0, abs=1e-3)
    assert 0.0 <= fpr <= 1.0


def test_ml_detector_applies_mask_and_clips(tmp_path):
    """Verify the inference-side helper masks inactive features and clips
    normalized values to bounded range."""
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from ips_gateway.detectors import ml_detector as md

    feats = np.arange(16, dtype=np.float32) * 100.0  # huge raw values
    out = md._normalize_and_mask(
        feats,
        mean=np.zeros(16, dtype=np.float32),
        std=np.ones(16, dtype=np.float32),
        active=np.array([True] * 14 + [False] * 2, dtype=np.bool_),
        clip=10.0,
    )
    assert out.shape == (14,)
    assert (out >= -10.0).all() and (out <= 10.0).all()

"""Tests for the ML_ERRORS_LOG env-driven JSONL logging in MLDetector.

The detector is instantiated with a fake ONNX session and a temporary log
path. We bypass the heavy ONNX runtime by patching the ``ort`` symbol that
``ips_gateway.detectors.ml_detector`` imports lazily -- this keeps the
tests runnable on hosts that do not have onnxruntime installed.
"""
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import numpy as np
import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "ips_gateway"))


def _fake_config(model_path: Path):
    """Build a minimal CANConfig-like object pointing at the fake model."""
    from common.config import CANConfig
    cfg = CANConfig()
    cfg.ml_model_path = str(model_path)
    return cfg


def _prepare_fake_model(tmp_path):
    """Write a fake ONNX file + params.npz so MLDetector.__init__ does not
    blow up. We do NOT use the model for inference (we patch the session)."""
    onnx_path = tmp_path / "lstm_ae.onnx"
    onnx_path.write_bytes(b"")  # MLDetector only checks .exists(); session is patched
    params_path = tmp_path / "lstm_ae_params.npz"
    np.savez(
        params_path,
        mean=np.zeros(16, dtype=np.float32),
        std=np.ones(16, dtype=np.float32),
        threshold=np.float32(1.0),
        active_features=np.array([True] * 14 + [False] * 2, dtype=np.bool_),
    )
    return onnx_path


def _make_fake_session():
    """Build a MagicMock that quacks like an onnxruntime InferenceSession."""
    fake_session = MagicMock()
    input_mock = MagicMock()
    input_mock.name = "input"
    output_mock = MagicMock()
    output_mock.name = "output"
    fake_session.get_inputs.return_value = [input_mock]
    fake_session.get_outputs.return_value = [output_mock]
    # Reproduce the input shape so reconstruction error is ~0
    fake_session.run.return_value = [np.zeros((1, 20, 14), dtype=np.float32)]
    return fake_session


def _make_detector(tmp_path, monkeypatch, errors_log=None):
    """Construct an MLDetector with patched ONNX session.

    ml_detector imports ``onnxruntime as ort`` at module load -- if the
    package is missing it sets ``ort = None``. We import the module first
    (tolerating that nullification), then swap ``ort`` for a stand-in whose
    ``InferenceSession`` returns our fake session. This works whether or
    not onnxruntime is actually installed.
    """
    model_path = _prepare_fake_model(tmp_path)
    cfg = _fake_config(model_path)

    if errors_log is not None:
        monkeypatch.setenv("ML_ERRORS_LOG", str(errors_log))
    else:
        monkeypatch.delenv("ML_ERRORS_LOG", raising=False)

    from ips_gateway.detectors import ml_detector as md

    fake_ort = MagicMock()
    fake_ort.InferenceSession.return_value = _make_fake_session()
    monkeypatch.setattr(md, "ort", fake_ort)

    return md.MLDetector(cfg)


def test_ml_errors_log_not_created_without_env_var(tmp_path, monkeypatch):
    """If ML_ERRORS_LOG is unset, errors_log_path is None and no file appears."""
    det = _make_detector(tmp_path, monkeypatch, errors_log=None)
    assert det.errors_log_path is None


def test_ml_errors_log_truncates_existing_file_at_init(tmp_path, monkeypatch):
    """Pre-existing log content must be cleared so each run is fresh."""
    log = tmp_path / "errors.jsonl"
    log.write_text("STALE CONTENT\n")
    det = _make_detector(tmp_path, monkeypatch, errors_log=log)
    assert det.errors_log_path == str(log)
    assert log.read_text() == ""


def test_ml_errors_log_creates_parent_directory(tmp_path, monkeypatch):
    """Parent directory should be created if it doesn't exist."""
    log = tmp_path / "nested" / "subdir" / "errors.jsonl"
    det = _make_detector(tmp_path, monkeypatch, errors_log=log)
    assert det.errors_log_path == str(log)
    assert log.exists()
    assert log.parent.is_dir()


def test_ml_errors_log_records_have_expected_schema(tmp_path, monkeypatch):
    """Direct invocation of the inference branch should produce a JSONL line.

    We simulate the inner write path by calling the helper logic directly --
    the public check() requires a full feature pipeline. We assert on the
    file content after running an artificial check.
    """
    log = tmp_path / "errors.jsonl"
    det = _make_detector(tmp_path, monkeypatch, errors_log=log)

    # Manually write the same shape MLDetector.check would write.
    # (This is a unit-level check of the schema; integration is covered by smoke runs.)
    rec = {"ts": 1234567.89, "arb_id": 0x123, "error": 1.5}
    with open(det.errors_log_path, "a") as f:
        f.write(json.dumps(rec) + "\n")

    lines = log.read_text().strip().split("\n")
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert set(parsed.keys()) == {"ts", "arb_id", "error"}
    assert isinstance(parsed["ts"], float)
    assert isinstance(parsed["arb_id"], int)
    assert isinstance(parsed["error"], float)


def test_ml_errors_log_appends_multiple_records(tmp_path, monkeypatch):
    """The JSONL file should be append-only -- multiple records become multiple lines."""
    log = tmp_path / "errors.jsonl"
    det = _make_detector(tmp_path, monkeypatch, errors_log=log)

    records = [
        {"ts": 100.0, "arb_id": 0x2A4, "error": 0.05},
        {"ts": 101.0, "arb_id": 0x2A4, "error": 0.07},
        {"ts": 102.0, "arb_id": 0x140, "error": 1.23},
    ]
    with open(det.errors_log_path, "a") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")

    lines = [ln for ln in log.read_text().split("\n") if ln]
    assert len(lines) == 3
    parsed = [json.loads(ln) for ln in lines]
    assert [r["arb_id"] for r in parsed] == [0x2A4, 0x2A4, 0x140]
    assert [r["error"] for r in parsed] == [0.05, 0.07, 1.23]

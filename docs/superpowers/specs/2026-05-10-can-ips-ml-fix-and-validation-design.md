# CAN IPS — ML Training Fix, Detection Fix & Reporting

**Date:** 2026-05-10
**Branch:** R4_SAS
**Scope:** Sub-project A only (system fix + reports). Sub-project B (literature review, methodology validation, thesis structure) is deferred to a separate spec.

## Problem statement

Two blocking bugs prevent the ML stage of the CAN IPS testbed from being usable, and the reporting layer is missing the detection-quality metrics needed for a thesis evaluation chapter.

1. **Training pipeline broken.** `make train-model` runs `pip install torch numpy pandas onnxruntime onnxscript` inside a fresh `python:3.11-slim` container at every invocation. PyPI read-timeouts cause the build to fail (`ReadTimeoutError: HTTPSConnectionPool(host='files.pythonhosted.org', port=443): Read timed out`). The ONNX model is therefore stale and not reproducible.

2. **ML detection produces massive false positives on normal traffic.** Reconstruction errors of 600–750 against a threshold of 1.34 — every legitimate frame is flagged as anomaly and blocked. Inspection of `lstm_ae_params.npz` shows two structural issues:
   - Features 13, 14 (mean of payload bytes 6 and 7) have `std ≈ 1e-8`. Both the synthetic training generator and the real `ecu_simulator` always emit `0x00` for those bytes, but the saved std floor is too small — any drift is divided by ~1e-8 and explodes.
   - Features 8, 9 (means of payload bytes 1 and 2) have `std = 0.71` and `0.60`. Tight stds further amplify modest distribution shift between the synthetic CSV and runtime traffic.
   - Threshold is the 95th percentile of training reconstruction errors, fitted on the same data the model overfits — does not generalize to unseen normal traffic.

3. **Reporting gap.** `benchmark.py` + `benchmark_report.py` produce a Markdown table with throughput, forward rate, latency, and CPU per scenario (no_gateway / ids_no_ml / ips_no_ml / ips_ml). It lacks per-detector detection metrics (TP/FP/FN/TN, precision, recall, F1), per-attack breakdown, and any plots — all of which are needed for a Results chapter in the thesis.

## Goals

- ML training runs reliably and reproducibly end-to-end via `make train`.
- ML detector achieves false positive rate (FPR) < 5% on normal traffic, while still detecting all six attack types via at least one of the three detector stages (rules / stats / ML).
- Benchmark output includes a comparison table (rules vs stats vs ML), per-attack precision/recall/F1, and four plots (latency CDF, detection rate per attack, FPR per detector, ML ROC curve).
- All output for one benchmark run lives under a single `logs/benchmark/<timestamp>/` directory — self-contained for thesis appendix.

## Non-goals

- Literature review, methodology validation against published papers, state-of-the-art write-up, thesis structure draft. Tracked separately as sub-project B.
- ML precision/recall > 0.9 (ambitious target). The realistic target is "FPR < 5% and ML adds measurable detection value over stages 1+2"; honest reporting of whatever ML adds is acceptable for the thesis.
- Refactoring rules-based or statistical detectors. They are assumed correct; verified during evaluation.
- GPU training. CPU inside Docker is sufficient for this dataset size.
- Production hardening (CI, model registry, A/B deployment). Out of scope.

## Architecture

Four pieces, in execution order:

```
                  ┌─────────────────────────┐
                  │ ECU simulator (vcan0)   │
                  └────────────┬────────────┘
                               │ (live CAN frames)
                               ▼
   1. capture_normal_traffic.py ──► logs/normal_traffic.csv
                               │
                               ▼
   2. Dockerfile.train + train_lstm_ae.py
            └─► lstm_ae.onnx + lstm_ae_params.npz
                  (active_features list, floored std,
                   threshold from validation set)
                               │
                               ▼
   3. ml_detector.py (with active_features filter + clip)
                               │
                               ▼
   4. benchmark_full ──► detection_metrics.json
                       └─► plot_results.py ──► figures/*.png
                       └─► benchmark_report.py ──► report.md
```

The synthetic generator (`generate_training_data.py`) is kept as a fallback for fast dev/CI runs; real-traffic capture becomes the default for any model used in evaluation.

## Component design

### 1. Real-traffic capture (`analysis/scripts/capture_normal_traffic.py`)

- New script. Listens on a CAN interface using `python-can` and writes CSV in the existing format (`timestamp, arbitration_id, data_hex`) so it is a drop-in replacement for the synthetic generator's output.
- Args: `--duration` (default 300s), `--interface` (default `vcan1` — the protected side, matches what the IPS sees post-gateway), `--output` (default `logs/normal_traffic.csv`).
- Validation: at the end, count frames per CAN ID; warn (non-fatal) if any ID from the `CANFrame` enum is missing — that signals the ECU simulator is not running for that segment.
- Make target: `capture-data`. Wired into `train` so `make train` runs `capture-data` then `train-model`.

### 2. Training pipeline (`ips_gateway/models/Dockerfile.train` + Makefile)

- New Dockerfile pre-installs `torch`, `numpy`, `pandas`, `onnxruntime`, `onnxscript` so the image is built once and reused on every train.
- New Make target `build-trainer`. The existing `train-model` target depends on it, runs the trainer image, mounts `logs/`, `ips_gateway/`, `common/`.
- Existing `generate-data` target stays, used only when explicitly invoked or when no testbed is running.

### 3. ML training & detector fixes

In `ips_gateway/models/train_lstm_ae.py`:

- After computing `mean` and `std` on training sequences, identify features with `std < 1e-3` and build an `active_features` boolean mask.
- Apply `std = np.maximum(std, 1e-2)` for the remaining features (defense in depth — even surviving features won't have absurdly small floors).
- Filter `X_train` and `X_val` to active features only; `input_dim` becomes `active_features.sum()` (likely 14).
- Split data 80/10/10 (train/val/test) temporally (chronological — no leakage from future to past).
- After training, evaluate reconstruction error on the validation set. Threshold = `percentile_99(val_errors)` (not 95th on training).
- Sanity check: if the chosen threshold yields FPR > 10% on the validation set, abort the export with a clear error message ("model is broken — refusing to export"). This is loud failure rather than silent bad model.
- Save `mean`, `std`, `threshold`, `active_features` to `lstm_ae_params.npz`.
- Log validation FPR, mean and std of validation errors at INFO level — easy to grep when comparing runs.

In `ips_gateway/detectors/ml_detector.py`:

- On load, read `active_features` from the npz and apply the same mask to features extracted at runtime (reduces feature dim to match the model).
- After normalization `(features - mean) / std`, apply `np.clip(features_norm, -10.0, 10.0)`. Out-of-distribution legitimate frames cannot push the autoencoder into pathological reconstruction errors. Real attacks still fall outside the trained-normal manifold and trigger detections.

### 4. Evaluation & reporting

New `analysis/scripts/detection_metrics.py`:

- Inputs: gateway log path + attack ground truth (start/stop timestamps + injected IDs per attack, available from `attack_runner.py`'s output).
- Build per-frame label: a frame in `[attack_start, attack_stop]` with an injected ID is malicious; everything else is normal.
- Per detector stage (rules / stats / ml) and per attack: TP, FP, FN, TN, precision, recall, F1, FPR, TPR.
- Output: `detection_metrics.json` next to `all_results.json`.

New `analysis/scripts/plot_results.py`:

- Reads `all_results.json` + `detection_metrics.json` from a benchmark run dir.
- Generates four PNGs into `<run>/figures/`:
  1. `latency_cdf.png` — CDF of per-frame latency for each scenario; matplotlib step-CDF.
  2. `detection_rate_per_attack.png` — grouped bar chart, x=attack, color=detector stage, y=recall.
  3. `fpr_per_detector.png` — bar chart of FPR on normal traffic for each detector.
  4. `roc_ml.png` — ROC curve for the ML detector by sweeping threshold over `[0, max(val_errors)]`.

`analysis/scripts/benchmark_report.py` extended:

- Existing scenario table stays.
- New "Detection Performance" table: rows = attacks, cols = (Rules / Stats / ML), cells = `Precision/Recall (F1)`.
- New "Figures" section with relative-path Markdown links to the four PNGs.

New Make targets:

```make
benchmark-metrics  # detection_metrics.py against latest run
benchmark-plots    # plot_results.py against latest run
benchmark-full     # benchmark + metrics + plots + report
```

## Data shapes & invariants

- Feature dim is no longer hard-coded `16`. Both training and detector read `active_features.shape[0]` from the npz. The ONNX model's static `input_dim` axis matches the count of active features at export time.
- Normalized features at runtime are always within `[-10, 10]` per dimension.
- Threshold in npz is computed from validation, never from training data.

## Testing strategy

Unit tests (pytest):

- `tests/test_detection_metrics.py` — synthetic gateway log + manual ground truth; verify TP/FP/FN/TN math, edge cases (no alerts, all alerts FP, perfect recall, perfect precision).
- `tests/test_capture_normal_traffic.py` — virtual CAN bus mock, verify CSV format and frame-count integrity.
- `tests/test_lstm_ae_normalization.py` — feed a synthetic dataset with two constant features, verify they are dropped from `active_features`, that the npz round-trips correctly, that `MLDetector` applies the mask at inference.

Smoke tests (shell):

- `tests/smoke_train.sh` — capture 30s, train 5 epochs, assert ONNX + npz exist with expected shapes. ~3 min total.
- `tests/smoke_detection.sh` — start gateway with the new model, send 100 normal frames on vcan0, assert < 5 are blocked (FPR sanity).

Existing tests (`test_log_parser`, `test_latency_analyzer`, `test_benchmark_report`) must keep passing.

## Acceptance criteria

- [ ] `make benchmark-full` runs end-to-end without errors on a clean checkout.
- [ ] FPR of ML detector on normal traffic < 5%.
- [ ] Each of the six attacks (injection, dos, fuzzing, replay, diagnostic, masquerade) is detected by at least one stage with recall > 0.
- [ ] All four PNG figures are generated and referenced from `report.md`.
- [ ] `report.md` includes both the existing scenario table and the new detection-performance table.
- [ ] All unit + smoke tests pass.
- [ ] Honest write-up if ML stage adds little over stages 1+2 — a measurable but small delta is acceptable; broken false-positive cascade is not.

## Risks & mitigations

- **Captured traffic is too short / not diverse enough** → low-frequency CAN IDs (e.g., `BatteryWarning` at 0.5s interval) get only ~600 frames in 300s. Mitigation: default duration = 300s, validation script flags missing IDs, can be raised to 600s if needed.
- **Active-features filter changes input_dim → ONNX model needs re-export every time**. Acceptable: re-export is part of `train-model` already.
- **Even after the fix, ML may add little marginal value over stages 1+2.** That is the realistic outcome and an honest finding — see goals.
- **Capture script blocks if vcan1 is silent** → validation step catches missing IDs; a separate `--timeout` arg ensures the script does not hang indefinitely.

## Out of scope (for sub-project B, separate spec)

- Literature search for similar CAN-IDS ML approaches.
- Methodology validation against published papers.
- State-of-the-art summary document.
- Thesis structure draft and inventory of existing material.

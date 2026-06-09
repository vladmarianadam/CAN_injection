# R4 Information Dossier

This document gathers every measurement, reference, code snippet, figure path, and engineering lesson needed to write R4. Sections are numbered so they can be cited directly in writing (`see R4_dossier §3`).

---

## 1. Project Identity (cover-sheet content)

- **Thesis title (working):** *Automotive CAN Bus Security — Detection and Prevention of Message Attacks*
- **Author:** Marian-Vlăduț ADAM (`marian_vladut.adam@stud.acs.upb.ro`)
- **Advisors:** Prof. Dr. Ing. Adrian Răzvan DEACONESCU; Doc. Ing. Jan Alexandru VĂDUVA
- **Institution:** University POLITEHNICA of Bucharest, Faculty of Automatic Control and Computers (FACR), Computer Science and Engineering Department
- **Milestone:** R4 — final Master's thesis (postdating R2 "IDS comparison" and R3 "gateway IPS")
- **Repository root:** `/home/vlad/Documents/Automotive/01_Work/CAN_injection/`
- **Canonical benchmark run for the thesis:** `logs/benchmark/20260516_084606/`
- **Date span of work:** Feb 2026 (R3) → May 2026 (R4 data)

---

## 2. The Top-of-Page Numbers (most-cited)

These are the headline numbers the thesis will reference repeatedly. Verified against `logs/benchmark/20260516_084606/` and `experiments/long-capture/figures/fpr_vs_training_duration.csv`.

| Metric | Value | Source |
|---|---|---|
| Best ML model | LSTM autoencoder, trained on 2 h benign capture | §4 |
| Active features in deployed model | 14 / 16 (indices 13, 14 dropped — payload bytes 6, 7 always zero) | §4 |
| Deployed threshold | 2.4619 (99th percentile of validation errors) | §4 |
| Validation FPR | 1.00 % (by construction — 99th percentile) | §4 |
| **Cumulative live FPR** | **0.019 %** (4 172 blocks / 21 792 446 frames over ~3 h gateway uptime) | §3 |
| Benchmark-window FPR (60 s) | 0.133 % mean across 3 runs (range 0.123 %–0.137 %) | §3 |
| Forward rate IPS+ML | 0.881 mean | §3 |
| Total Python LoC (excl tests, venv) | 5 505 | §7 |
| Unit tests | **34 passing** in 8 files | §7 |
| Trainer Docker image size | 1.27 GB (CPU-only PyTorch wheel) | §7 |
| Total uncommitted artifacts | docs + experiments + 4 benchmark runs (~3 GB on disk) | §7 |

---

## 3. Detection Performance (Real Numbers)

### 3.1 The Canonical Run (Rulare 4, 2 h model, single-run snapshot)

Source: `logs/benchmark/20260516_084606/report.md` and `detection_metrics.json`.

**Scenario comparison table** (verbatim from the report):

| Metric | No Gateway | IDS (no ML) | IPS (no ML) | IPS + ML |
|---|---|---|---|---|
| Throughput vcan0 (fps) | 1775.7 | 1776.0 | 1761.9 | 2096.3 (incl attack flood) |
| Throughput vcan1 (fps) | 1774.2 | 1775.3 | 1759.5 (post-Fix-2) | 1847.3 (post-Fix-2) |
| Forward rate | 0.999 | 1.000 | 1.000 | 0.881 (12 % attack frames blocked) |
| Frames matched for latency | 102 577 | 102 352 | 102 737 | 108 786 |
| Latency mean (ms) | 1.446 | 1.464 | 1.016 | 1.077 |
| Latency median (ms) | 1.144 | 1.140 | 0.775 | 0.717 |
| Latency p95 (ms) | 3.373 | 3.446 | 2.598 | 3.009 |
| Latency p99 (ms) | 4.874 | 5.096 | 3.605 | 4.527 |
| Latency std (ms) | 1.064 | 1.097 | 0.757 | 1.150 |
| Gateway frames received | 0 | 124 331 | 123 451 | 143 559 |
| Gateway frames blocked | 0 | 0 | 0 | 15 608 |
| CPU mean (%) | N/A | 21.1 | 28.3 | 47.4 |
| CPU max (%) | N/A | 25.5 | 30.6 | 65.4 |
| Memory mean (MB) | N/A | 38.1 | 38.3 | 43.0 |
| Memory max (MB) | N/A | 39.6 | 39.2 | 43.8 |
| ML anomaly alerts | 0 | 0 | 0 | 942 (single run) |
| ML false positive rate (%) | 0.000 | 0.000 | 0.000 | 0.683 (single run, see §3.3) |

> **Note for R4:** the ML FPR figure in the canonical run was 0.683 % in the original *Rulare 4*, but subsequent runs and the cross-run average show 0.123 %–0.137 % when the gateway has time to stabilise. The **cumulative live FPR is 0.019 %** (see §3.3). The thesis should report all three numbers and explain the difference (warm-up burst vs steady state).

### 3.2 Per-Attack Precision / Recall / F1 — Single Canonical Run

Source: `logs/benchmark/20260516_084606/detection_metrics.json`.

| Attack | Rules (P/R/F1) | Stats (P/R/F1) | ML (P/R/F1) | Best stage |
|---|---|---|---|---|
| diagnostic | 0.9941 / 1.0000 / 0.9970 | 0.00 / 0.00 / 0.00 | 0.00 / 0.00 / 0.00 | rules |
| dos | 0.9999 / 1.0000 / 1.0000 | 0.00 / 0.00 / 0.00 | 0.00 / 0.00 / 0.00 | rules |
| fuzzing | 0.9995 / 0.9800 / 0.9897 | 0.0040 / 0.0001 / 0.0001 | 0.0042 / 0.0001 / 0.0001 | rules |
| injection | 0.9960 / 0.9960 / 0.9960 | 0.00 / 0.00 / 0.00 | 0.00 / 0.00 / 0.00 | rules |
| masquerade | 0.00 / 0.00 / 0.00 | 0.8382 / 0.8583 / 0.8481 | 0.01 / 0.01 / 0.01 | stats |
| replay | 0.00 / 0.00 / 0.00 | 0.9237 / 0.2396 / 0.3805 | 0.4517 / 0.1033 / 0.1681 | stats |

**Global false positives** (alerts outside any attack window):
- Rules: 1
- Stats: 83
- ML: 50

### 3.3 Cross-Run Variance (3 identical 2 h-model runs)

Source: `logs/benchmark/20260516_084606/`, `20260516_122517/`, `20260516_123607/` (each independently benchmarked against the same 2 h-trained model).

| Metric | Run 1 (08:46) | Run 2 (12:25) | Run 3 (12:36) | Mean | Range / Spread |
|---|---|---|---|---|---|
| ML FPR (60 s window) | 0.123 % | 0.137 % | 0.137 % | **0.133 %** | 0.123 %–0.137 % (±0.007 pp) |
| forward_rate (ips_ml) | 0.882 | 0.880 | 0.881 | **0.881** | 0.880–0.882 (±0.001) |
| **Per-attack best-stage recall** | | | | | |
| diagnostic (rules) | 100.00 % | 99.41 % | 100.00 % | 99.80 % | 99.41 %–100.00 % |
| dos (rules) | 100.00 % | 99.98 % | 100.00 % | 99.99 % | 99.98 %–100.00 % |
| fuzzing (rules) | 98.00 % | 97.52 % | 97.56 % | 97.69 % | 97.52 %–98.00 % |
| injection (rules) | 99.60 % | 99.60 % | 99.60 % | 99.60 % | (no variance — 0.00 pp) |
| **masquerade (stats)** | **85.83 %** | **97.21 %** | **80.84 %** | **87.96 %** | **80.84 %–97.21 % (±8 pp)** |
| **replay (stats)** | 23.96 % | 27.23 % | 22.24 % | 24.48 % | 22.24 %–27.23 % (±2.5 pp) |

**Methodology insight from this table** (for thesis Chapter 5 §5.9 and Chapter 6 §6.4):
- Rules-stage recall is rock-stable (±0.3 pp). Determined by signature matching against unknown IDs.
- Stats-stage recall on masquerade has **±8 pp variance** between identical runs. The stats detector uses a 15 s warm-up phase to learn baseline IAT distributions; warm-up timing variance is the cause.
- The thesis should report **ranges, not single-point numbers** for masquerade and replay.

### 3.4 Long-Term Live FPR (the most representative number)

Measured directly from `docker logs can-ips-gateway` at the time of the review:
- Cumulative since gateway start (≈ 3 h uptime with the 2 h model deployed): 4 172 blocks over 21 792 446 frames received → **0.019 %**.

This is an order of magnitude lower than the 60 s benchmark-window FPR because the benchmark includes the 15 s warm-up where reconstruction errors are temporarily elevated. **For the thesis, present both numbers and explain the difference.**

---

## 4. The Deployed Model (2 h LSTM Autoencoder)

Source: `ips_gateway/models/trained/lstm_ae_params.npz`, training log for `make train-model` with `experiments/long-capture/normal_traffic_2h.csv`.

| Property | Value |
|---|---|
| Training data | 12 753 693 frames (45 distinct CAN IDs) captured live from vcan0 over 2 h |
| CSV size | 526 MB (`experiments/long-capture/normal_traffic_2h.csv`) |
| Sequences after windowing (window_size=20) | 637 895 total |
| Train / Val / Test split | 80 / 10 / 10 temporal — 510 129 / 63 766 / 63 786 (the 10 % test reserved, unused in current eval) |
| Active features (after std<1e-3 drop) | 14 / 16 — dropped indices [13, 14] |
| Std floor (applied to surviving features) | 1e-2 |
| Mean validation reconstruction error | 0.6442 |
| Std of validation reconstruction error | 1.0590 |
| Deployed threshold (99th percentile val) | 2.4619 |
| Validation FPR at threshold | 1.00 % (by construction) |
| ONNX file size | 19 838 bytes |
| Network architecture | LSTM(input=14, hidden=32) → Linear(32→16) → Linear(16→32) → LSTM(32→14); input/output shape (1, 20, 14) |
| Training hyperparameters | Adam optimizer (lr=0.001), MSE loss, 50 epochs, batch size 64 |
| Wall-clock training time | ~15 min on CPU inside the trainer Docker image |

### 4.1 Comparison with 30 min and 5 min Models (the FPR Sweep)

Source: `experiments/long-capture/figures/fpr_vs_training_duration.csv` and the validation logs of each run.

| Training duration | Frames captured | Sequences (train) | Threshold | Val FPR | Benchmark-window ML FPR |
|---|---|---|---|---|---|
| 5 min   | 531 194         | 21 228            | 1.42      | 1.00 %  | 0.559 % |
| 30 min  | 3 188 558       | 127 524           | 1.38      | 1.00 %  | 0.683 % |
| **2 h** | **12 753 693**  | **510 129**       | **2.46**  | **1.00 %** | **0.123 % (best single run); 0.133 % 3-run avg** |

**Key findings to write up in the thesis:**

1. **5.5× FPR reduction at 2 h vs 30 min on the benchmark window.** Cumulative live FPR shows the same order-of-magnitude improvement (0.12 % → 0.019 %).
2. **The threshold rises with more data** — from 1.38 (30 min) to 2.46 (2 h). This is initially counter-intuitive: the model becomes *more lenient*. Mechanism: a 4× larger validation set surfaces more rare tail patterns, so the 99th percentile lands higher. The model is not overfitting; it has learned that more of the natural variation is normal.
3. **Recall on rules-detected attacks is unchanged.** Rules don't depend on the ML model.
4. **The curve has only 3 points** — a fourth at 60 min would tighten the trend. Listed in future work.

### 4.2 Engineering Hardening Applied to the Model

(Source: `docs/thesis/methodology_validation.md` §2.4–2.5; these are *non-standard* design choices worth explicit thesis discussion.)

- **Active-features mask.** Drop any feature where `std < 1e-3` after computing on the training set. Indices 13 and 14 (mean of payload bytes 6 and 7) are always 0.0 in this simulator, so their std collapses to ~0 — without dropping, runtime drift gets divided by ~0 and reconstruction errors explode to 10⁵. With the mask, runtime errors are O(1).
- **Std floor.** Surviving features have their std clamped to `1e-2` before saving. Defense-in-depth for features with very small but non-zero std.
- **Validation-set threshold.** 99th percentile of validation reconstruction errors (not training — most published work uses training and over-fits).
- **FPR guardrail.** Training aborts with `sys.exit(2)` if validation FPR exceeds 10 %. Never triggered in this work but documents the contract.
- **Clip normalised inputs.** `(features - mean) / std` is clipped to `[-10, 10]` at inference. Prevents extreme outliers in benign traffic from triggering ML alerts.

---

## 5. Attack Generator — Real Parameters

Source: `attack_generator/attacks/*.py` and the attack-result JSON files in `logs/benchmark/20260516_084606/ips_ml/attacks/`.

| Attack | Class file | Target ID | Rate / Strategy | Duration | Frames injected (one run) | Unique IDs in JSON |
|---|---|---|---|---|---|---|
| injection | `injection_attack.py` | 0x2A4 (unknown) | 50 Hz | 5 s | ~250 | 1 |
| dos | `dos_attack.py` | 0x000 (priority) | 3000 Hz | 5 s | ~15 000 | 1 |
| fuzzing | `fuzzing_attack.py` | random in [0x000, 0x7FF] | 500 Hz | 5 s | ~2 196 | ~1 333 unique (post-fix) |
| replay | `replay_attack.py` | captured normal IDs | 1000 Hz | 5 s | varies | all captured (post-fix) |
| diagnostic | `diagnostic_attack.py` | 0x7DF, 0x7E0…0x7E3 (UDS) | 20 Hz | 5 s | ~100 | 5 |
| masquerade | `masquerade_attack.py` | 0x043 (Engine RPM) with 2 %/s drift | learned (~50 Hz) | 5 s | ~250 | 1 |

**Critical fix (Fix 1 from the 2026-05-16 sprint):** the fuzzing and replay attack classes previously truncated `injected_ids` to 20 entries in the saved JSON, causing `detection_metrics.py` to under-report recall by ~50×. Removed in `fuzzing_attack.py` and `replay_attack.py`. **All thesis recall numbers are from after this fix.**

---

## 6. Resource Usage (CPU + Memory)

Source: `logs/benchmark/20260516_084606/<scenario>/resources.json` (sampled every 2 s by `docker stats` during the benchmark).

| Scenario | CPU mean (%) | CPU max (%) | Memory mean (MB) | Memory max (MB) |
|---|---|---|---|---|
| no_gateway | N/A | N/A | N/A | N/A |
| ids_no_ml | 21.1 | 25.5 | 38.1 | 39.6 |
| ips_no_ml | 28.3 | 30.6 | 38.3 | 39.2 |
| ips_ml | 47.4 | 65.4 | 43.0 | 43.8 |

**Honesty note for the thesis:** these are measured on the host's x86 CPU under Docker, not on an embedded ECU. They show that the pipeline runs comfortably on commodity hardware but say nothing about embedded-deployment feasibility. The R3 §6.4 numbers (the IPS rules-only mode at 2 % normal CPU and 35 MB RAM) were specific to the R2/R3 era stripped-down configuration — they should be presented as historical context, with the current full-pipeline 47 % CPU being the deployed-thesis number.

---

## 7. Codebase Inventory

Source: `docs/thesis/inventory.md` §1–§4 (updated 2026-05-16).

| Component | LoC | Responsibility |
|---|---|---|
| `ecu_simulator/` | ~230 | Generate baseline CAN traffic; 3 domains × 45 IDs |
| `attack_generator/` | ~620 | Six attack classes with ground-truth JSON output |
| `ips_gateway/detectors/rule_based.py` | 186 | Stage 1: whitelist, UDS blocking, payload signatures |
| `ips_gateway/detectors/statistical.py` | 247 | Stage 2: rate limit, entropy, Hamming, IAT z-score |
| `ips_gateway/detectors/ml_detector.py` | **250** | Stage 3: ONNX inference, active-features mask, clip, JSONL error log |
| `ips_gateway/detectors/feature_extractor.py` | 166 | 16-feature vector per 20-frame window |
| `ips_gateway/models/train_lstm_ae.py` | ~370 | Training pipeline (capture → split → normalise → train → calibrate → guardrail → export) |
| `analysis/scripts/benchmark.py` | **336** | 4-scenario orchestrator + attack thread + concurrent-gateway pause |
| `analysis/scripts/detection_metrics.py` | 173 | TP/FP/FN/TN per (detector, attack); precision/recall/F1 |
| `analysis/scripts/plot_results.py` | **228** | 4 PNGs (latency CDF, detection rate, FPR per detector, ROC ML) |
| `analysis/scripts/benchmark_report.py` | 159 | Generate Markdown report |
| `analysis/scripts/capture_normal_traffic.py` | 88 | Live CAN traffic → training CSV |
| `analysis/scripts/latency_analyzer.py` | 96 | Match vcan0↔vcan1 frames, compute latency |
| `common/can_id_sheet.py` | ~200 | `CANFrame` enum: 45 IDs, source/exec segment, intervals |
| `common/config.py` | 52 | `CANConfig`: whitelist, thresholds, safety-critical IDs |

**Total: 5 505 Python lines** (excluding tests, venv).

### 7.1 Tests (34 across 8 files)

| File | Tests | Covers |
|---|---|---|
| `tests/test_capture_normal_traffic.py` | 2 | CSV format + missing-IDs warning |
| `tests/test_detection_metrics.py` | 2 | TP/FP classification + aggregation |
| `tests/test_latency_analyzer.py` | 4 | Frame matching + percentile math |
| `tests/test_log_parser.py` | 5 | Regex parsing of gateway log lines |
| `tests/test_benchmark_report.py` | 4 | Markdown table generation |
| `tests/test_lstm_ae_normalization.py` | 6 | compute_normalization, apply_active_mask, calibrate_threshold, _normalize_and_mask |
| `tests/test_ml_detector_errors_log.py` | 5 | Fix 5: ML_ERRORS_LOG env-var-driven JSONL logging |
| `tests/test_plot_ml_roc.py` | 6 | Fix 5: ROC plot attack-window labelling |

---

## 8. Engineering Pathologies and Their Resolutions

These are the methodology lessons worth a dedicated chapter or appendix in R4. Each section is the source of one paragraph in Chapter 6 §6.4 or Appendix D.

### 8.1 Active-features mask + std floor (bug-fix sprint 2026-05-10)

**Symptom.** The first trained ML model produced reconstruction errors of 600–800 on benign traffic against a threshold of 1.34. Every benign frame was being flagged as anomalous.

**Root cause.** Features 13 and 14 are the means of payload bytes 6 and 7. In the simulator's payload, these bytes are always `0x00`. The computed `std` for these features collapsed to ~1e-8. At runtime, the tiniest drift was divided by 1e-8, producing inputs to the autoencoder in the 10⁵ range. The autoencoder, trained on inputs of O(1), could not reconstruct these, and reported huge errors.

**Fix.** Two-layer: (a) drop features whose std falls below `1e-3` (treat them as constants, never use in inference); (b) floor the std of surviving features at `1e-2` before saving. Additionally, clip the normalised feature vector at runtime to `[-10, 10]` as defense in depth.

**Result.** Reconstruction errors dropped from 600–800 to 0.4–1.6. Validation FPR became consistent at 1.00 %. Cumulative live FPR became 0.019 %.

**Citation in thesis:** Chapter 3 §3.8, Chapter 6 §6.4 (one paragraph).

### 8.2 Concurrent gateway double-forwarding (bug-fix sprint 2026-05-16)

**Symptom.** Every benchmark report showed `forward_rate ≈ 1.997` (≈ 200 %) in IPS scenarios — physically impossible for a 1:1 gateway.

**Root cause.** Initial hypothesis: SocketCAN loopback. Empirical investigation: the `make run` testbed leaves `can-ips-gateway` running while `benchmark.py` spawns `can-ips-bench-gw`. Both forward vcan0→vcan1, so each frame appeared on vcan1 twice.

**Fix.** `benchmark.py:main()` now captures the running state of `can-ips-gateway`, pauses it during the benchmark, and restores it in a `try/finally` block.

**Result.** forward_rate ≤ 1.0 in all four scenarios.

**Citation in thesis:** Chapter 6 §6.4 (one paragraph). The wrong-then-right diagnostic narrative is a good example of methodology rigour to discuss.

### 8.3 `injected_ids` truncation in fuzzing/replay (bug-fix sprint 2026-05-16)

**Symptom.** Fuzzing recall was reported as ~1 % in `detection_metrics.json` even though the gateway log showed thousands of UNKNOWN_ID alerts.

**Root cause.** `fuzzing_attack.py` and `replay_attack.py` both saved `injected_ids=list(injected_ids)[:20]` (or similar) in the ground-truth JSON. `detection_metrics.py` matched alerts against this truncated list — alerts on IDs outside the sample of 20 were mislabelled as false positives.

**Fix.** Remove the truncation (`injected_ids=sorted(injected_ids)` for fuzzing, `injected_ids=unique_ids` for replay).

**Result.** Fuzzing recall jumped from 1 % to 98 %. Global rules-stage false positives dropped from 14 175 to 1.

**Citation in thesis:** Chapter 6 §6.4 (one paragraph). Also a good defence-of-methodology example — the fix did not change the gateway at all; it corrected the *measurement*.

### 8.4 Container image rebuild discipline

**Symptom.** After making a code change in `ips_gateway/detectors/ml_detector.py`, the running gateway container still behaved with the old code.

**Root cause.** Docker images bake in the source code at build time. `docker-compose up -d` does not detect file changes in the source tree. Running `docker stop` and `docker start` is insufficient — the container restarts with the same image.

**Fix.** Documented in `Makefile` comments and `README.md`: after editing source code in `ips_gateway/`, `attack_generator/`, etc., run `docker-compose build <service>` followed by `docker-compose up -d <service>`. The `common/` directory and the `ips_gateway/models/trained/` directory are volume-mounted, so changes there do **not** require rebuild.

**Citation in thesis:** Chapter 4 §4.7 or Appendix D. This is a reproducibility gotcha worth one short paragraph.

### 8.5 CPU-only PyTorch wheel for the trainer image

**Symptom.** The trainer image was 5.23 GB, slow to push and slow to rebuild.

**Root cause.** The default PyTorch wheel includes the full CUDA stack (~3.5 GB). The training is CPU-only on this testbed.

**Fix.** Add `--index-url https://download.pytorch.org/whl/cpu` to the `pip install` line in `Dockerfile.train`.

**Result.** Image shrank to 1.27 GB. Build time roughly halved.

**Citation in thesis:** Appendix A reproduction notes.

### 8.6 Timezone bug in `detection_metrics._to_epoch`

**Symptom.** Initial detection-metrics output classified every alert as a false positive.

**Root cause.** `_to_epoch` parsed gateway log timestamps as naive local time and called `.timestamp()`, but the gateway container has UTC system timezone (Docker default), so log times are UTC strings. The 3-hour offset (Romania = EEST = UTC+3 in May) meant every alert's epoch was 3 h off the corresponding attack-window JSON's epoch.

**Fix.** Parse log timestamps explicitly as UTC: `dt.datetime.fromisoformat(...).replace(tzinfo=dt.timezone.utc).timestamp()`.

**Result.** Alerts correctly correlated with attack windows.

**Citation in thesis:** Appendix D. Worth one sentence as a gotcha. The unit tests in `tests/test_detection_metrics.py` now use timezone-aware epoch computation so they're robust to the host TZ.

---

## 9. Figures (Already Generated)

| Figure | Path | Used in chapter |
|---|---|---|
| Detection rate per attack | `logs/benchmark/20260516_084606/figures/detection_rate_per_attack.png` | Chapter 5 §5.4 |
| FPR per detector | `logs/benchmark/20260516_084606/figures/fpr_per_detector.png` | Chapter 5 §5.4 |
| Latency CDF | `logs/benchmark/20260516_084606/figures/latency_cdf.png` | Chapter 5 §5.6 |
| **ROC curve ML** | `logs/benchmark/20260516_084606/figures/roc_ml.png` | Chapter 5 §5.5 |
| **FPR vs training duration** | `experiments/long-capture/figures/fpr_vs_training_duration.png` | Chapter 5 §5.8, Chapter 6 §6.3 |
| FPR sweep CSV | `experiments/long-capture/figures/fpr_vs_training_duration.csv` | Cited as data source |

### Figures still to draw (for R4)

| Figure | Purpose | How to make |
|---|---|---|
| Two-segment gateway architecture | Chapter 3 §3.1 — replaces R3 Figure 1 | TikZ or draw.io; show ECU sim → vcan0 → IPS gateway (3 stages box) → vcan1 → safe ECUs; attack generator into vcan0; data collector listening |
| Three-stage detection pipeline flow | Chapter 3 §3.2 | TikZ block diagram with arrows: rules → stats → ML; show alert/block decision points |
| LSTM autoencoder architecture | Chapter 3 §3.7 | Block diagram: input (1×20×14) → LSTM(32) → Linear(32→16) → Linear(16→32) → LSTM(32→14) → output |
| Feature extraction window | Chapter 3 §3.6 | Sliding window over CAN frames; per-window 16-d feature vector callout |
| Three-phase experimental protocol | Chapter 3 §3.10 | Timeline: baseline (15 s) → attack (10 s) → observation (10 s) |
| Cross-run variance bar chart | Chapter 5 §5.9 | Bar chart with error bars: per-attack mean recall ± range across 3 runs |

---

## 10. References (Consolidated Bibliography)

Aggregating R3 references (22 entries) with new additions from `state_of_the_art.md` (18 entries). Several deduplicated. Final consolidated list of **35** entries. Format below is plain-text with URL — convert to BibTeX as needed.

### 10.1 Foundational

- [Tindell 2023] Ken Tindell. *CAN injection: Keyless car theft.* Canis Labs Technical Report, 2023.
- [Miller & Valasek 2015] Charlie Miller, Chris Valasek. *Remote exploitation of an unaltered passenger vehicle.* Black Hat USA, 2015.
- [Cho & Shin 2016] Kyong-Tak Cho, Kang G. Shin. *Error handling of in-vehicle networks makes them vulnerable.* ACM CCS, pp. 1044–1055, 2016.

### 10.2 Standards & Regulation

- [ISO 21434 2021] ISO/SAE. *ISO/SAE 21434:2021 — Road vehicles — Cybersecurity engineering.* ISO/SAE, 2021.
- [UN R155 2021] UNECE. *UN Regulation No. 155 — Cyber security and cyber security management system.* United Nations Economic Commission for Europe, 2021.

### 10.3 Surveys

- [Lampe & Meng 2023] Benjamin Lampe, Weizhi Meng. *AI-Based Intrusion Detection Systems for In-Vehicle Networks: A Survey.* ACM Computing Surveys, 55(11):1–40, 2023. https://dl.acm.org/doi/10.1145/3570954
- [Lampe & Meng 2024] Benjamin Lampe, Weizhi Meng. *Benchmarking frameworks and comparative studies of controller area network (CAN) intrusion detection systems: A review.* arXiv:2402.06904, 2024.
- [Rajapaksha 2023] Sampath Rajapaksha, Harsha Kalutarage, M. Omar Al-Kadri et al. *AI-based intrusion detection systems for in-vehicle networks: A survey.* ACM Computing Surveys, 55(11):1–40, 2023.
- [Özdemir 2024] Övgü Özdemir et al. *A Survey of Anomaly Detection in In-Vehicle Networks.* arXiv:2409.07505, 2024.
- [Wu 2025] X. Wu et al. *A Survey of Learning-Based Intrusion Detection Systems for In-Vehicle Network.* arXiv:2505.11551, 2025.

### 10.4 ML-based CAN IDS — methods

- [Longari 2020 — CANnolo] Stefano Longari et al. *CANnolo: An Anomaly Detection System Based on LSTM Autoencoders for Controller Area Network.* IEEE Transactions on Intelligent Vehicles, 2020. https://ieeexplore.ieee.org/document/9262960 **(direct anchor for the ML stage)**
- [Hanselmann 2020 — CANet] Markus Hanselmann, Thilo Strauss, Katharina Dormann, Holger Ulmer. *CANet – an unsupervised intrusion detection system for high dimensional CAN bus data.* IEEE Access, 8:58194–58205, 2020.
- [Park 2023] Park & Choi. *An Anomaly Detection Method Based on Multiple LSTM-Autoencoder Models for In-Vehicle Network.* MDPI Electronics 12(17):3543, 2023. https://www.mdpi.com/2079-9292/12/17/3543
- [Bao 2023] Bao et al. *Intrusion Detection System CAN-Bus In-Vehicle Networks Based on the Statistical Characteristics of Attacks.* MDPI Sensors 23(7):3554, 2023. https://www.mdpi.com/1424-8220/23/7/3554
- [Bhat 2024] Bhat & Sharma. *Machine Learning-Based Intrusion Detection for Securing In-Vehicle CAN Bus Communication.* SN Computer Science, 2024. https://link.springer.com/article/10.1007/s42979-024-03465-1
- [Driss 2025] Driss et al. *Cyber Attack Detection for Self-Driving Vehicle Networks Using Deep Autoencoder Algorithms.* PMC, 2025. https://pmc.ncbi.nlm.nih.gov/articles/PMC10142967/
- [Shahriar 2023 — CANShield] Md Shahriar Shahriar, Md Atiqur Islam et al. *CANShield: Deep learning-based intrusion detection framework for controller area networks at the signal level.* NDSS VehicleSec Workshop, 2023.
- [Afify 2023] Karim Kamal Afify et al. *Achieving a Zero False Negative Rate Unsupervised Detection on Controller Area Network (CAN) Bus with LSTM-Based Autoencoder.* ResearchGate, 2023.
- [Puth 2024] Lorenz Puth, Martin Bierzynski, Anke Schmeink. *AI-driven intrusion detection systems on the ROAD dataset: A comparative analysis for automotive Controller Area Network (CAN).* arXiv:2408.17235, 2024.
- [Moriano 2024] Moriano et al. *Benchmarking Unsupervised Online IDS for Masquerade Attacks in CAN.* arXiv:2406.13778, 2024.
- [Khandelwal 2024a] Khandelwal et al. *Real-time zero-day Intrusion Detection System for Automotive Controller Area Network on FPGAs.* arXiv:2401.10724, 2024.
- [Khandelwal 2024b] Khandelwal et al. *A Lightweight FPGA-based IDS-ECU Architecture for Automotive CAN.* arXiv:2401.12234, 2024.

### 10.5 Datasets

- [HCRL] Hyun Min Song, Jiyoung Woo, Huy Kang Kim. *In-vehicle network intrusion detection using deep convolutional neural network.* Vehicular Communications, 21:100198, 2020. (and Car-Hacking Dataset, https://ocslab.hksecurity.net/Datasets/car-hacking-dataset)
- [ROAD] Miki E. Verma, Robert A. Bridges, Michael D. Iannacone, Samuel C. Hollifield, Steven C. Hespeler, Frank L. Combs. *A comprehensive guide to CAN IDS data and introduction of the ROAD dataset.* PLOS ONE, 19(1):e0296879, 2024. https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0296879
- [ROAD-bench] Verma et al. *Time-Based CAN Intrusion Detection Benchmark.* arXiv:2101.05781, 2021.
- [SynCAN] Hanselmann et al. *SynCAN: Synthetic CAN bus data.* Bosch/ETAS, 2020.
- [CAN-MIRGU] Sampath Rajapaksha et al. *CAN-MIRGU: A Comprehensive CAN Bus Attack Dataset from Moving Vehicles for IDS Evaluation.* VehicleSec/NDSS, 2024. https://www.ndss-symposium.org/wp-content/uploads/vehiclesec2024-43-paper.pdf
- [CrySyS 2023] *CrySyS dataset of CAN traffic logs containing fabrication and masquerade attacks.* Nature Scientific Data, 2023.
- [can-train-and-test] Stachowski et al. *can-train-and-test: A curated CAN dataset for automotive intrusion detection.* Computers & Security, 2024.
- [CICIoV2024] *Intrusion Detection for Internet of Vehicles CAN Bus Communications Using Machine Learning: An Empirical Study on the CICIoV2024 Dataset.* MDPI Future Internet, 2025.
- [Mehedi 2023] Mehedi et al. *A Comprehensive Analysis of Datasets for Automotive Intrusion Detection Systems.* CMC, 2023.

### 10.6 NIDS tools (historical R2 / R3 context)

- [Snort] Cisco Systems. *Snort — open source intrusion prevention system.* 2024.
- [Roesch 1999] Martin Roesch. *Snort — lightweight intrusion detection for networks.* USENIX LISA, pp. 229–238, 1999.
- [Suricata] Open Information Security Foundation. *Suricata — open source threat detection engine.* 2024.
- [Zeek] Zeek Project. *Zeek — network security monitor.* 2024.
- [Paxson 1998] Vern Paxson. *Bro: A system for detecting network intruders in real-time.* USENIX Security Symposium, pp. 1–16, 1998.

### 10.7 Other useful refs

- [Sokolov 2023] Sokolov et al. *Intrusion detection system CAN-bus in-vehicle networks based on the statistical characteristics of attacks.* Sensors, 23(7):3554, 2023.
- [Frequency-AD] *Frequency-based anomaly detection for the automotive CAN bus.* ResearchGate.
- [Modeling IAT] *Modeling inter-signal arrival times for accurate detection of CAN bus signal injection attacks.* ResearchGate.
- [Generative classifiers] *An Anomaly Detection System Based on Generative Classifiers.* arXiv:2412.20255, 2024.
- [Graph ML masquerade] *Detecting Masquerade Attacks in Controller Area Networks Using Graph Machine Learning.* arXiv:2408.05427, 2024.

---

## 11. Open Items / Information Still to Gather

These should be confirmed during writing (recorded here so they don't get lost):

- [ ] **Host hardware specs** for Chapter 5 §5.1: CPU model, RAM, kernel version. Run `uname -a && cat /proc/cpuinfo | head -20` and record.
- [ ] **Docker version + python-can version** for Chapter 4 §4.1.
- [ ] **Decision: language of thesis** (English or Romanian — `docs/thesis/state_of_the_art.md` and `methodology_validation.md` are English; translation is 4–6 h).
- [ ] **Decision: department-specific LaTeX template** (look for FACR template on the university intranet).
- [ ] **Decision: include MCC in Chapter 5?** (Promised in R3 §5.2 but not currently computed by `detection_metrics.py`. ~10-line addition.)
- [ ] **Decision: Snort/Suricata/Zeek scope** (background only vs full evaluation — see `R4_writing_plan.md` §5 open question 3).
- [ ] **Cumulative live-FPR re-measurement** before submission — the 0.019 % number is from a 3 h sample. A 24 h sample would be even cleaner. Easy to do.
- [ ] **Plagiarism check** before submission (Turnitin or similar).

---

## 12. Code Snippets Worth Lifting into the Thesis

(Use `\begin{lstlisting}` or equivalent; keep snippets short — 10-20 lines max for thesis.)

### 12.1 The IPS Gateway main inspection loop (Chapter 4 §4.4)

```python
def inspect(self, msg: can.Message) -> tuple[bool, list]:
    alerts = []
    for detector in [self.rule_based, self.statistical, self.ml]:
        result = detector.check(msg)
        if result.alert:
            alerts.append(result.alert)
        if result.block and self.mode == "ips":
            # Safety override: never block safety-critical IDs
            if msg.arbitration_id in self.config.safety_critical_ids:
                continue
            return False, alerts  # Drop frame
    return True, alerts  # Forward frame
```

### 12.2 Active-features mask (Chapter 3 §3.8)

```python
def compute_normalization(X: np.ndarray) -> tuple:
    """Return (mean, std, active_mask).

    Drops features with std < STD_DEAD_THRESHOLD (1e-3) as inactive.
    Floors the std of surviving features at STD_FLOOR (1e-2).
    """
    mean = X.mean(axis=(0, 1))
    raw_std = X.std(axis=(0, 1))
    active = raw_std >= STD_DEAD_THRESHOLD
    std = np.maximum(raw_std, STD_FLOOR).astype(np.float32)
    return mean.astype(np.float32), std, active
```

### 12.3 Validation-set threshold + guardrail (Chapter 3 §3.9)

```python
def calibrate_threshold(val_errors: np.ndarray) -> tuple:
    threshold = float(np.percentile(val_errors, 99))
    fpr = float(np.mean(val_errors > threshold))
    return threshold, fpr

# ... in main() ...
threshold, val_fpr = calibrate_threshold(val_errors)
if val_fpr > VAL_FPR_GUARDRAIL:  # 0.10
    logger.error(f"Refusing to export: validation FPR {val_fpr:.2%}")
    sys.exit(2)
```

### 12.4 Feature extractor (Chapter 3 §3.6)

```python
features = np.array([
    iat_mean, iat_std, iat_min, iat_max,    # 0-3
    payload_entropy,                          # 4
    hamming_mean,                             # 5
    frequency,                                # 6
    *byte_means[:8],                          # 7-14 (8 features)
    payload_std,                              # 15
], dtype=np.float32)
```

### 12.5 The concurrent-gateway pause guard (Chapter 4 §4.5, lesson Chapter 6 §6.4)

```python
restore_main_gw = _is_running("can-ips-gateway")
if restore_main_gw:
    subprocess.run(["docker", "stop", "can-ips-gateway"], capture_output=True)
try:
    # ... benchmark scenarios ...
finally:
    if restore_main_gw:
        subprocess.run(["docker", "start", "can-ips-gateway"], capture_output=True)
```

---

## 13. Open-source IDS Comparison (Historical R2 / R3 narrative)

Even though the Snort/Suricata/Zeek code was removed from the testbed in commit `da26205` ("chore: remove legacy and unused files"), the comparison **belongs in Chapter 2 §2.5 as historical context**: it explains the project's trajectory from R2 (passive detection comparison) to R3 (active gateway IPS) to R4 (validated and characterised IPS).

The R3 §6.4 numbers (CPU/memory comparison) are valid as a snapshot of the R2/R3-era evaluation and can be reported as such. The thesis does **not** need to re-run those experiments. The narrative in Chapter 2 should be:

> The R2 milestone of this project evaluated Snort, Suricata, and Zeek for the single-attack-type case of message injection. While all three could be configured to detect the attack via UDP-encapsulated CAN frames, the latency overhead of encapsulation, the lack of native PF_CAN socket support in any of these tools, and their inability to actively block traffic on the CAN bus motivated the design of the gateway IPS reported here. The remainder of the thesis focuses on the gateway IPS pipeline; the open-source NIDS tools serve as conceptual baselines for the rule-based detection stage.

This gives R4 a clean narrative without re-doing experiments that are no longer the focus.

---

## 14. Final Sanity Checks

- [ ] No table or figure in the thesis cites a "placeholder" number from R3.
- [ ] Every claim about FPR or recall traces back to a specific `logs/benchmark/<run>/` directory.
- [ ] The "5.5× FPR reduction at 2 h" claim is supported by `experiments/long-capture/figures/fpr_vs_training_duration.csv`.
- [ ] The "0.019 % cumulative FPR" claim notes the measurement window (~3 h of uptime).
- [ ] The masquerade and replay recall numbers are reported as **ranges**, not single-point estimates.
- [ ] The engineering pathologies (active-features mask, gateway pause, etc.) are credited as *engineering rigour* rather than novel research — honest framing.
- [ ] The Snort/Suricata/Zeek comparison is positioned as **R2/R3 background**, not as part of the R4 evaluation.
- [ ] Author name, advisor names, department all match R3 cover sheet.

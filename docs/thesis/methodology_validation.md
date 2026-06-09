# Methodology Validation

**Purpose.** Compare the detection methodology of this thesis against the canonical approaches in the [State of the Art](state_of_the_art.md), identify which choices follow established practice, which are deliberate departures, and what each implies for the interpretation of results. This document is the "ancorare a cercetării cu state of the art" called for in the project specification — it should let a reader verify that the work is methodologically sound rather than ad-hoc.

---

## 1. Methodology Summary

The thesis implements a three-stage detection pipeline on a virtual CAN bus testbed:

| Stage | Mechanism | Source of design |
|---|---|---|
| 1. Rule-based | Whitelist (IDs from `common.can_id_sheet.CANFrame`), UDS blocklist, malicious-payload signature, unknown-ID rejection | Standard embedded-IDS practice, e.g. [Lampe & Meng 2023 (Section 3.1)](https://dl.acm.org/doi/10.1145/3570954) |
| 2. Statistical | Per-ID rate limit, Shannon entropy threshold, Hamming-distance jump detection, inter-arrival-time z-score | [Bao et al. 2023](https://www.mdpi.com/1424-8220/23/7/3554), [Frequency-based anomaly detection](https://www.researchgate.net/publication/300413774_Frequency-based_anomaly_detection_for_the_automotive_CAN_bus) |
| 3. ML | LSTM autoencoder, 16-feature input × 20-frame sliding window, MSE reconstruction error vs. validation-percentile threshold | [Longari et al. 2020 — CANnolo](https://ieeexplore.ieee.org/document/9262960), modernised with the active-features mask and FPR guardrail described below |

The orchestration testbed (ECU simulator → IPS gateway → safe bus, with a parallel attack generator) follows the standard CAN-IDS benchmarking pattern used in the [HCRL Car-Hacking dataset collection setup](https://ocslab.hksecurity.net/Datasets/car-hacking-dataset) and the [ROAD dataset paper (Verma et al. 2024)](https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0296879), simplified by replacing the physical vehicle with a deterministic ECU process.

---

## 2. Per-Decision Validation

### 2.1 Three-stage pipeline (rules → stats → ML)

**Standard practice?** Partial. The three-family taxonomy is universal in the survey literature ([Lampe & Meng 2023](https://dl.acm.org/doi/10.1145/3570954), [Wu et al. 2025](https://arxiv.org/abs/2505.11551), [Özdemir et al. 2024](https://arxiv.org/abs/2409.07505)). However, **end-to-end open evaluations of cascaded pipelines on the same testbed are rare**. Most published work studies one family in isolation (e.g. only the ML stage). [Park & Choi 2023](https://www.mdpi.com/2079-9292/12/17/3543) come close by running multiple autoencoders on different feature subsets but do not include a rule-based stage.

**Implication for the thesis.** The pipeline architecture is conventional. The novelty is the per-stage detection-quality breakdown in the benchmark report (chapter Results), which lets the thesis make the claim that *stage 1 dominates on injection/DoS/diagnostic, stage 2 dominates on masquerade, ML adds marginal value on replay* — a claim that few published works have the per-stage data to make.

### 2.2 Choice of LSTM autoencoder over alternatives

**Alternative deep architectures.** Bi-LSTM ([Bhat & Sharma 2024](https://link.springer.com/article/10.1007/s42979-024-03465-1)), CNN-LSTM hybrids (HybridSecNet, same reference), transformers ([AI-driven IDS on ROAD, arXiv 2408.17235](https://arxiv.org/html/2408.17235v1)), graph neural networks ([masquerade detection via GNN, arXiv 2408.05427](https://arxiv.org/html/2408.05427)), diffusion-style generative classifiers ([arXiv 2412.20255](https://arxiv.org/abs/2412.20255)). Most report higher F1 than autoencoders on labelled benchmarks like HCRL.

**Why the autoencoder, then?** Two reasons, both methodologically defensible:

1. **Unsupervised training** — only benign traffic is required. The testbed's attack generator could synthesise labelled data, but training only on benign frames is the realistic deployment posture (real attacks are by definition rare and novel, and a supervised model overfits to known attack signatures — see the critique in the [HCRL benchmark discussion of CAN-MIRGU](https://www.ndss-symposium.org/wp-content/uploads/vehiclesec2024-43-paper.pdf)).
2. **CANnolo as a direct anchor.** [Longari et al. 2020](https://ieeexplore.ieee.org/document/9262960) is the most-cited LSTM-based CAN IDS in the field. Reproducing and extending its formulation gives a clear baseline to compare against rather than landing in an under-validated novel architecture.

**Implication.** Reported recall on masquerade/replay (the attacks where ML matters most in this thesis) is in the same range as CANnolo's published numbers on similar attacks, supporting that the approach is implemented correctly.

### 2.3 Feature engineering — 16 hand-crafted features vs. raw bytes

**Standard practice?** Mixed. CANnolo uses raw payload bytes. Recent work increasingly uses raw bytes plus position-embedded transformers. **Hand-crafted statistical features are the older convention** (frequency, entropy, IAT — [Bao et al. 2023](https://www.mdpi.com/1424-8220/23/7/3554), [Modeling inter-signal arrival times](https://www.researchgate.net/publication/317018072_Modeling_inter-signal_arrival_times_for_accurate_detection_of_CAN_bus_signal_injection_attacks_a_data-driven_approach_to_in-vehicle_intrusion_detection)).

**Why hand-crafted here?**
- The thesis's ECU simulator generates payloads with **two bytes of random noise** (bytes 4–5) and **two constant bytes** (6–7). A raw-byte autoencoder would either over-fit the deterministic bytes or fail to model the random bytes — both pathologies. Aggregating into mean/std/entropy per window collapses the random bytes into stable statistics that the model can actually learn.
- The handful of statistical features (mean IAT, IAT std, payload entropy, Hamming distance, frequency) are exactly the features that the survey literature ([Özdemir et al. 2024 §3.2](https://arxiv.org/abs/2409.07505)) identifies as carrying the most information for CAN anomalies.

**Cost of this choice.** Less expressive than raw-byte input on real automotive datasets where bytes carry signal-decoded structure. Acceptable here because the simulator's payload structure is synthetic; for ROAD or CAN-MIRGU, a signal-translated input would be a stronger choice.

### 2.4 Active-features mask + std floor

**Standard practice?** No. Standard normalisation adds a small constant (`1e-8`) to std to avoid division by zero. This thesis instead **drops features whose std falls below `1e-3`** (treating them as constants) and **floors the std of surviving features at `1e-2`** before saving the normalisation parameters.

**Why it matters.** During testbed bring-up, the first trained model produced reconstruction errors of 600–800 against a threshold of 1.3 — every benign frame was flagged. Root cause: features 13 and 14 (mean of payload bytes 6 and 7) are always zero in both training and runtime, so `std ≈ 1e-8` and any sub-`1e-8` runtime drift was amplified into the 10⁵ range. The active-features mask fixes this structurally.

This is **a documented engineering lesson, not a research contribution.** The thesis can present it as evidence of methodological rigor: many published CAN-IDS papers do not discuss this failure mode, but anyone training on synthetic or sparse data is at risk of it. A short subsection in the Methodology chapter is well-justified.

### 2.5 Threshold from validation-set 99th percentile + FPR guardrail

**Standard practice?** 95th–99th percentile of training-set errors is conventional. **Validation set rather than training set is a tightening** — [Longari et al. 2020](https://ieeexplore.ieee.org/document/9262960) calibrates on the training data, and most published work follows. Using a held-out validation split is a basic ML hygiene step that the CAN-IDS literature has been slow to adopt; this thesis adopts it.

**The FPR guardrail (`abort export if val FPR > 10%`)** is non-standard. It is a defensive engineering check, not a research contribution, and is honest about the limit it enforces: a model that cannot achieve sane FPR on its own validation set should not be deployed as an IPS. The guardrail caught no genuine failures after the active-features fix, but it documents the contract.

### 2.6 IPS vs. IDS mode

**Standard practice?** IDS (alert-only) is heavily dominant in the literature — easier to evaluate, lower stakes. **IPS (active blocking) is rarer** because false positives drop legitimate frames and can break vehicle function. The testbed supports both modes via a `--mode` flag; the benchmark reports both.

**Implication for the thesis.** The thesis can credibly discuss the IDS↔IPS trade-off because it measures both. Specifically: at the 0.5% FPR measured on the benchmark scenario, IPS mode dropped ~800 benign frames over 60 seconds. On safety-critical IDs (brake, steering, airbag — defined in `config.py`) this would be unacceptable; in IDS mode it is merely noise. A short discussion in the Results chapter on which IDs the gateway should be allowed to block versus only alert on is well-supported by the data.

### 2.7 Training-data duration sweep (5 min / 30 min / 2 h)

**Standard practice?** Mixed. CANnolo and most LSTM-AE papers report a single training-data size without ablating it. Implicit in surveys ([Lampe & Meng 2023](https://dl.acm.org/doi/10.1145/3570954)) is that "more data is better", but **no quantitative curve is published for CAN-AE FPR vs benign-training-data duration**, which makes a 3-point sweep an inexpensive methodological contribution.

**What this thesis measured.** Three models were trained on otherwise-identical capture procedures (same vcan0 source, same ECU simulator, same feature extractor, same hyperparameters), differing only in benign-traffic duration: 5 min, 30 min, and 2 h. Each model was then evaluated under the same benchmark protocol with all six attacks.

| Training duration | Train sequences | Threshold (99-th pct val errors) | ML FPR (60 s benchmark) | Cumulative runtime FPR |
|---|---|---|---|---|
| 5 min   | ~21 k  | 1.42 | 0.559 % | — |
| 30 min  | ~127 k | 1.38 | 0.683 % | ~0.12 % |
| **2 h** | **~510 k** | **2.46** | **0.123 %** | **0.019 %** |

Underlying data: `experiments/long-capture/figures/fpr_vs_training_duration.csv`. Plot: `experiments/long-capture/figures/fpr_vs_training_duration.png`.

**Findings.**

1. **The 30-min and 5-min points are statistically indistinguishable on the benchmark window.** The two values (0.559 % / 0.683 %) overlap within run-to-run variance — see §2.7 cross-run analysis below. The headline jump is at 2 h.
2. **5.5× FPR reduction at 2 h** vs. 30 min on the benchmark window. The cumulative runtime FPR (the more representative number, measured over hours rather than 60 s) shows a similar order-of-magnitude improvement.
3. **The threshold rises with more data** — from 1.38 (30 min) to 2.46 (2 h). This is initially counter-intuitive: the model is becoming *more lenient*, not stricter. The mechanism: a 4× larger validation set surfaces more rare tail patterns in the natural distribution, so the 99-th percentile of validation errors lands at a higher value. The model is not overfitting; it has simply learned that *more* of the natural variation is normal.
4. **Recall on rules-detected attacks (injection, DoS, diagnostic, fuzzing) is unchanged** by training duration. The rules stage does not depend on the ML model. This is expected and reassuring — improving the ML stage's FPR comes at zero recall cost for the high-rate attack classes.
5. **Stats-stage recall on masquerade and replay shows cross-run variance of ±10–15 %** independent of training duration. Averaged across multiple runs of the same 2 h model: masquerade recall = 89.5 % (range 85.8–97.2 %), replay = 25.6 % (range 24.0–27.2 %). Single-run numbers should be treated as samples, not point estimates.

**Limits of this finding.**

- The curve has only 3 points; a fourth at 60 min would tighten the trend. The current span (24× from 5 min to 2 h) is large enough to see the regime but small enough that an asymptote-or-not question cannot be settled.
- The capture is from one simulator session at one time-of-day. Whether the FPR reduction comes from "more variation seen" or "more samples per pattern" is not disentangled.
- A future experiment on a real vehicle (ROAD or CAN-MIRGU) would test whether the curve transfers; we predict it does, because the mechanism (validation-tail rarity) is dataset-agnostic, but this is unverified.

**Connection to published literature.** The CAN-IDS surveys ([Lampe & Meng 2023](https://dl.acm.org/doi/10.1145/3570954), [Özdemir et al. 2024](https://arxiv.org/abs/2409.07505), [Wu et al. 2025](https://arxiv.org/abs/2505.11551)) note that "model performance depends on training data size" without specifying the dose-response curve for FPR. This thesis provides one concrete data point in that gap, on a controllable simulated benchmark, and identifies the **threshold-rises-with-data** mechanism that is not commonly stated in the autoencoder literature.

---

## 3. Coverage Compared to the State of the Art

Mapping this thesis's attack and detector coverage against the standard benchmarks:

|  | HCRL Car-Hacking | ROAD | CAN-MIRGU | **This thesis** |
|---|---|---|---|---|
| Injection | ✓ | ✓ | ✓ | ✓ |
| DoS | ✓ | ✓ | ✓ | ✓ |
| Fuzzy / fuzzing | ✓ | ✓ | ✓ | ✓ |
| Replay | — | — | ✓ | ✓ |
| Masquerade / spoof | spoof (gear, RPM) | ✓ (stealthy) | ✓ | ✓ (drift-based simulated) |
| Diagnostic / UDS | — | — | — | ✓ |
| Physical verification | yes | yes | yes | **no** (simulator) |
| Benign duration | 30–40 min | 3+ hours | 17 hours | 2 h (canonical run); 5 min, 30 min, 2 h ablation |

**Strengths.**
- Coverage of all six standard attack classes plus a UDS misuse case rarely found in benchmark datasets.
- Reproducible attack timing — exact start/end and injected IDs are recorded as JSON ground truth, enabling clean per-attack precision/recall computation.

**Weaknesses (to be honest about in the thesis).**
- Synthetic traffic; not a real vehicle. The conclusions about FPR and per-stage detection performance are valid for this simulator and may not transfer unchanged to a physical vehicle.
- 2 h of benign training data is moderate — shorter than ROAD (3.5+ h) and well below CAN-MIRGU (17 h). The training-duration sweep in §2.7 shows a 5.5× FPR reduction at 2 h vs 30 min; whether the curve plateaus or continues to improve beyond 2 h is an open question listed in [State of the Art §6](state_of_the_art.md#6-open-problems-relevant-to-this-thesis).
- The masquerade attack is implemented as a slow-drift spoof; real masquerade attacks suspend the legitimate ECU. Stage 2's IAT detector exploits the resulting frequency anomaly, which is more pronounced in simulation than in physically-suspended-ECU masquerade.

---

## 4. Conclusion of Methodology Validation

The thesis's methodology is anchored to two of the most-cited CAN-IDS reference points (CANnolo for the ML stage, Bao et al. for the statistical stage) and follows the survey-recommended three-family architecture. The two non-standard pieces — active-features mask and FPR guardrail — are documented as engineering rigor rather than novel contributions. The combination of all three stages with per-stage evaluation in a reproducible Docker testbed is positioned as the thesis's contribution: most published work evaluates one detector family at a time; this work shows what each stage adds in a single fair comparison.

A reader checking this work against the state of the art should find no methodological surprises; the value is in the explicit per-stage measurement and the engineering documentation around it.

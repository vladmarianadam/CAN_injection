# Thesis Structure (Draft)

**Working title (suggestion):**
*Integrated Intrusion Prevention for the CAN Bus: A Multi-Stage Detection Pipeline with Machine-Learning Anomaly Detection*

(Romanian alternative: *Sistem integrat de prevenire a intruziunilor pentru magistrala CAN: o conductă de detecție multi-stadiu cu detecție de anomalii bazată pe învățare automată*)

This draft maps **what already exists in the project** to **standard thesis chapter slots**. Anything marked **WRITE** is content that does not yet exist in the repository and must be authored. Anything marked **HAVE** can be lifted from existing artefacts with light editing.

---

## Chapter 0 — Abstract & Acknowledgements

- ~300-word abstract: problem (CAN insecurity), approach (3-stage pipeline, LSTM autoencoder), validation (Docker testbed, 6 attack classes), key result (FPR 0.5%, full detection on injection/DoS/diagnostic).
- **WRITE** at the end, once results are final.

## Chapter 1 — Introduction

- 1.1 Motivation — automotive security context, recent published attacks (Miller & Valasek, Tesla, etc.), regulatory pressure (UN R155, ISO/SAE 21434).
- 1.2 Problem statement — CAN bus lacks authentication; what does "intrusion prevention" mean for an internal vehicle network?
- 1.3 Objectives:
    1. Compare and characterise open-source IDS approaches applicable to CAN.
    2. Implement a working multi-stage IPS/IDS gateway integrated with a CAN bus.
    3. Produce reproducible performance reports across attack classes.
- 1.4 Contributions — what's new vs. literature (per-stage evaluation; engineering hardening of LSTM-AE for synthetic-traffic pathologies; full reproducible Docker testbed).
- 1.5 Structure of the thesis.

**Status:** **WRITE**. Most subsections are short. 1.4 should reference [methodology_validation.md](methodology_validation.md) §2 directly.

## Chapter 2 — Background and Related Work

- 2.1 CAN bus protocol — frame structure, arbitration, why no authentication.
- 2.2 Attack taxonomy — six classes used in this thesis (Section 1 of [state_of_the_art.md](state_of_the_art.md)).
- 2.3 Three IDS families — rule, statistical, ML ([state_of_the_art.md](state_of_the_art.md) §2).
- 2.4 LSTM autoencoders for sequence anomaly detection — short tutorial section, plus CANnolo as the direct anchor.
- 2.5 Public CAN datasets ([state_of_the_art.md](state_of_the_art.md) §3).
- 2.6 Evaluation metrics ([state_of_the_art.md](state_of_the_art.md) §4).

**Status:** **HAVE** (~80%). Lift directly from `state_of_the_art.md` with rewording for thesis prose style. Add a short LSTM-AE primer (§2.4) with a figure of the encoder–decoder structure — straightforward.

## Chapter 3 — Methodology

- 3.1 Testbed architecture — Docker services (ECU simulator, attack generator, IPS gateway, data collector), vcan0/vcan1 topology. Figure from `README.md` of the repo.
- 3.2 ECU simulator — CAN ID schedule, per-segment processes, payload generation, jitter model.
- 3.3 Attack generator — six attack classes, parameterisation, ground-truth JSON logs.
- 3.4 IPS gateway pipeline — three stages, sequential vs. parallel decision, blocking semantics.
- 3.5 Rule-based stage — whitelist, UDS blocklist, payload signatures.
- 3.6 Statistical stage — rate limiter, entropy, Hamming, IAT z-score.
- 3.7 ML stage — feature extraction (16 features), LSTM-AE architecture, training procedure (capture → temporal 80/10/10 split → normalisation with active-features mask + std floor → 50 epochs Adam → ONNX export → threshold from validation 99th percentile + FPR guardrail).
- 3.8 Methodology validation against the state of the art — short summary referencing [methodology_validation.md](methodology_validation.md).

**Status:** **HAVE** (~70%). Most content exists across:
- `docs/superpowers/specs/2026-05-10-can-ips-ml-fix-and-validation-design.md` (the spec)
- `README.md` of the repo (architecture diagram)
- Inline docstrings in `train_lstm_ae.py`, `ml_detector.py`, `feature_extractor.py`, `statistical.py`, `rule_based.py`
- `methodology_validation.md`

The chapter is mainly a re-narration of the spec for a thesis reader. Add a figure of the LSTM-AE network and a table of the 16 features with brief explanation.

## Chapter 4 — Implementation

- 4.1 Software stack — Python 3.11, PyTorch (CPU only), ONNX Runtime, python-can, Docker Compose, pytest.
- 4.2 Repository layout — `attack_generator/`, `ecu_simulator/`, `ips_gateway/`, `analysis/`, `common/`, `tests/`. Brief description of each.
- 4.3 The training pipeline — Dockerfile for the trainer image, `make train`, capture script, ONNX export.
- 4.4 Runtime IPS — how `gateway.py` ties the three detector stages together, latency considerations.
- 4.5 Benchmark orchestrator — four scenarios, attack thread, per-scenario artefact layout.
- 4.6 Reporting and visualisation — `detection_metrics.py`, `plot_results.py`, `benchmark_report.py`; what each plot shows.
- 4.7 Reproducibility — `make benchmark-full` and the single-directory artefact convention.

**Status:** **WRITE** but light. Mostly descriptive prose around what is already in the repo. Use code listings sparingly (one or two short snippets per subsection).

## Chapter 5 — Experimental Results

- 5.1 Experimental setup — host hardware, container versions, run procedure (`make benchmark`).
- 5.2 Scenario comparison — the existing benchmark table from `report.md` (throughput, forward rate, latency mean/median/p95/p99, CPU, memory, ML alerts, FPR).
- 5.3 Detection performance per attack — the precision/recall/F1 matrix from `report.md`.
- 5.4 Per-stage analysis — what each detector stage contributes; key chart: detection rate per attack (bar chart from `plot_results.py`).
- 5.5 Latency cost of detection — CDF plot.
- 5.6 False positive rate trade-offs — discussion grounded in numbers from the report.
- 5.7 Effect of training duration — 5-min vs. 30-min capture comparison (FPR data already collected: 0.5% → 0.12% cumulative runtime, 0.6% → 0.6% under benchmark conditions due to startup burst).
- 5.8 Limitations of the experimental setup — synthetic traffic, single-host testbed, short captures.

**Status:** **HAVE** (~90%). All numbers and plots already exist in `logs/benchmark/<run>/report.md` and `figures/*.png`. Mainly translate into narrative prose with the plots embedded.

## Chapter 6 — Discussion

- 6.1 Where each detector stage shines — direct from the per-stage table.
- 6.2 Does ML add value? — honest answer from the benchmark: rules+stats cover the high-rate attacks completely; ML adds modest value on replay (~7% recall) and complements stats on masquerade.
- 6.3 The training-data problem — synthetic vs. real, how much benign capture is enough.
- 6.4 Engineering lessons — active-features mask, FPR guardrail, gateway image rebuild discipline, container timezone gotcha.
- 6.5 Threat model coverage — what attacks the testbed catches, what it cannot (timing side-channels, frame-level encryption attacks, ECU compromise without bus visibility).
- 6.6 Comparison with the state of the art — small-scale recap of [methodology_validation.md](methodology_validation.md) §3 with the actual measured numbers from this thesis plugged in.

**Status:** **WRITE**. This is the most original-prose chapter; existing material is talking points, not finished text.

## Chapter 7 — Conclusion and Future Work

- 7.1 Summary of contributions.
- 7.2 Future work:
    1. Train against an on-road dataset (ROAD or CAN-MIRGU) to test generalisation.
    2. Capture-duration sweep (5 min → 30 min → 2 h → 24 h) and characterise the FPR–data curve.
    3. Per-ID thresholds (currently global) so safety-critical IDs can have a stricter bar.
    4. Compare against published baselines (CANnolo retrained on the same data).
    5. Migrate to an FPGA or embedded ECU testbed to measure realistic latency.

**Status:** **WRITE**. Short.

## Appendix A — Repository Layout and Reproduction Instructions

- `make setup && make build && make build-trainer && make run`
- `make train` (5 min capture is the simulator default; 30 min recommended)
- `make benchmark`
- Where to find each output file.

**Status:** **HAVE** in `README.md`, `Makefile`, and the `docs/superpowers/plans/` directory. Lift and trim.

## Appendix B — Full Benchmark Report (Example Run)

- Embed or include the latest `logs/benchmark/<run>/report.md` verbatim.

**Status:** **HAVE**.

## Appendix C — References

- Already compiled in [state_of_the_art.md](state_of_the_art.md) §7. Convert to the bibliography style required by the university (BibTeX entries are easy to generate from the same list).

---

## Suggested Writing Order

1. **Chapter 5 (Results)** — the numbers are already final; this is the easiest "real prose" to start with and the result of writing it tells you whether more experiments are needed.
2. **Chapter 2 (Background)** — lift heavily from `state_of_the_art.md`. Adds context for the reader.
3. **Chapter 3 (Methodology)** — anchored in the spec, easy to translate.
4. **Chapter 4 (Implementation)** — mostly tour of the repo.
5. **Chapter 6 (Discussion)** — the most demanding writing; do it after Results are written so you can refer to concrete numbers.
6. **Chapter 1 (Introduction)** and **Chapter 7 (Conclusion)** — short bookends, written last.

## Estimated Length

- Chapter 1: 4-6 pages
- Chapter 2: 12-18 pages (depending on figure count)
- Chapter 3: 12-16 pages (figures + tables of features and architecture)
- Chapter 4: 8-12 pages
- Chapter 5: 15-20 pages (lots of tables and plots)
- Chapter 6: 8-12 pages
- Chapter 7: 3-5 pages
- Appendices: 10-15 pages

**Total: ~70-100 pages** body, which is in the standard range for an MSc thesis in this field.

## Open Questions

These belong in the meeting with the advisor before significant writing starts:

1. **Romanian or English thesis text?** Code, references, and these draft documents are in English; the university may require Romanian. The existing material translates cleanly.
2. **Required structure.** Some institutions require specific chapter names ("Cercetări proprii", "Contribuții personale", "Concluzii"). Map the structure above to the local template.
3. **Scope of "compararea tool-urilor IDS open-source"** (from the meeting notes). The state-of-the-art chapter currently does an algorithmic comparison; if the advisor wants a *practical tool* comparison (e.g. Snort, Suricata, Zeek), that is a different table — Snort/Suricata/Zeek do not natively understand CAN frames, so the comparison would be qualitative and confined to discussing why none of them fits. Worth confirming.
4. **Co-author status of any supervisor or lab members** — affects author list and acknowledgements.

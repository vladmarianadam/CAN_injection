# R4 — Final Thesis Writing Plan

**Project:** Automotive CAN Bus Security — Detection and Prevention of Message Attacks
**Author:** Marian-Vladut ADAM (marian_vladut.adam@stud.acs.upb.ro)
**Advisors:** Prof. Dr. Ing. Adrian Răzvan DEACONESCU; Doc. Ing. Jan Alexandru VĂDUVA
**Institution:** University POLITEHNICA of Bucharest, Faculty of Automatic Control and Computers, Computer Science and Engineering Department
**Milestone trajectory:** R2 (open-source IDS comparison) → R3 (gateway IPS, Feb 2026) → **R4 (final thesis)**

This document plans the R4 final thesis. Companion documents in this folder:
- `R4_dossier.md` — all numbers, references, code snippets and figures, ready to lift into the manuscript.
- `R4_chapter_map.md` — chapter-by-chapter mapping of source files in the repo.

---

## 1. What R4 Is (and Is Not)

**R4 is the final Master's thesis** for the Computer Science and Engineering Department, expected length **70–100 pages** body + appendices. It is the comprehensive document that the defence committee will read. It is **not** another conference-style short paper — it must include:

- Detailed background and literature review (12–18 pages)
- Detailed methodology with all design decisions justified (12–16 pages)
- Detailed implementation walk-through, including the engineering pathologies discovered and resolved (8–12 pages)
- Results chapter with the **real measurements** that replaced the placeholders in R3 (15–20 pages)
- Discussion chapter that honestly addresses limitations and the per-stage tradeoffs (8–12 pages)
- Conclusion and future work (3–5 pages)
- Appendices (reproduce instructions, full benchmark report, additional plots, code listings as required)

R3 was a **19-page paper** with several "placeholder" tables. R4 fills in the placeholders with real data, expands narrative depth, and adds three substantial pieces of new material that postdate R3:

1. **The training-data duration sweep (5 min / 30 min / 2 h)** — a real empirical contribution; 5.5× FPR reduction at 2 h vs 30 min.
2. **The engineering-pathology chapter** — active-features mask, std floor, gateway-rebuild discipline, concurrent-gateway bug. These are reproducibility lessons rarely discussed in CAN-IDS papers.
3. **The cross-run variance characterisation** — three identical runs of the 2 h model show that stats-stage masquerade recall ranges from 80.84 % to 97.21 %. This is a methodology insight that calibrates how the thesis presents results.

---

## 2. Key Differences vs R3

| Aspect | R3 (Feb 2026) | R4 (Final Thesis) |
|---|---|---|
| Length | 19 pages | 70–100 pages |
| Style | Conference paper | Master's thesis (chapters, appendices) |
| Number tables | Many "placeholders" | **Real measurements** (`R4_dossier.md` §3-§5) |
| Benchmark runs analysed | 1 implicit run, 30 trials promised | **3 explicit reference runs of 2 h model + 2 reference runs of 30 min + 1 of 5 min** for the duration sweep |
| Open-source IDS comparison | Active part of evaluation (Snort/Suricata/Zeek + IPS) | **Background and related work** (the comparison code was removed from the testbed; the IDS comparison stays as historical R2 contextualisation; R4 focuses the evaluation on the three-stage IPS pipeline) |
| Training-data duration | Single 30-min capture | **Sweep (5 min / 30 min / 2 h) — Chapter 5 figure** |
| Bug-fix engineering narrative | Not discussed | **Dedicated chapter (4 or 5) — methodology lesson worth ~6 pages** |
| Cross-run variance | Reported as "30 trials" but not analysed | **Explicit variance analysis with ranges per attack class** |
| References | ~22 cited | **30+** (state_of_the_art.md has 18; R3 has 22; R4 should consolidate to ~35 with the new additions, see `R4_dossier.md` §10) |
| Language | English | English (academic norm; Romanian acceptable if required by department template) |

---

## 3. Chapter Structure (R4 thesis)

Drawn from `docs/thesis/thesis_structure.md` with updates from the work done since.

### Chapter 0 — Abstract, Acknowledgements, Table of Contents

- 300–400 word abstract (Romanian + English versions if required by the department template).
- Acknowledgements (advisor, lab, any external help).
- Standard front matter.

**Source:** None yet. Written last. Template: R3 abstract (page 1) is a good ~150-word version that expands cleanly to thesis length.

### Chapter 1 — Introduction (4–6 pages)

- 1.1 Motivation: automotive security context. Cite Miller & Valasek 2015, CAN injection keyless theft 2023 (Tindell), regulatory pressure (UN R155, ISO/SAE 21434).
- 1.2 Problem statement: CAN bus lacks authentication; what does "intrusion prevention" mean for an internal vehicle network?
- 1.3 Objectives (three): (a) compare IDS approaches applicable to CAN, (b) implement a working multi-stage IPS/IDS gateway, (c) produce reproducible performance reports.
- 1.4 Contributions: per-stage evaluation table; engineering hardening of LSTM-AE for synthetic-traffic pathologies; training-duration sweep; full reproducible Docker testbed.
- 1.5 Structure of the thesis (1 page).

**Source:** R3 §1 + `docs/thesis/methodology_validation.md` §1.

### Chapter 2 — Background and Related Work (12–18 pages)

- 2.1 CAN bus protocol — frame structure, arbitration, electrical layer note, **why no authentication**. R3 §2.1.
- 2.2 Attack taxonomy — six classes (R3 §2.2 + `state_of_the_art.md` §1).
- 2.3 Three IDS families — rule, statistical, ML (`state_of_the_art.md` §2; R3 §2.3-2.5).
- 2.4 LSTM autoencoders for sequence anomaly detection — short tutorial; **CANnolo as direct anchor** (Longari 2020).
- 2.5 Open-source NIDS tools and CAN adaptation — Snort, Suricata, Zeek. (Historical R2 contextualisation; the thesis no longer evaluates these but they are part of the comparative narrative.)
- 2.6 Public CAN datasets — HCRL, ROAD, CAN-MIRGU, SynCAN, CrySyS, CICIoV2024 (`state_of_the_art.md` §3).
- 2.7 Evaluation metrics for highly imbalanced data — precision/recall/F1/MCC; why ROC misleads on CAN (`state_of_the_art.md` §4 + R3 §5.2).
- 2.8 Threat actors and physical attacks — Miller & Valasek, WeepingCAN (Cho & Shin 2016), keyless theft.

**Source:** 80 % reusable from `state_of_the_art.md` + R3 §2.

### Chapter 3 — Methodology (12–16 pages)

- 3.1 Two-segment gateway architecture (R3 §3.1, figure of vcan0 → IPS → vcan1).
- 3.2 Three-stage detection pipeline (R3 §3.2; rules → stats → ML, with diagrams).
- 3.3 IPS vs IDS enforcement modes; safety override for brake/steering/airbag IDs (R3 §3.3).
- 3.4 ECU simulator design (R3 §4.1; 3 domains, 45 CAN IDs, jitter model).
- 3.5 Attack generator design (R3 §4.2; six attack classes table).
- 3.6 Feature engineering for the ML stage — 16-dim feature vector, 20-frame window (`methodology_validation.md` §2.3).
- 3.7 LSTM autoencoder architecture and training (R3 §4.5 + `methodology_validation.md` §2.2).
- 3.8 Active-features mask + std floor (`methodology_validation.md` §2.4) — **non-standard contribution worth a half-page**.
- 3.9 Validation-set threshold calibration + FPR guardrail (`methodology_validation.md` §2.5).
- 3.10 Experimental protocol — three-phase (baseline / attack / observation), per-attack ground-truth JSON files, 3 reference runs (R3 §5.1).
- 3.11 Evaluation metrics — TP/FP/FN/TN per (detector, attack), precision/recall/F1; honesty about why we don't report MCC (imbalance makes it hard to compute consistently across stages).
- 3.12 Reproducibility — Docker compose, `make` targets, per-run artefact directory.

**Source:** 70 % from R3 §3-4 and `methodology_validation.md`. ~30 % new prose around the engineering decisions.

### Chapter 4 — Implementation (8–12 pages)

- 4.1 Software stack — Python 3.11, PyTorch (CPU only), ONNX Runtime, python-can, Docker Compose, pytest.
- 4.2 Repository layout — `attack_generator/`, `ecu_simulator/`, `ips_gateway/`, `analysis/`, `common/`, `tests/`, `experiments/long-capture/`.
- 4.3 The training pipeline — Dockerfile.train (CPU-only wheel, 1.27 GB), capture script, training script, ONNX export.
- 4.4 Runtime IPS — three detectors composed sequentially, latency considerations.
- 4.5 Benchmark orchestrator (`benchmark.py`) — four scenarios, attack thread, gateway pause guard, per-scenario artefact layout.
- 4.6 Reporting and visualisation — `detection_metrics.py`, `plot_results.py`, `benchmark_report.py`; what each plot shows.
- 4.7 Reproducibility recipe — `make setup → build → build-trainer → train → benchmark`.
- 4.8 Testing infrastructure — 34 unit tests across 8 files (`tests/`).

**Source:** Repo + `docs/thesis/inventory.md`.

### Chapter 5 — Experimental Results (15–20 pages)

**This is the chapter where R3's placeholders are replaced with real numbers.**

- 5.1 Experimental setup — host hardware (record specs in `R4_dossier.md` §11), container versions, run procedure.
- 5.2 Scenario comparison table (4 scenarios × scenario metrics). Live data from `logs/benchmark/20260516_084606/report.md`.
- 5.3 Detection performance per attack — precision/recall/F1 matrix for the canonical run + cross-run averages and ranges. **Real numbers in `R4_dossier.md` §3**.
- 5.4 Per-stage analysis — bar chart: detection rate per (attack, detector). PNG: `logs/benchmark/20260516_084606/figures/detection_rate_per_attack.png`.
- 5.5 ROC curve for the ML detector. PNG: `logs/benchmark/20260516_084606/figures/roc_ml.png`. Discuss AUC and the deployed-threshold marker.
- 5.6 Latency analysis — CDF plot. PNG: `logs/benchmark/20260516_084606/figures/latency_cdf.png`. Honest about x86/Docker setup.
- 5.7 Resource usage — CPU and memory per scenario, real numbers from `R4_dossier.md` §6.
- 5.8 **Effect of training duration — the 5 min / 30 min / 2 h sweep.** Plot: `experiments/long-capture/figures/fpr_vs_training_duration.png`. Data: `experiments/long-capture/figures/fpr_vs_training_duration.csv`. Discuss the threshold-rises-with-data finding.
- 5.9 Cross-run variance characterisation — three identical 2 h-model runs; rules stage stable, stats stage variable. **Honest range-not-point reporting** is a methodology contribution.
- 5.10 Limitations of the experimental setup — synthetic traffic, single-host testbed, no physical CAN bus, no public-dataset transfer.

**Source:** 90 % from `logs/benchmark/20260516_084606/report.md` + `inventory.md` §5 + `R4_dossier.md` §3-§6.

### Chapter 6 — Discussion (8–12 pages)

- 6.1 Where each detector stage shines — direct from the per-stage table.
- 6.2 Does ML add value? — honest answer. Rules+stats cover the high-rate attacks completely; ML adds modest value on replay; stats stage is the strongest detector for masquerade.
- 6.3 The training-data problem — synthetic vs real, how much benign capture is enough (the §5.8 finding). Cite ROAD (3.5 h) and CAN-MIRGU (17 h) for scale comparison.
- 6.4 Engineering pathologies and their resolutions — active-features mask, std floor, gateway-image-rebuild discipline, concurrent-gateway bug. Each is one paragraph. **Reproducibility lessons rarely documented in published work.**
- 6.5 Threat model coverage — what the testbed catches, what it cannot (physical-layer attacks like WeepingCAN, ECU compromise without bus visibility, side-channel timing).
- 6.6 IDS vs IPS deployment tradeoff (R3 §3.3 expanded with the real numbers from §5.3).
- 6.7 Comparison with the state of the art — small-scale recap; how this work compares to CANnolo, ROAD-based evaluations, CAN-MIRGU benchmarking studies. Acknowledge the simulator-vs-real gap.

**Source:** ~50 % new prose; rest from `methodology_validation.md` §3 and `review_report_v2.md` §3 (strengths) and §8 (defence-ready claims).

### Chapter 7 — Conclusion and Future Work (3–5 pages)

- 7.1 Summary of contributions.
- 7.2 Future work:
  1. Train and test against ROAD or CAN-MIRGU for generalisation.
  2. Per-ID thresholds for the ML stage (safety-critical IDs tighter).
  3. Online learning / model update strategies.
  4. Hardware-level deployment (FPGA, ECU port).
  5. Comparison with published baselines (CANnolo retrained on this dataset).
  6. Capture-duration sweep beyond 2 h to find the plateau.
- 7.3 Closing reflection — what the work demonstrated, what it doesn't (yet) prove.

**Source:** R3 §9 + `review_report_v2.md` §5 P2 list.

### Appendix A — Repository and Reproduction Instructions

- `make` targets, `docker-compose` services, prerequisites, end-to-end recipe.
- **Source:** `README.md` + `Makefile`.

### Appendix B — Full Benchmark Report (Example Run)

- Embed `logs/benchmark/20260516_084606/report.md` verbatim.

### Appendix C — Reference Benchmark Numbers (Cross-Run)

- 3 runs of the 2 h model + 1 run each of 30 min and 5 min — table per attack.
- **Source:** `R4_dossier.md` §3.

### Appendix D — Engineering Lessons Log

- Active-features mask, std floor, FPR guardrail.
- Gateway-image rebuild discipline.
- Attack-generator image rebuild — same lesson, different image.
- Concurrent-gateway bug (the original "socketcan loopback" hypothesis was wrong; real cause was two gateways).
- Timezone bug in detection_metrics (UTC vs local).
- Active features = 14/16 because byte 6, 7 are always zero in the simulator.
- **Source:** `review_report.md`, `review_report_v2.md`, `R4_dossier.md` §8.

### Appendix E — Complete References

- Consolidated bibliography (~35 entries).
- **Source:** `state_of_the_art.md` §7 + R3 references + new additions.

---

## 4. Writing Order Recommendation

1. **Chapter 5 (Results) first.** All numbers are final; writing this validates that no more experiments are needed. Estimated 8–12 hours of writing time.
2. **Chapter 2 (Background).** Largest single section. Heavily reusable from `state_of_the_art.md`. 6–8 hours.
3. **Chapter 3 (Methodology).** Heavily reusable from `methodology_validation.md` and R3 §3-4. 5–7 hours.
4. **Chapter 4 (Implementation).** Mostly repo tour. 4–5 hours.
5. **Chapter 6 (Discussion).** Hardest writing; needs polished prose and judgment. Do this **after** the empirical chapters so you can refer to concrete numbers. 6–8 hours.
6. **Chapter 1 (Introduction)** and **Chapter 7 (Conclusion).** Short bookends, written last. 3–4 hours each.
7. **Abstract + acknowledgements + ToC + appendix assembly.** Final week. 4–6 hours.

**Total writing time estimate: 35–55 hours over 2–3 weeks** if working ~3 hours/day.

---

## 5. Open Questions for the Advisor

1. **Language of the thesis.** Romanian or English? `docs/thesis/state_of_the_art.md` and `methodology_validation.md` are in English. Translation is a 4–6 hour effort if required.
2. **Department thesis template.** Are there required chapter names (e.g., "Cercetări proprii", "Concluzii și contribuții personale") or a LaTeX class? `R4_dossier.md` §11 should record the answer once known.
3. **Scope of the Snort/Suricata/Zeek comparison.** R3 evaluated them. The code was removed from the testbed in commit `da26205`. Two options:
   - (a) Keep the comparison as historical Related Work (Chapter 2) and explain why the focus shifted to the gateway IPS — the cleanest narrative.
   - (b) Re-add the comparison to the evaluation by re-implementing the UDP encapsulation bridge — significant work for marginal benefit; only do this if the advisor strongly insists.
4. **MCC versus precision/recall/F1.** R3 promised MCC. Our current `detection_metrics.py` reports precision/recall/F1 but not MCC. Adding MCC is a 10-line change. Should we? (Recommendation: yes, for parity with R3 promise.)
5. **Real-vehicle data.** Should we attempt to evaluate on ROAD or CAN-MIRGU before submission, or list it explicitly as future work? See `review_report_v2.md` §5 P2 #9.
6. **Word count / page count expectation.** University-specific. Default plan above targets 70–100 pages.

---

## 6. Deliverables Checklist (Before Submission)

- [ ] All chapter prose written
- [ ] Real measurements in every table (no R3 placeholders surviving)
- [ ] All 4 PNG figures (latency CDF, detection rate, FPR per detector, ROC) included
- [ ] FPR-vs-training-duration figure included as a key Discussion-chapter figure
- [ ] Bibliography consolidated (~35 entries, BibTeX preferred)
- [ ] Appendices assembled
- [ ] Repository link / DOI present (GitHub or Zenodo)
- [ ] Reproduction recipe verified on a clean checkout
- [ ] Slide deck for defence (15–20 slides)
- [ ] Romanian and English abstracts (if required)
- [ ] Plagiarism check passed

---

## 7. Risks and Mitigations

| Risk | Mitigation |
|---|---|
| Writing block on the Discussion chapter | Do Chapter 5 first; Chapter 6 becomes a structured commentary on the numbers |
| Advisor wants Romanian — translation overhead | Maintain a single English source; translate at the end with help of LaTeX-compatible bilingual templates |
| Late discovery of a new bug | The `review_report_v2.md` is comprehensive; only run new experiments if a new finding actually shifts a thesis claim |
| Defense committee asks about real-vehicle data | Future-work section is honest about this; offer to extend post-defence |
| Reproducibility broken by environment drift | The Docker setup is self-contained; the `make` recipe is the canonical path |

---

## 8. What's in This Folder

- `R4_writing_plan.md` — **this file**.
- `R4_dossier.md` — exhaustive information dossier: numbers, references, code, figures, bugs.
- `R4_chapter_map.md` — per-chapter mapping to source files in the repository.

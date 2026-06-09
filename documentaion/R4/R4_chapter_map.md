# R4 — Chapter Map (per-chapter source files in the repo)

For each chapter of the R4 thesis, this file lists:
- Source files already in the repository
- Specific numbers/figures/snippets to lift
- New writing required

Use alongside `R4_writing_plan.md` (the plan) and `R4_dossier.md` (the data).

---

## Chapter 0 — Abstract & Acknowledgements

| Item | Source |
|---|---|
| Short abstract template | R3 paper p.1 (`documentaion/R3/Master - AC - R3 - Report - ADAM Marian Vladut.pdf`) — expand from ~150 to ~350 words |
| Romanian abstract | Translate at the end |
| Acknowledgements | New writing |

---

## Chapter 1 — Introduction

| Subsection | Source files |
|---|---|
| §1.1 Motivation | R3 §1; `docs/thesis/state_of_the_art.md` §1 |
| §1.2 Problem statement | R3 §1, paragraph 2-3 |
| §1.3 Objectives | R3 §1 closing + new "evaluate IPS, not just IDS" framing |
| §1.4 Contributions | `R4_dossier.md` §1 + `methodology_validation.md` §1 |
| §1.5 Thesis structure | New writing (~1 page); enumerate the chapters |

**New writing required:** all of §1.4 and §1.5; rest is light editing of R3.

---

## Chapter 2 — Background and Related Work

| Subsection | Source files | New writing |
|---|---|---|
| §2.1 CAN protocol | R3 §2.1; add diagram of CAN frame format (TikZ) | Some |
| §2.2 Attack taxonomy | R3 §2.2; `state_of_the_art.md` §1 | None (lift) |
| §2.3 Three IDS families | `state_of_the_art.md` §2; R3 §2.3–2.5 | None (lift) |
| §2.4 LSTM autoencoders primer | Brief tutorial (figure: encoder→latent→decoder); cite CANnolo (Longari 2020) | Yes — ~1 page |
| §2.5 Open-source NIDS — historical R2 narrative | R3 §2.4; `R4_dossier.md` §13 has the framing prose | Yes — ~1 page |
| §2.6 Public CAN datasets | `state_of_the_art.md` §3 | None (lift) |
| §2.7 Evaluation metrics | `state_of_the_art.md` §4; R3 §5.2 | Small extension on why ROC is reported |
| §2.8 Threat actors / physical attacks | Miller & Valasek 2015, Cho & Shin 2016, Tindell 2023 | Yes — ~0.5 page |

**Estimated reuse:** ~80 % from existing docs.

---

## Chapter 3 — Methodology

| Subsection | Source files | New writing |
|---|---|---|
| §3.1 Two-segment gateway | R3 §3.1; redraw Figure 1 in TikZ | Light edits |
| §3.2 Three-stage pipeline | R3 §3.2; flow diagram of rules→stats→ML | Light edits |
| §3.3 IPS vs IDS modes + safety override | R3 §3.3 | None |
| §3.4 ECU simulator | R3 §4.1; `common/can_id_sheet.py` for the 45-ID list; `ecu_simulator/ecu_process.py` for the jitter model | Light edits |
| §3.5 Attack generator | R3 §4.2; `R4_dossier.md` §5 for real frame counts; `attack_generator/attacks/*.py` for class designs | Light edits |
| §3.6 Feature engineering | `methodology_validation.md` §2.3; `ips_gateway/detectors/feature_extractor.py`; `R4_dossier.md` §12.4 for the snippet | Some — explain the 16 features one-by-one |
| §3.7 LSTM-AE architecture + training | R3 §4.5; `ips_gateway/models/train_lstm_ae.py`; `methodology_validation.md` §2.2 | Some — add a figure of the network |
| §3.8 Active-features mask + std floor | `methodology_validation.md` §2.4; `R4_dossier.md` §8.1 (full narrative) + §12.2 (snippet) | Yes — ~0.5 page; non-standard contribution worth highlighting |
| §3.9 Validation-set threshold + FPR guardrail | `methodology_validation.md` §2.5; `R4_dossier.md` §12.3 (snippet) | Light edits |
| §3.10 Experimental protocol | R3 §5.1; the three-phase timing diagram | Light edits |
| §3.11 Evaluation metrics computed | R3 §5.2; `analysis/scripts/detection_metrics.py` for definitions | Light edits |
| §3.12 Reproducibility | `Makefile`; `README.md`; `docker-compose.yml` | Light writing — recipe enumeration |

**Estimated reuse:** ~70 % from existing files; ~30 % new prose around design decisions.

---

## Chapter 4 — Implementation

| Subsection | Source files | New writing |
|---|---|---|
| §4.1 Software stack | `Dockerfile.train`; `ips_gateway/Dockerfile`; `requirements.txt` files | New — ~0.5 page listing versions |
| §4.2 Repository layout | `inventory.md` §1 + `tree` output (curated) | New — ~1 page narrative |
| §4.3 Training pipeline | `R4_dossier.md` §4; `train_lstm_ae.py` walk-through | Some — show data flow |
| §4.4 Runtime IPS | `gateway.py`; `R4_dossier.md` §12.1 (snippet) | Some — short prose around the snippet |
| §4.5 Benchmark orchestrator | `analysis/scripts/benchmark.py`; `R4_dossier.md` §12.5 (concurrent-gateway snippet) | Some |
| §4.6 Reporting + visualisation | `detection_metrics.py`, `plot_results.py`, `benchmark_report.py` | Some — what each script produces |
| §4.7 Reproduction recipe | `Makefile`; `README.md`; image-rebuild discipline | Yes — distill the lessons of `R4_dossier.md` §8.4 |
| §4.8 Testing infrastructure | `tests/` directory; `R4_dossier.md` §7.1 | Some — enumerate the 34 tests by purpose |

**Estimated reuse:** ~60 %; ~40 % new prose for the tour of the repo.

---

## Chapter 5 — Experimental Results (THE chapter where R3 placeholders disappear)

| Subsection | Source files | New writing |
|---|---|---|
| §5.1 Setup | Host hardware specs (TODO in `R4_dossier.md` §11); Docker / Python versions | Yes — short |
| §5.2 Scenario comparison table | `logs/benchmark/20260516_084606/report.md`; `R4_dossier.md` §3.1 | None (lift) |
| §5.3 Per-attack precision/recall/F1 | `logs/benchmark/20260516_084606/detection_metrics.json`; `R4_dossier.md` §3.2 | Light prose |
| §5.4 Per-stage analysis | `figures/detection_rate_per_attack.png` (already drawn) + `figures/fpr_per_detector.png`; `R4_dossier.md` §3.2 | Yes — prose interpretation |
| §5.5 ML ROC curve | `figures/roc_ml.png` (already drawn) | Yes — prose around AUC, deployed-threshold marker |
| §5.6 Latency analysis | `figures/latency_cdf.png` (already drawn) | Yes — prose around p99 and Docker honesty |
| §5.7 Resource usage | `R4_dossier.md` §6 | Light prose |
| §5.8 **Training-data duration sweep** | `experiments/long-capture/figures/fpr_vs_training_duration.png`; `R4_dossier.md` §4.1 | Yes — this is a key chapter contribution, ~2 pages of prose |
| §5.9 **Cross-run variance** | `R4_dossier.md` §3.3 (the 3-run table); new figure required: bar chart with error bars per attack | Yes — methodology insight, ~1 page |
| §5.10 Limitations | `methodology_validation.md` §3 Weaknesses; `review_report_v2.md` §4.3 latency framing | Light edits |

**Estimated reuse:** ~90 % data; ~10 % prose writing (~8 pages of writing for a 15–20 page chapter).

---

## Chapter 6 — Discussion

| Subsection | Source files | New writing |
|---|---|---|
| §6.1 Where each stage shines | `R4_dossier.md` §3 best-stage column | All new — ~1.5 pages |
| §6.2 Does ML add value? | `R4_dossier.md` §3 ML column + replay/masquerade analysis | All new — ~1.5 pages |
| §6.3 How much benign data is enough? | §5.8 + `methodology_validation.md` §2.7 (already written) | Some (lift §2.7) |
| §6.4 Engineering pathologies | `R4_dossier.md` §8 (full narrative); `review_report.md` §4-5; `review_report_v2.md` §4 | Yes — synthesise into ~2 pages |
| §6.5 Threat model coverage | `methodology_validation.md` §3; plus Cho & Shin WeepingCAN reference | All new — ~1 page |
| §6.6 IDS↔IPS tradeoff | `methodology_validation.md` §2.6; R3 §3.3 + new real numbers | Some |
| §6.7 vs state of the art | `methodology_validation.md` §3; `R4_dossier.md` §10 | All new — ~1.5 pages |

**Estimated reuse:** ~40 %; ~60 % new prose. This is the chapter that benefits most from the lived experience of the engineering work.

---

## Chapter 7 — Conclusion and Future Work

| Subsection | Source files | New writing |
|---|---|---|
| §7.1 Summary of contributions | R3 §9 + `methodology_validation.md` §4 | Some |
| §7.2 Future work | R3 §9; `review_report_v2.md` §5 (P0/P1/P2/P3 lists) | Most (~1 page) — pick top 5-6 items |
| §7.3 Closing | New | Yes — honest reflection |

---

## Appendices

| Appendix | Source |
|---|---|
| A Reproduction instructions | `README.md`, `Makefile` |
| B Full benchmark report | `logs/benchmark/20260516_084606/report.md` |
| C Cross-run numbers | `R4_dossier.md` §3.3 |
| D Engineering lessons log | `R4_dossier.md` §8 |
| E References | `R4_dossier.md` §10 |
| F Code listings | `R4_dossier.md` §12 |

---

## File-to-Chapter Reverse Index

For each existing file, where in R4 it gets cited.

| File | Used in chapters |
|---|---|
| `docs/thesis/state_of_the_art.md` | Ch 2 (all subsections); Ch 6 §6.7 |
| `docs/thesis/methodology_validation.md` | Ch 3 §3.6–§3.9; Ch 6 §6.3, §6.6, §6.7 |
| `docs/thesis/thesis_structure.md` | Outline only (this map supersedes it) |
| `docs/thesis/inventory.md` | Ch 4 (all); Ch 5 §5.1 (counts) |
| `docs/thesis/review_report.md` | Ch 6 §6.4 |
| `docs/thesis/review_report_v2.md` | Ch 6 §6.4; Ch 7 §7.2 |
| `documentaion/R3/...Report.pdf` (R3 paper) | Ch 1, Ch 2, Ch 3, Ch 4 (basis text); Appendix B (R3 paper as historical reference) |
| `experiments/long-capture/README.md` | Ch 3 §3.7 (long-capture protocol); Ch 5 §5.8 |
| `experiments/long-capture/figures/fpr_vs_training_duration.png` | Ch 5 §5.8; Ch 6 §6.3 |
| `experiments/long-capture/figures/fpr_vs_training_duration.csv` | Ch 5 §5.8 data citation |
| `logs/benchmark/20260516_084606/report.md` | Appendix B (verbatim); Ch 5 (numbers) |
| `logs/benchmark/20260516_084606/figures/*.png` | Ch 5 figures |
| `docs/superpowers/specs/2026-05-10-...-design.md` | Ch 4 §4.6 reference |
| `docs/superpowers/plans/2026-05-10-...-plan.md` | Reproducibility appendix reference |
| `docs/superpowers/specs/2026-05-16-...-design.md` | Ch 6 §6.4 reference |

---

## Per-Chapter Page-Count Plan

| Chapter | Target pages | Effort estimate |
|---|---|---|
| 0 (front matter) | 5 | Day 12 (last) |
| 1 Introduction | 4–6 | Day 11 |
| 2 Background | 12–18 | Days 2-4 |
| 3 Methodology | 12–16 | Days 5-7 |
| 4 Implementation | 8–12 | Day 8 |
| 5 Results | 15–20 | **Day 1** (most prepared, do first) |
| 6 Discussion | 8–12 | Days 9-10 |
| 7 Conclusion | 3–5 | Day 11 |
| Appendices | 10–15 | Day 12 |
| **Total** | **77–109** | **~12 working days at 3-4 h/day** |

If on a tight schedule, the minimum-viable thesis is **70 pages** that covers Chapters 1–7 with the appendices kept lean.

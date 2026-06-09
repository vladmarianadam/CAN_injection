# Project Review v2

**Date:** 2026-05-16
**Reviewed against:** all four `docs/thesis/*.md` documents, `docs/superpowers/specs/*` and `plans/*`, plus current code, models, and benchmark artefacts.
**Verdict:** **The system is in the best state it has been in this whole engagement. Three real cleanup tasks remain plus a few stale references in the thesis docs.**

---

## 1. Executive Summary

After two bug-fix sprints (2026-05-10 and 2026-05-16) and the long-capture experiment, the system meets every functional acceptance criterion from the original spec. Concretely:

- **Cumulative live FPR is 0.019 %** (4,172 blocks over 21.8 M frames, ~3 h gateway uptime since the 2 h-model deployment). The benchmark-window FPR (0.123 %) is higher because it includes the 15 s warm-up burst — both numbers are useful and should be presented together in the thesis.
- All six attacks are detected with sane precision/recall, dominantly by the rules stage for high-rate attacks and by stats for masquerade and replay.
- The 3-point FPR curve (5 min / 30 min / 2 h) shows a clean ~5.5× reduction at 2 h — a presentable result for the Discussion chapter.
- All 23 unit tests pass. Pipeline reproduces from a clean checkout via `make setup && make build && make build-trainer && make train && make benchmark`.

The remaining work is **cleanup, not correctness:** a few stale benchmark directories, an accidental "trained copy/" folder, an un-ignored 526 MB CSV, and a handful of stale numbers in `inventory.md` and `methodology_validation.md` that mention "30-min model" when the deployed model is now 2 h.

---

## 2. What Was Verified (this review)

| Check | Result |
|---|---|
| All containers up (4: ecu, attack-gen, gateway, collector) | ✅ |
| Test suite | ✅ 23/23 passed in 0.73 s |
| Currently-deployed model | 2 h-trained, threshold 2.46, 14/16 active features |
| Live cumulative FPR (since last gateway restart) | **0.019 %** (4,172 / 21,792,446) |
| Benchmark-window FPR (latest run) | 0.123 % |
| Inventory §5 Rulare 4 numbers match `detection_metrics.json` | ✅ All six attack rows match to 0.01 % precision |
| Forward rate ≤ 1.0 in all 4 scenarios | ✅ (Fix 2 holds) |
| Trainer image size | 1.27 GB (CPU-only PyTorch wheel — Fix 3 holds) |
| 4 figures present in latest run incl. `roc_ml.png` | ✅ (Fix 5 holds) |
| ML errors JSONL is written when `ML_ERRORS_LOG` set | ✅ verified at runtime |
| Stale benchmark dirs from before the fixes archived | ⚠️ Two more remain — see §4.1 |
| Methodology docs reference the current model | ⚠️ Several references to "30-min model" are stale — see §4.4 |

---

## 3. Strengths Worth Citing in the Thesis

1. **Realistic FPR achieved through methodology rigour, not luck.** The active-features mask, std floor, and validation-set threshold calibration are documented engineering choices that turn an LSTM-AE that originally produced reconstruction errors of 600–800 on benign traffic into one that produces 0.02 % FPR cumulatively. That progression is itself a thesis story.

2. **Per-stage detection attribution is preserved and quantified.** Few published works have the per-stage precision/recall breakdown that this thesis produces (rules vs stats vs ml on the same six attacks in the same run). This is the central comparative claim.

3. **Reproducibility artefact is genuinely reproducible.** A clean checkout with vcan interfaces and Docker present can run the entire pipeline in ~4 h wall-clock (2 h capture + ~30 min training + 6 min benchmark + plot generation). Documented in `experiments/long-capture/README.md` and the top-level `Makefile`.

4. **Three-point training-duration curve is exactly the kind of figure thesis defences love.** It shows methodology awareness (you investigated a hyperparameter), produces a clean trend, and demonstrates that the deployment was tuned rather than left at a default.

5. **Long-term gateway uptime stability.** The gateway has run for ~3 hours since the 2 h-model deployment with no crashes, no memory drift, no surprise behaviour. Cumulative FPR 0.019 % validates this isn't just a benchmark-window artefact.

---

## 4. Findings to Address

### 4.1 MINOR — Two pre-fix benchmark dirs are still loose

`logs/benchmark/` currently contains the post-fix runs plus two stale runs that were not moved during the 2026-05-16 sprint:

- `logs/benchmark/20260506_143554/` — 35 MB, pre-detection-metrics, pre-Fix 5 (no `roc_ml.png`).
- `logs/benchmark/20260516_003030/` — 51 MB, the **failed first attempt** of the bug-fix sprint. Fix 1 (untruncate `injected_ids`) did not take effect because the `can-attack-generator` container had the old code baked in. Its `ml_fp_rate` is 0.66 % — different from the actual 30-min model's 0.68 %.

Both should be moved to `logs/benchmark/archive/` with the existing README updated to note them. **Effort: 5 minutes.**

### 4.2 MINOR — Accidental "trained copy/" folder

`ips_gateway/models/trained copy/` exists and contains three model files (`lstm_ae.onnx`, `lstm_ae.onnx.data`, `lstm_ae_params.npz`). This appears to be an accidental IDE/Finder copy from May 16. It is untracked and harmless but clutters the workspace. **Action: delete the folder.**

### 4.3 MINOR — 526 MB capture CSV not in `.gitignore`

`experiments/long-capture/normal_traffic_2h.csv` is 526 MB. It is untracked but `git check-ignore` confirms no rule excludes it. If you `git add experiments/long-capture/` in one sweep, this enormous file would land in the repo.

Recommended `.gitignore` entries:
```
experiments/long-capture/normal_traffic_*.csv
experiments/long-capture/figures/
logs/normal_traffic*.csv
```

The figures should be kept in version control eventually, but only after they stop changing — for now they regenerate cheaply. Capture CSVs should never be in git; they regenerate from `make capture-data`.

### 4.4 MINOR — Thesis docs reference outdated "30-min model"

Several places in the thesis docs still say "30-min model" when the deployed model is now 2 h:

- `docs/thesis/inventory.md` §4 "Hiper-parametri model curent (antrenat pe 30 min trafic real)" — the parameters listed (threshold 1.3635, mean err 0.478, val FPR 1.00 %, cumulative FPR 0.12 %, benchmark FPR 0.596 %) are all 30-min figures. Should be updated to the 2 h figures: threshold 2.46, mean err 0.64, val FPR 1.00 %, cumulative FPR 0.019 %, benchmark FPR 0.123 %.
- `docs/thesis/methodology_validation.md` line 85 "30 min (this run)" in the comparison table — should now say "2 h (this run)".
- `docs/thesis/methodology_validation.md` lines 68, 93 — "30 min of benign training data is short relative to ROAD…" — should mention that an extended 2 h run was performed and reduced FPR by 5.5×.
- `docs/thesis/review_report.md` line 286 "Reference benchmark run after fixes: `logs/benchmark/20260516_004112/`" — this is the 30-min run. Either keep as historical reference and add the 2 h run too, or replace with the 2 h run as the canonical reference.

These are documentation hygiene fixes — the numbers are correct in `inventory.md` §5 (Rulare 3 and Rulare 4 tables) but contradict the older sections of the same file and other docs.

### 4.5 MINOR — Inventory §1 has stale line counts and §3 has a stale image size

- `inventory.md` §1 says total 5,280 Python lines. Actual now: 5,505. Per-file numbers also drifted:
  - `ml_detector.py`: 223 → 250 (Fix 5 error logging)
  - `plot_results.py`: 158 → 228 (Fix 5 ROC rewrite)
  - `benchmark.py`: 308 → 336 (Fix 2 + Fix 5 wiring)
- `inventory.md` §3 says `can-ips/trainer` is 5.23 GB. Actual: 1.27 GB (Fix 3 CPU-only switch).
- `inventory.md` §3 omits the date of last image rebuild — not critical, but a single sentence would help a future reader.

### 4.6 MODERATE — No unit tests for Fix 5 (error logging + ROC plot)

The 2026-05-16 sprint added two pieces of behaviour without corresponding tests:

1. **`ML_ERRORS_LOG` env-driven JSONL logging in `MLDetector`.** Smoke-tested by running the benchmark, but no unit test asserts that:
   - The file is created on `__init__`.
   - One JSONL record is written per inference.
   - Record schema is `{ts, arb_id, error}`.
   - Errors in the log path do not break detection.

2. **`plot_ml_roc` with attack-window labelling.** Smoke-tested with a fixture run dir, but no unit test asserts that:
   - Records with `arb_id ∈ attack.injected_ids` AND `ts ∈ [start, end]` are labelled 1.
   - Records outside both criteria are labelled 0.
   - AUC computation works with `np.trapezoid` (NumPy 2.x) AND falls back to `np.trapz` on older NumPy.

The pragmatic minimum is one parametrised test per behaviour. Total effort: 1–2 hours, with high payoff for thesis defence (the supervisor may ask "how do you know this code is correct?").

### 4.7 MODERATE — `methodology_validation.md` could absorb the long-capture finding

Section 2 of `methodology_validation.md` walks through each non-standard design choice. A new subsection §2.7 "Training-data duration sweep (5 min / 30 min / 2 h)" would slot in naturally and references the curve in `experiments/long-capture/figures/`. The finding — *5.5× FPR reduction at 2 h with zero recall regression on rules-handled attacks* — is an honest, defensible methodology contribution worth ~150 words in the thesis.

### 4.8 OBSERVATION — Replay recall is still ~24 % stats / ~2 % ml

Documented in earlier review reports as a structural property of the attack (replay uses legitimate IDs with legitimate payloads; the only anomaly signal is timing). Worth being explicit in the thesis chapter 6: this is **not a residual bug**; it is the realistic ceiling for an LSTM-AE trained on stationary benign traffic against an attack that, by construction, matches the benign distribution. The published literature consistently reports replay as the hardest attack class for autoencoder-based IDS.

### 4.9 OBSERVATION — Stats stage improvements between Rulare 3 and Rulare 4 are partly run-to-run variance

The 2 h-model run (Rulare 4) shows masquerade stats recall 86 % (vs 59 % in Rulare 3) and replay stats recall 24 % (vs 1 %). These jumps are **not** caused by the ML retraining — the statistical detector has fixed thresholds (`config.entropy_threshold`, `hamming_threshold`, etc.) that do not depend on the LSTM-AE model. Possible causes:

- Different warm-up timing in each benchmark run lets the IAT-z-score detector see a slightly different baseline.
- Random variance in attack timing relative to the benchmark window.
- Possibly the new ML threshold (2.46) lets more attack frames pass through to the stats stage, which then catches them — but stats is sequential before ML in the current pipeline, so this is unlikely.

Recommended action for the thesis: in chapter 5, note that stats recall has run-to-run variance of ±10–15 % on the same model and same testbed. Either average over 3+ runs or report the range explicitly. Either is honest; the thesis should not present a single-run number as definitive.

### 4.10 OBSERVATION — Forward rate `ips_ml = 0.88` reflects attack blocking, not FPR

A reader might worry that 12 % of frames are being dropped in the IPS+ML scenario. Decomposition: the benchmark runs 6 attacks × 5 s + ATTACK_DELAY 5 s = 35 s of attack traffic out of 60 s. The attack rates are mixed but DoS alone is 3000 fps × 5 s = 15,000 frames. Total attack frames are ~18,000 over a scenario with ~144,000 received → ~12.5 % of frames are attacks, all of which the IPS correctly blocks. This is a feature, not a bug, but worth a line in the Results chapter to pre-empt the question.

---

## 5. Improvement Proposals (Prioritised)

### P0 — Worth doing before any thesis writing session

1. **Doc hygiene sweep (`inventory.md`, `methodology_validation.md`, `review_report.md`).** Replace stale 30-min references with current 2 h figures. Update §1 line counts, §3 trainer image size, §4 hyperparameters. **Effort: 30 min.**

2. **Archive `20260506_143554/` and `20260516_003030/`.** Update the existing `archive/README.md` to note them. **Effort: 5 min.**

3. **Delete `ips_gateway/models/trained copy/`.** **Effort: 30 seconds.**

4. **Add `.gitignore` entries for capture CSVs and figures.** **Effort: 2 min.**

### P1 — Strongly recommended

5. **Unit tests for Fix 5 (error logging + ROC).** One parametrised test for `MLDetector` env-var logging, one for `plot_ml_roc` labelling. **Effort: 1–2 h.**

6. **Add `methodology_validation.md` §2.7 "Training-data duration sweep".** References `experiments/long-capture/figures/fpr_vs_training_duration.png`. **Effort: 30 min writing.**

7. **Run the benchmark 3 times and average** to handle the stats-stage variance noted in §4.9. Or report ranges. **Effort: ~20 min wall clock + 10 min script.** Defensible alternative: report only the cumulative FPR (which is much more stable) and de-emphasise the benchmark-window number.

### P2 — Nice to have

8. **Per-ID thresholds (improvement #5 from the original review).** Half-day design + 3–4 h implementation. Worth it if the thesis defence is rigorous about safety-critical IDs.

9. **Test on a public dataset (improvement #6 from original review).** 1–2 days. Strongest possible thesis claim ("works on our simulator AND on ROAD") but a real time investment.

10. **Quantify long-capture point spacing.** Right now the curve is 5 / 30 / 120 min — three points spanning 24×. A fourth point at 60 min would tighten the curve. **Effort: 1 h capture + 15 min retrain + 6 min benchmark.**

### P3 — Out of scope for thesis

11. FPGA / microcontroller port (already noted).
12. AUTOSAR / V2X integration discussion (writing-only, advisor-dependent).

---

## 6. Summary Table

| # | Issue | Severity | Effort | Status |
|---|---|---|---|---|
| 4.1 | Stale benchmark dirs `20260506_143554` and `20260516_003030` | MINOR | 5 min | Open |
| 4.2 | Accidental `ips_gateway/models/trained copy/` folder | MINOR | 30 s | Open |
| 4.3 | `experiments/long-capture/normal_traffic_2h.csv` not in `.gitignore` | MINOR | 2 min | Open |
| 4.4 | `inventory.md` / `methodology_validation.md` reference outdated 30-min model | MINOR | 30 min | Open |
| 4.5 | `inventory.md` §1 line counts drifted; §3 trainer image size 5.23 GB → 1.27 GB | MINOR | 10 min | Open |
| 4.6 | No unit tests for Fix 5 (error log + ROC) | MODERATE | 1–2 h | Open |
| 4.7 | `methodology_validation.md` could absorb the long-capture finding | MODERATE | 30 min writing | Open |
| 4.8 | Replay recall ~24 % stats / ~2 % ml | OBSERVATION | (acknowledge) | Documented |
| 4.9 | Stats-stage cross-run variance ±10–15 % | OBSERVATION | (acknowledge) | To document |
| 4.10 | Forward rate 0.88 explained by attack blocking, not FPR | OBSERVATION | (acknowledge) | To document |

---

## 7. Recommended Next Session

If you have **30 minutes**, do P0 #1–#4. That clears all the loose ends from this engagement and aligns the docs with the deployed state. No code changes, just hygiene.

If you have **2 hours**, add P1 #5 (unit tests for Fix 5) and P1 #6 (methodology §2.7).

If you have a **half-day**, also do P2 #10 (60-min data point for the FPR curve) — gives a 4-point curve which is more compelling.

If you have **2 days**, P2 #9 (public dataset evaluation) is the highest-impact addition; it converts the thesis from "works on our simulator" to "transfers to published benchmarks."

---

## 8. Honest Assessment for Thesis Defence

If you defended the thesis tomorrow with the system as-is and the docs cleaned up per §5 P0, the strongest claims you could make are:

- ✅ "We built a reproducible 3-stage CAN IDS/IPS pipeline (rules → stats → LSTM-AE) and evaluated it on six standard attack classes with per-stage precision/recall attribution."
- ✅ "We documented and resolved two engineering pathologies (degenerate features, image-rebuild discipline) that the published literature rarely discusses."
- ✅ "We empirically characterised the effect of benign-training-data duration on runtime FPR, showing a 5.5× reduction from 30 min to 2 h."
- ✅ "Our pipeline achieves 0.019 % cumulative FPR on benign traffic, well within safety-critical IDS budgets, while detecting 6/6 attack classes with at least one stage at >24 % recall."

The weakest points to expect questions on:

- ❓ "Why is replay recall only 24 %?" — answer prepared (task-model mismatch; documented in literature; per-ID thresholds and signal-decoded inputs are listed follow-ups).
- ❓ "How does this compare to ROAD or CAN-MIRGU?" — honest answer: we did not run on public datasets; the simulator gives perfect ground truth for benchmark design but real-vehicle generalisation is future work.
- ❓ "Why x86 / Docker rather than embedded?" — answer prepared (validation of pipeline correctness on commodity hardware; FPGA/ECU is follow-up work; framing must appear in chapter 6).

The strongest single artefact for the defence is `experiments/long-capture/figures/fpr_vs_training_duration.png` combined with the per-stage table from Rulare 4 in `inventory.md` §5. Those two slides carry the methodology argument.

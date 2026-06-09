# Project Review Report

**Date:** 2026-05-16
**Reviewed against:** `docs/thesis/state_of_the_art.md`, `docs/thesis/methodology_validation.md`, `docs/thesis/thesis_structure.md`, `docs/thesis/inventory.md`, plus direct inspection of code, models, and benchmark artefacts.
**Verdict:** **Sound, with two real measurement bugs and one architectural observation that must be corrected before thesis submission.**

---

## 1. Executive Summary

The testbed works end-to-end and the methodology described in `methodology_validation.md` matches the implementation in code. The 3-stage detection pipeline (rules → stats → ML), the LSTM-AE training with active-features mask and validation-percentile threshold, the benchmark orchestrator with attack-thread integration, and the reporting pipeline (metrics + 4 plots + Markdown report) all function as documented. 23/23 unit tests pass; the gateway has been running for 5 days at 0.1% cumulative block rate on benign traffic.

However, three issues found during this review materially affect the numbers that would appear in the thesis if published as-is:

1. **CRITICAL — Fuzzing and replay attack recall is wildly underestimated** because the attack JSONs truncate `injected_ids` to 20 entries while the actual attacks use far more IDs. Real fuzzing recall is ≈ 96%, not the 1% reported. (§4.1)
2. **MAJOR — Throughput measurement on vcan1 is double-counted** due to socketcan loopback. All vcan1 fps figures and forward-rate percentages in the benchmark report are roughly 2× their true value. Detection metrics, FPR, and latency numbers are unaffected. (§4.2)
3. **MODERATE — Latency mean ≈ 1 ms** on x86 Docker compares to a published embedded target of 0.24 ms. The thesis should frame the testbed's latency numbers as "validation of pipeline correctness, not deployment-ready hardware performance." (§4.3)

The remainder of this report walks through what was verified, where the bugs are, and prioritised proposals to fix them.

---

## 2. Verification Matrix

| Claim from thesis docs | Source | Status | Notes |
|---|---|---|---|
| 3-stage pipeline (rules → stats → ML) | `methodology_validation.md` §1 | ✅ verified | 10 alert types in code, all 3 stages exercised in benchmark log |
| 16 hand-crafted features per window | `methodology_validation.md` §2.3 | ✅ verified | `feature_extractor.py:FEATURE_DIM = 16` |
| Window size 20 frames | `state_of_the_art.md` §5 | ✅ verified | `CANConfig.window_size = 20` |
| Active-features mask drops std<1e-3 features | `methodology_validation.md` §2.4 | ✅ verified | `STD_DEAD_THRESHOLD = 1e-3` in `train_lstm_ae.py:152`. 2/16 features dropped (indices 13, 14) in current model |
| Std floor 1e-2 | `methodology_validation.md` §2.4 | ✅ verified | `STD_FLOOR = 1e-2` in `train_lstm_ae.py:151` |
| Threshold from validation 99th percentile | `methodology_validation.md` §2.5 | ✅ verified | `calibrate_threshold` at line 196, returns 1.36 for current model |
| FPR guardrail aborts if val FPR > 10% | `methodology_validation.md` §2.5 | ✅ verified | `VAL_FPR_GUARDRAIL = 0.10`, `sys.exit(2)` at line 351 |
| Clip normalised inputs to ±10 | `methodology_validation.md` §2.4 (implied) | ✅ verified | `NORMALIZED_CLIP = 10.0` in `ml_detector.py` |
| npz contains mean, std, threshold, active_features | spec §5 | ✅ verified | `np.load(...).files = ['mean', 'std', 'threshold', 'active_features']` |
| ML FPR < 5% on benign traffic | spec acceptance | ✅ verified | Cumulative 0.1% over 5 days, 0.6% per 60 s benchmark window |
| Six attack classes implemented | `state_of_the_art.md` §1 | ✅ verified | injection, dos, fuzzing, replay, diagnostic, masquerade present in `attack_generator/attacks/` |
| Per-stage detection metrics computed | spec §4 | ⚠️ verified but **buggy** | See §4.1 |
| Latency CDF + 3 PNG plots generated | spec §4 | ✅ verified | All 3 PNGs in latest benchmark `figures/` dir |
| Reproducible single-directory artefact layout | spec §4 | ✅ verified | `logs/benchmark/<timestamp>/` self-contained |
| Capture from vcan0 (matches what MLDetector sees) | (decision during runtime fix) | ✅ verified | `capture-data` target uses `vcan0` |
| Trainer Docker image, no per-invocation pip install | spec §3 | ✅ verified | `can-ips/trainer` image 5.23 GB, builds once, reused |
| 23 unit tests pass | inventory §2 | ✅ verified | `pytest tests/` returns 23 passed |

---

## 3. What's Working Well

- **Pipeline integration is clean.** The four steps (capture → train → run → benchmark) compose through Make targets with no manual glue. A clean checkout could reproduce the run with three commands.
- **The active-features mask + std floor fix is doing its job.** Two of sixteen features (bytes 6 and 7 of payload, always zero) are dropped automatically. Without this, the ML stage produced reconstruction errors of 600–800 on benign traffic; with it, errors are 0.4–1.6.
- **Methodology documentation is honest about limitations.** `methodology_validation.md` explicitly acknowledges synthetic traffic, short capture, and the masquerade attack being simulated. This matters for thesis defensibility.
- **30-min model improves FPR over 5-min model** in cumulative runtime (0.5% → 0.12%) — a result that justifies the training-duration discussion in the thesis.
- **Detection coverage is the canonical six classes plus UDS**, which is broader than HCRL Car-Hacking (4 classes) and on par with CAN-MIRGU (6 classes) modulo physical verification.
- **Per-stage attribution is preserved**: every alert in the gateway log carries an alert-type prefix that maps cleanly to one of {rules, stats, ml}, enabling the per-stage precision/recall breakdown that few published works can produce.

---

## 4. Critical Findings

### 4.1 CRITICAL — Fuzzing and replay recall measurement is broken

**What is reported.** The benchmark report shows fuzzing recall ≈ 1%, replay recall ≈ 18%. These figures would, if published, severely misrepresent the system's actual detection capability.

**Root cause.** `attack_generator/attacks/fuzzing_attack.py:execute()` and `attack_generator/attacks/replay_attack.py:execute()` both truncate the set of injected IDs to 20 entries before saving to the ground-truth JSON:

```python
# fuzzing_attack.py — fuzzing draws random IDs across 11-bit range [0x000, 0x7FF]
return AttackResult(
    ...
    injected_ids=list(injected_ids)[:20],  # Sample of IDs used
    ...
)

# replay_attack.py
return AttackResult(
    ...
    injected_ids=unique_ids[:20],
    ...
)
```

`detection_metrics.py:classify_alerts()` then only labels an alert as TP if its arb_id is in this truncated list. Alerts on injected IDs outside the 20-entry sample are mislabelled as FP.

**Evidence from latest benchmark (run `20260510_225326`).** In the 5-second fuzzing window:

| Measurement | Value |
|---|---|
| Frames injected (per JSON) | 2,221 |
| Unique IDs actually used in injection | ~1,400 (estimated, since 1,382 unique IDs alerted within the window) |
| Unique IDs saved in JSON | 20 |
| Total UNKNOWN_ID alerts in window | 2,140 |
| TPs counted by `detection_metrics.py` | 31 |
| Reported fuzzing recall (rules) | 1.4% |
| **Actual rules recall on fuzzing (TP if any UNKNOWN_ID within window on injection-eligible ID)** | **~96%** |

**Impact.**
- Thesis-published fuzzing recall would be 60–70× too low.
- The narrative "rules handle high-rate attacks, ML adds value on stealthy attacks" — which the thesis structure supports — actually under-states rules' coverage on fuzzing.
- Replay recall is also under-reported (replay covers ~30+ IDs from the recent capture, not 20).
- The "Global FP" column in the detection table is inflated because alerts on injected-but-not-in-sample IDs are counted as FP.

**Fix priority:** must be fixed before the thesis can quote per-attack recall numbers credibly. Bounded-scope, low-risk change.

### 4.2 MAJOR — vcan1 throughput is double-counted (socketcan loopback)

**What is reported.** In all four benchmark scenarios, the report shows vcan1 throughput ≈ 2× vcan0 throughput, and a "forward rate" of ~200% in IPS scenarios. Example from `ips_no_ml`:

```
n_vcan0: 105,751   throughput_vcan0_fps: 1,761.9
n_vcan1: 211,159   throughput_vcan1_fps: 3,518.1
forward_rate: 199.7%
```

But the IPS gateway forwards frames 1:1 from vcan0 to vcan1. The expected forward rate is at most 100%.

**Root cause (corrected during fix sprint 2026-05-16).** The `make run` testbed leaves `can-ips-gateway` running while the benchmark spawns its own `can-ips-bench-gw`. Both containers read vcan0 and forward to vcan1, so each forwarded frame appears twice on vcan1. (The original hypothesis of SocketCAN loopback was wrong — empirical investigation during the fix sprint showed two concurrent forwarders.)

**Evidence.**
- Match rate ≈ 97% (102,737 of 105,751 vcan0 frames matched) — the matcher is finding the real frames.
- 211,159 − 102,737 = 108,422 "extra" vcan1 frames with no vcan0 counterpart — exactly the loopback echoes.
- This pattern is consistent across all scenarios (the no-gateway scenario has forward_rate ≈ 99.9% because there is no gateway-emitted traffic on vcan1 to echo).

**Impact.**
- All `throughput_vcan1_fps` and `forward_rate` figures in the benchmark report are roughly 2× their true value.
- Detection metrics (TP/FP/F1) are **not affected** — they come from the gateway log, not the traffic CSV.
- Latency measurements **not affected** — they use the matched-frame subset, not the raw count.
- FPR (ML anomaly alerts / total received) **not affected** — uses gateway's internal counters.

**Fix (closed 2026-05-16).** Resolved in `analysis/scripts/benchmark.py:main()` by pausing `can-ips-gateway` for the benchmark and restoring it via a try/finally block. Validation re-run on 2026-05-16 confirms `forward_rate` ≤ 1.0 in all IPS scenarios. See `docs/superpowers/specs/2026-05-16-review-bug-fixes-design.md` §"Fix 2" for full design.

### 4.3 MODERATE — Latency baseline is x86/Docker, not embedded

**What is reported.** Latency mean 1.0 ms, p99 4.5 ms in the IPS+ML scenario.

**State of the art reference.** The FPGA IDS by Khandelwal et al. (2024) reports 0.24 ms per frame end-to-end. Production in-vehicle ECUs typically have sub-millisecond hard real-time budgets.

**Implication.**
- 1.0 ms mean is 4× the FPGA baseline — fine for a testbed but **not** a number to claim as production-ready.
- p99 of 4.5 ms violates safety-critical bounds for some CAN messages (brake, steering have priorities that require ms-level handling).
- The thesis must frame these numbers correctly: "validation of pipeline correctness on commodity hardware" rather than "production-ready latency."

**Fix priority:** not a fix — a framing/narrative requirement for the Discussion chapter. The Methodology chapter should explicitly state that the testbed targets reproducibility and correctness, with embedded deployment being out of scope.

---

## 5. Minor Findings

### 5.1 Trainer image is 5.23 GB

The trainer image pulls full PyTorch with CUDA dependencies even though training runs CPU-only here. The CPU-only torch wheel would shrink the image to ~1.5 GB. Not blocking — but if the user wants to push the image or rebuild on a slower machine, it matters.

**Fix:** add `--extra-index-url https://download.pytorch.org/whl/cpu` to the `pip install` in `Dockerfile.train` and rebuild. I noticed this earlier in the conversation but did not complete the rebuild after the change failed once.

### 5.2 ROC curve is silently skipped

`plot_results.py:plot_ml_roc()` requires `ml_errors_normal.json` and `ml_errors_attack.json` per scenario. The benchmark does not currently produce these. The thesis structure says "ROC optional" — fine — but if the supervisor asks for it, it requires modest plumbing: log reconstruction errors to a side file from MLDetector and label them as benign/attack based on the attack-window JSONs.

**Effort:** 30–60 min of work.

### 5.3 Old benchmark runs `20260501_204836` and `20260506_135128` predate the fix

Two stale benchmark directories from before the methodology fixes. They contain inflated FPR (~600 ML alerts on benign 5-minute scenarios) and are misleading if a reader stumbles on them. Either delete them or move under `logs/benchmark/archive/` with a README explaining they pre-date the fixes.

### 5.4 The masquerade attack is timing-based, not suspension-based

Real masquerade attacks suspend the legitimate ECU and the attacker takes its place. The thesis's `MasqueradeAttack` introduces a slow drift on top of the legitimate stream — closer to a "spoof" than to canonical masquerade. The Stats stage's IAT detector picks up the resulting frequency anomaly, which is more pronounced in simulation than in physical masquerade. `methodology_validation.md` §3 acknowledges this; the Methodology chapter should too.

### 5.5 The `make benchmark-quick` target uses 30 s which is too short for all 6 attacks

The six attacks take 6 × 5 s + 5 × 2 s gaps = 40 s. With a 30 s collection window the last 1–2 attacks fall outside the captured traffic CSV (gateway log still catches them). This is a fine quick-iteration target but the thesis numbers must come from the 60 s default, not the quick variant.

### 5.6 Container timezone gotcha is undocumented

The gateway container has UTC system timezone (Docker default), so its log timestamps are in UTC. `detection_metrics._to_epoch` parses these as UTC. If the user ever rebuilds the gateway image with `TZ=Europe/Bucharest`, the timezone interpretation breaks silently. A one-line comment in the Dockerfile or in `_to_epoch` would prevent this. Already documented in `_to_epoch` docstring — sufficient.

### 5.7 No live FPR sanity assertion

There is no automatic check that the deployed model continues to operate within FPR expectations. A nightly cron that runs `make benchmark-quick` and fails if ML FPR > 5% would catch model drift over time. Out of thesis scope but worth listing as future work.

---

## 6. Improvement Proposals (Prioritised)

### P0 — Must fix before thesis submission

**Improvement 1: Stop truncating `injected_ids` in fuzzing and replay attacks.**

Affected files: `attack_generator/attacks/fuzzing_attack.py` and `replay_attack.py`. Remove the `[:20]` slice; ground-truth JSONs become slightly larger (a few KB) but `detection_metrics` will produce honest recall.

Estimated effort: 5 min code change + a re-run of the benchmark (5–10 min) + regenerate report.

Expected impact: fuzzing recall jumps from ~1% to ~95% in the rules stage; replay recall increases proportionally; global FP for rules drops because previously-mislabelled alerts become TPs.

### P1 — Strongly recommended

**Improvement 2: Fix vcan1 double-counting.**

Two equivalent options:

(a) In the data-collector container, configure the SocketCAN bus with `receive_own_messages=False`. Cleanest fix at source.

(b) In `latency_analyzer.compute_latency`, deduplicate vcan1 frames where `(arb_id, data_hex, sub-millisecond-timestamp-bucket)` collide with an immediately-preceding entry. Cheaper but downstream.

Either makes throughput and forward-rate numbers accurate.

Estimated effort: 30–60 min.

**Improvement 3: Capture a 2-hour benign trace and retrain.**

Currently 30 min. The published autoencoder literature uses hours. Doing a capture-duration sweep (30 min, 1 h, 2 h, 4 h) and plotting validation FPR vs. duration is a nice short experiment that directly supports the "how much data is enough" question in `state_of_the_art.md` §6.

Estimated effort: 4–8 hours of clock time, mostly waiting for captures. Each retrain is ~15–30 min. Plot is one extra Python script.

Expected impact: cleaner FPR figures, plus a defensible chapter contribution.

**Improvement 4: Save raw ML errors to enable ROC plotting.**

Modify `MLDetector.check` to also append the (timestamp, arb_id, error) tuple to a per-scenario JSON when in benchmark mode. Then `plot_ml_roc()` becomes meaningful.

Estimated effort: 1–2 hours.

### P2 — Nice to have

**Improvement 5: Per-ID thresholds for the ML stage.**

Currently a single global threshold. Safety-critical IDs (brake, steering, airbag — defined in `config.safety_critical_ids`) could have a tighter threshold (e.g. 99.9th percentile), low-priority IDs a looser threshold (95th). This is well-supported by the literature and turns a single line of trade-off into a configurable safety-vs-noise dial. Implementation requires building a per-ID error distribution at training time and a per-ID lookup at runtime.

Estimated effort: half a day to design, ~3–4 hours to implement and test.

**Improvement 6: Test on a public dataset.**

Pick one of HCRL Car-Hacking or ROAD. Re-target the capture script's CSV format to consume the public dataset, retrain, run a benchmark. The benefit is direct comparability with published numbers — a much stronger thesis claim than "works on our simulator."

Estimated effort: 1–2 days, mostly schema mapping and re-encoding. The pipeline itself doesn't need changes.

**Improvement 7: Trainer image size reduction.**

Switch to CPU-only PyTorch wheel as noted in §5.1. From 5.23 GB to ~1.5 GB.

Estimated effort: 5 min code change + 5 min rebuild.

**Improvement 8: Update `benchmark_quick` to fit 6 attacks.**

Either lengthen the quick scenario to 50–60 s (matching the default), or reduce each attack to 3 s so 6 attacks fit in 30 s. The current 30 s is misleading because the last attacks miss the capture window.

Estimated effort: 5 min.

### P3 — Strategic / out-of-scope for thesis

**Improvement 9: FPGA or microcontroller port.**

The full story for production deployment. ARM Cortex-M with a quantised autoencoder runtime, or Vitis HLS on an MPSoC. Far beyond a thesis but a credible follow-up.

**Improvement 10: AUTOSAR / V2X integration story.**

If the thesis advisor cares about realism, a discussion of how this IDS would integrate with an AUTOSAR communication stack is worth a discussion subsection. Heavy on standards reading, light on code.

---

## 7. Recommended Next Sprint

If the user has 1–2 days to spend on the project before writing the thesis, the highest-leverage path is:

1. **Day 1 morning:** P0 fix (improvement 1). Re-run benchmark. Regenerate report. The fuzzing recall jump will be a satisfying confirmation that detection is much better than currently shown.
2. **Day 1 afternoon:** Improvement 2 (vcan1 dedup). Improvement 8 (quick benchmark length). Easy wins.
3. **Day 2 morning:** Improvement 4 (raw ML errors → ROC plot). This adds the fourth figure for the thesis.
4. **Day 2 afternoon:** Improvement 3 (longer capture + retrain). Background work — kick off the 2-hour capture and use the time to start writing chapter 5.

If only a few hours are available, do **improvement 1 alone** — that's the one finding that changes the thesis's central numbers.

---

## 8. Summary Table — What to Change Before Thesis Submission

| Issue | Severity | Effort | Status |
|---|---|---|---|
| Fuzzing/replay recall under-reported | **CRITICAL** | 5 min code + 15 min re-run | **Closed (2026-05-16)** — fuzzing recall now 98% (was 1%) |
| vcan1 throughput double-counted | MAJOR | 30–60 min | **Closed (2026-05-16)** — forward_rate now ≤ 1.0 in all scenarios |
| Latency framing in Discussion chapter | MODERATE | (writing only) | To be written |
| Trainer image size | MINOR | 10 min | **Closed (2026-05-16)** — image now 1.27 GB (was 5.23 GB) |
| ROC plot not produced | MINOR | 1–2 h | **Closed (2026-05-16)** — `roc_ml.png` generated in every run |
| Stale benchmark runs in `logs/benchmark/` | MINOR | 5 min | **Closed (2026-05-16)** — moved to `logs/benchmark/archive/` |
| Masquerade is simulated, not suspension | MINOR | (acknowledge in Methodology) | Documented in `methodology_validation.md` |
| `benchmark-quick` duration too short | MINOR | 5 min | **Closed (2026-05-16)** — bumped to 60 s |

**Reference benchmark run after fixes:** `logs/benchmark/20260516_004112/`. See `docs/superpowers/specs/2026-05-16-review-bug-fixes-design.md` and `docs/superpowers/plans/2026-05-16-review-bug-fixes.md` for the sprint that resolved these.

**Note on replay recall.** The pre-fix expectation that replay recall would jump > 30 % after untruncating `injected_ids` did not materialise. Replay uses *legitimate* CAN IDs (already in the whitelist), so rule-based detection cannot fire on ID alone; ML and statistical timing/Hamming detectors are the only ones that can catch it. Post-fix replay recall is ~10 % (ML stage), which is honest and consistent with how hard replay attacks are when the payloads themselves are valid. This is a property of the attack, not a residual bug.


-----

  🟢 Ce e OK (verificat punct cu punct)                                                                                                                                                  
                                                                                                                                                                                         
  - Pipeline-ul rulează end-to-end, 23/23 teste pass, gateway uptime 5 zile la 0.1% block rate cumulativ                                                                                 
  - Toate claim-urile metodologice din methodology_validation.md au fost validate în cod (3 stages, 16 features, std floor, FPR guardrail, active-features mask, threshold din           
  validation, etc.)                                                                                                                                                                      
  - Conformitate cu state of the art ancorată corect (CANnolo, Bao et al., ROAD/CAN-MIRGU pattern)
                                                                                                                                                                                         
  🔴 BUG-uri găsite (must fix înainte de teză)                                                                                                                                           
                                                                                                                                                                                         
  1. CRITICAL — Fuzzing și replay recall raportat e GREȘIT                                                                                                                               
                                                            
  - fuzzing_attack.py și replay_attack.py trunchiază injected_ids la 20                                                                                                                  
  - Fuzzing-ul folosește 1,400+ ID-uri distincte într-o fereastră, dar JSON salvează doar 20
  - detection_metrics.py matchează doar pe acele 20 → recall raportat 1.4%                                                                                                               
  - Recall real ~96% pe stage-ul rules                                                                                                                                                   
  - Fix: 5 minute (scoate [:20]), apoi re-rulează benchmark                                                                                                                              
                                                                                                                                                                                         
  2. MAJOR — Throughput vcan1 dublu-numărat                                                                                                                                              
                                                                                                                                                                                         
  - SocketCAN loopback face data-collector să vadă fiecare frame de 2 ori pe vcan1                                                                                                       
  - "Forward rate = 199.7%" — care e fizic imposibil pentru gateway 1:1
  - Nu afectează detection metrics, FPR, sau latency (acelea se bazează pe gateway log/matched frames)                                                                                   
  - Afectează doar tabelul de throughput din raport                                                                                                                                      
  - Fix: 30-60 min (deduplicate sau dezactivează echo)                                                                                                                                   
                                                                                                                                                                                         
  3. MODERATE — Latency 1ms e Docker/x86, NU embedded-grade                                                                                                                              
                                                                                                                                                                                         
  - Publicat în literatură: 0.24ms pe FPGA (Khandelwal 2024)                                                                                                                             
  - Nu e un bug, e o problemă de framing — în capitolul Discuții trebuie clarificat că testbed-ul măsoară corectitudinea pipeline-ului, nu latency production-ready
                                                                                                                                                                                         
  💡 Top 8 improvement-uri propuse (din 10 total în raport)                                                                                                                              
                                                                                                                                                                                         
  ┌─────┬───────────────────────────────────────────────────┬──────────┬────────────────┐                                                                                                
  │  #  │                    Improvement                    │ Severity │     Effort     │
  ├─────┼───────────────────────────────────────────────────┼──────────┼────────────────┤
  │ 1   │ Stop truncating injected_ids                      │ P0       │ 5 min          │
  ├─────┼───────────────────────────────────────────────────┼──────────┼────────────────┤
  │ 2   │ Fix vcan1 dedup                                   │ P1       │ 30-60 min      │                                                                                                
  ├─────┼───────────────────────────────────────────────────┼──────────┼────────────────┤                                                                                                
  │ 3   │ 2-hour capture sweep + retrain                    │ P1       │ 4-8h wall time │                                                                                                
  ├─────┼───────────────────────────────────────────────────┼──────────┼────────────────┤                                                                                                
  │ 4   │ Save raw ML errors → ROC plot                     │ P1       │ 1-2h           │
  ├─────┼───────────────────────────────────────────────────┼──────────┼────────────────┤                                                                                                
  │ 5   │ Per-ID thresholds                                 │ P2       │ ~4h            │
  ├─────┼───────────────────────────────────────────────────┼──────────┼────────────────┤                                                                                                
  │ 6   │ Test pe dataset public (ROAD/HCRL)                │ P2       │ 1-2 zile       │
  ├─────┼───────────────────────────────────────────────────┼──────────┼────────────────┤                                                                                                
  │ 7   │ Trainer image CPU-only                            │ P2       │ 10 min         │
  ├─────┼───────────────────────────────────────────────────┼──────────┼────────────────┤                                                                                                
  │ 8   │ benchmark-quick 30s e prea scurt pentru 6 atacuri │ P2       │ 5 min          │
  └─────┴───────────────────────────────────────────────────┴──────────┴────────────────┘                                                                                                
   
  ⏱️  Recomandare next sprint                                                                                                                                                             
                                                            
  Dacă ai doar 2-3 ore disponibile: fă DOAR improvement #1 (truncating injected_ids). Asta singur schimbă cifrele centrale ale tezei — fuzzing trece de la 1% la 95% recall.             
                                                            
  Dacă ai 1-2 zile:                                                                                                                                                                      
  1. Zi 1 dimineața: P0 (improvement #1) + rerun benchmark  
  2. Zi 1 după-amiaza: improvement #2 (vcan1 dedup) + #8 (quick benchmark length)                                                                                                        
  3. Zi 2 dimineața: improvement #4 (raw ML errors → ROC)                        
  4. Zi 2 după-amiaza: improvement #3 — pornește captură 2h în background, scrie capitolul 5 între timp 
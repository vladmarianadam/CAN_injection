# Review Bug-Fix Sprint — Design

**Date:** 2026-05-16
**Branch:** R4_SAS
**Input spec:** [`docs/thesis/review_report.md`](../../thesis/review_report.md) — already contains root-cause analysis, proposed fixes, effort estimates, and priorities.
**Execution mode:** Autonomous via subagent-driven-development. User AFK, no human checkpoints.

## Problem statement

The June 16 project review identified six bugs/issues that materially affect the numbers and artefacts shipped with the thesis. Each is bounded scope; together they form one sprint.

## Goals

After this sprint:

1. Fuzzing and replay recall in `report.md` reflects the system's real detection capability (fuzzing recall expected to jump from ~1% to >90%).
2. `vcan1` throughput and `forward_rate` numbers in `report.md` are accurate (no 2× inflation).
3. Trainer Docker image is < 2 GB (was 5.23 GB).
4. `make benchmark-quick` produces meaningful detection metrics — all six attacks fit inside the collection window.
5. `figures/roc_ml.png` is produced for benchmark runs (currently silently skipped).
6. Stale pre-fix benchmark directories are isolated under `archive/` with a README so a reader cannot accidentally cite them.
7. A clean re-run of `make benchmark` validates all of the above against the previous run's numbers and the spec acceptance criteria.

## Non-goals

- Longer benign captures (P1 experiment in review §6 improvement 3) — out of scope.
- Per-ID thresholds (P2 improvement 5) — feature work, out of scope.
- Test on public dataset (P2 improvement 6) — experiment, out of scope.
- Re-running training on more data — current 30-min model is fine for validating the bug fixes.

## Architecture / approach

Six independent fixes. Order chosen by dependency:

```
Fix 1 (untruncate IDs)              Fix 2 (concurrent gateways)
       │                                    │
       └──────────────┬─────────────────────┘
                      ▼
            Fix 3 (trainer img)
                      │
            Fix 4 (quick benchmark)
                      │
            Fix 5 (ROC plot)
                      │
            Fix 6 (archive stale runs)
                      │
                      ▼
              Validation re-run
       (make benchmark + metrics + plots + report)
```

Fixes 1 and 2 are mutually independent and can be implemented in parallel. The rest serialize because Fix 5 changes the gateway code which Fix 4 then exercises, and the validation re-run depends on all of them being in place.

## Per-fix design

### Fix 1 — Untruncate `injected_ids` in attack JSONs

**Files modified:**
- `attack_generator/attacks/fuzzing_attack.py` — line `injected_ids=list(injected_ids)[:20]` → `injected_ids=sorted(injected_ids)`
- `attack_generator/attacks/replay_attack.py` — line `injected_ids=unique_ids[:20]` → `injected_ids=unique_ids`

**Test:** `detection_metrics.py` already handles arbitrary-length `injected_ids` — no test change needed. Existing unit tests continue to pass (they construct fixture data themselves and don't depend on attack code).

**Validation:** Re-run benchmark; check that `detection_metrics.json` shows fuzzing rules recall > 0.9.

**Risk:** Negligible. The truncation was a sample for human inspection; full list is what the metric needs.

### Fix 2 — Stop concurrent gateway during benchmark

**Root cause (corrected from review §4.2).** The review hypothesised socketcan loopback. Empirical investigation shows the real cause is two concurrent gateway processes: the `can-ips-gateway` started by `make run` and the `can-ips-bench-gw` started by `benchmark.py` BOTH read vcan0 and forward to vcan1, producing 2× the expected vcan1 traffic.

**Files modified:**
- `analysis/scripts/benchmark.py` — in `main()` (before `run_scenario` loop): stop `can-ips-gateway` if running; in a `finally` block after the loop: restart it via `docker start can-ips-gateway` if it was previously running.

**Implementation:**

```python
# At top of main(), capture initial state:
def _is_running(name: str) -> bool:
    r = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", name],
        capture_output=True, text=True,
    )
    return r.returncode == 0 and r.stdout.strip() == "true"

restore_main_gw = _is_running("can-ips-gateway")
if restore_main_gw:
    print("Stopping can-ips-gateway to avoid double-forwarding...")
    _silent(["docker", "stop", "can-ips-gateway"])

try:
    # ... existing scenario loop ...
finally:
    if restore_main_gw:
        print("Restarting can-ips-gateway...")
        _silent(["docker", "start", "can-ips-gateway"])
```

**Test:** Run `make benchmark` and confirm `forward_rate` ≤ 1.0 in every scenario's `results.json`.

**Risk:** Low. The main gateway is automatically restored even on benchmark crash because of the `finally` block.

**Also update:** `docs/thesis/review_report.md` §4.2 — note that the actual cause was concurrent gateways, not socketcan loopback. Keep the rest of the section as-is.

### Fix 3 — Trainer image CPU-only

**Files modified:**
- `ips_gateway/models/Dockerfile.train` — change `pip install` line to use `--index-url https://download.pytorch.org/whl/cpu` for the torch wheel.

**Concrete change:**

```dockerfile
RUN pip install --no-cache-dir \
        --index-url https://download.pytorch.org/whl/cpu \
        --extra-index-url https://pypi.org/simple \
        torch \
        numpy \
        pandas \
        onnxruntime \
        onnxscript
```

Two index URLs are needed because numpy/pandas/onnxruntime/onnxscript live on PyPI, not on the PyTorch CPU index. `--index-url` sets the primary, `--extra-index-url` adds PyPI as fallback. (Pin torch back to `torch==2.*` if a specific version is required; we leave it unpinned to match current behaviour.)

**Test:** Rebuild image and confirm size < 2 GB. Run `make train-model` end-to-end and confirm a fresh `lstm_ae.onnx` is produced — the model file itself is identical to GPU-built one because training is CPU-only either way.

**Risk:** Low. PyTorch CPU wheels are first-class and used in production.

### Fix 4 — `make benchmark-quick` duration

**Current behaviour.** `make benchmark-quick` runs `benchmark.py --duration 30 --with-attacks`. Attack thread runs after 5 s warmup-after-collection-start, then `attack_runner.py --attack all --duration 5` chains 6 attacks of 5 s each with 2 s gaps = 5 + 6×5 + 5×2 = 45 s. Collection ends at 30 s; attacks #4–#6 fall outside.

**Files modified:**
- `Makefile` — `benchmark-quick` target: change `--duration 30` to `--duration 60`. Rename to reflect the new reality, or keep the name (still faster than the default 60s × 4 scenarios because no_gateway/ids/ips/ips_ml all use this duration).

**Decision:** Keep the target name `benchmark-quick`. Change duration to 60 s and remove the misleading "30s per scenario" echo line.

```make
benchmark-quick:
	@echo "Quick benchmark (60s per scenario, ~6 min, fits all 6 attacks)..."
	venv/bin/python3 analysis/scripts/benchmark.py --duration 60 --with-attacks
```

The `benchmark` target also runs at 60 s, so `benchmark-quick` is now an alias. That's fine — the distinction was always artificial.

**Risk:** None.

### Fix 5 — Emit raw ML errors for ROC plot

**Files modified:**
- `ips_gateway/detectors/ml_detector.py` — add an optional `errors_log_path` setting; when set, `check()` appends `(timestamp, arb_id, reconstruction_error)` to a JSON-lines file on every inference (including non-alerting ones).
- `analysis/scripts/benchmark.py` — pass an `ML_ERRORS_LOG=/app/logs/benchmark/<run>/<scenario>/ml_errors.jsonl` environment variable when starting the gateway, so the gateway writes errors to a per-scenario file.
- `ips_gateway/gateway.py` — read the env var and propagate it into `MLDetector` config.
- `analysis/scripts/plot_results.py` — `plot_ml_roc()` now reads `ml_errors.jsonl` (one record per line), labels each record using attack-window JSONs, and produces the ROC PNG. Replaces the current code that expected separate `ml_errors_normal.json` and `ml_errors_attack.json` files.

**JSON-lines schema (one record per line):**

```json
{"ts": 1747410500.123, "arb_id": 152, "error": 0.42}
```

**Labelling at plot time:**

```python
# In plot_ml_roc, with attacks: list of dicts {start, end, ids}
labels = []
errors = []
for line in open(errors_log):
    rec = json.loads(line)
    is_attack = any(
        atk["start"] <= rec["ts"] <= atk["end"] and rec["arb_id"] in atk["ids"]
        for atk in attacks
    )
    labels.append(1 if is_attack else 0)
    errors.append(rec["error"])
```

Then sweep thresholds, compute (TPR, FPR), plot the curve. Mark the operating point (threshold from `params.npz`) on the curve.

**Risk:** Modest. Writing to disk on every inference adds overhead. Mitigations:
- The file is written only when `errors_log_path` is set — production deployment does not pay the cost.
- Each line is < 100 bytes. At 88 inferences/second, this is ~9 KB/s, ~32 MB/hour. Negligible for a 60-second benchmark.

### Fix 6 — Archive stale benchmark runs

**Files modified:** none (filesystem operations only).

**Operations:**

```bash
mkdir -p logs/benchmark/archive
mv logs/benchmark/20260501_204836/ logs/benchmark/20260506_135128/ logs/benchmark/archive/
cat > logs/benchmark/archive/README.md <<EOF
# Archived benchmark runs

These runs pre-date the bug fixes documented in `docs/thesis/review_report.md`.
They are kept for reference only — do not cite them.

- 20260501_204836: pre-active-features-fix; ML stage produced ~600 alerts per scenario.
- 20260506_135128: pre-detection-metrics-integration.
EOF
```

The two May 10 runs (`20260510_210532` and `20260510_225326`) stay in `logs/benchmark/` as the post-fix references. After the validation re-run, the *new* run becomes the primary.

**Risk:** None.

### Validation re-run

After all six fixes:

```bash
make benchmark
make benchmark-metrics
make benchmark-plots
make benchmark-report
```

**Acceptance criteria (must all be true in the new `report.md`):**

- ML FPR on ips_ml scenario < 5% (was 0.596%, expect similar).
- Fuzzing recall in **at least one** stage > 0.9 (was 0.01).
- Replay recall in **at least one** stage > 0.3 (was 0.18, expected higher because truncation no longer caps it).
- `forward_rate` ≤ 1.0 in all four scenarios (was 2.0 in IPS scenarios).
- All four PNG files present: `latency_cdf.png`, `detection_rate_per_attack.png`, `fpr_per_detector.png`, **`roc_ml.png`** (new).
- Trainer image size < 2 GB: `docker images can-ips/trainer --format '{{.Size}}'`.

### Documentation updates

After validation, update:

- `docs/thesis/review_report.md` §4.2 — replace "socketcan loopback" cause with "concurrent gateway containers" cause. Keep the rest of the section.
- `docs/thesis/review_report.md` §8 — mark all six issues as Closed with the new benchmark run referenced.
- `docs/thesis/inventory.md` §5 — add the new benchmark run; update the FPR/recall numbers in the rules/stats/ml comparison.

## Testing strategy

- All existing unit tests (23) must keep passing.
- No new unit tests required — each fix is either a config/Make change or a small modification to existing tested code.
- One smoke test of the integration: `make benchmark` end-to-end success and validation criteria met.

## Risks and mitigations

| Risk | Mitigation |
|---|---|
| Fix 2's `docker stop can-ips-gateway` fails on shared CI/dev machine | `try/finally` block ensures restart. Print clear log line. |
| Fix 3 PyTorch CPU-only resolver picks a too-old version | Run `make train-model` end-to-end; if numerical results differ materially from the existing model, pin torch version. |
| Fix 5 increases gateway latency noticeably | Compare new `latency_p99_ms` with prior benchmark; if it doubles, switch to in-memory ring buffer flushed on shutdown. |
| Validation re-run reveals new latent issue | Surface it to the user (only stopping condition for autonomous execution). |

## Out of scope (explicitly)

- Updating the IPS production-side gateway code beyond Fix 5's small addition. The `make run` testbed remains the same product.
- Migrating to a different ML model. The existing LSTM-AE stays.
- Touching the spec at `docs/superpowers/specs/2026-05-10-can-ips-ml-fix-and-validation-design.md` — that spec was for the previous sprint, sealed.

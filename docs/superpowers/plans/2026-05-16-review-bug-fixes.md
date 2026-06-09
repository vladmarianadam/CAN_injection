# Review Bug-Fix Sprint — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. **No auto-commits — the user has a standing rule against unsolicited commits; skip all commit steps and let the user decide at the end.**

**Goal:** Resolve the six bugs identified in `docs/thesis/review_report.md` and validate the fixes with a full benchmark re-run.

**Architecture:** Six independent, bounded fixes plus a validation re-run. Order: (1) untruncate `injected_ids`, (2) stop concurrent gateway during benchmark, (3) CPU-only Dockerfile, (4) lengthen `benchmark-quick`, (5) emit raw ML errors + ROC plot, (6) archive stale benchmark runs, (V) re-run benchmark and update docs.

**Tech Stack:** Python 3.11, PyTorch (CPU), python-can, Docker, pytest, Make.

**Spec:** [`docs/superpowers/specs/2026-05-16-review-bug-fixes-design.md`](../specs/2026-05-16-review-bug-fixes-design.md). Background context in [`docs/thesis/review_report.md`](../../thesis/review_report.md).

---

## File map

**Modified:**
- `attack_generator/attacks/fuzzing_attack.py` (Task 1)
- `attack_generator/attacks/replay_attack.py` (Task 1)
- `analysis/scripts/benchmark.py` (Tasks 2, 5)
- `ips_gateway/models/Dockerfile.train` (Task 3)
- `Makefile` (Task 4)
- `ips_gateway/detectors/ml_detector.py` (Task 5)
- `ips_gateway/gateway.py` (Task 5)
- `analysis/scripts/plot_results.py` (Task 5)
- `docs/thesis/review_report.md` (Validation step)
- `docs/thesis/inventory.md` (Validation step)

**Created:**
- `logs/benchmark/archive/README.md` (Task 6)

**Moved:**
- `logs/benchmark/20260501_204836/` → `logs/benchmark/archive/` (Task 6)
- `logs/benchmark/20260506_135128/` → `logs/benchmark/archive/` (Task 6)

---

## Task 1 — Untruncate `injected_ids` in attack JSONs

**Files:**
- Modify: `attack_generator/attacks/fuzzing_attack.py`
- Modify: `attack_generator/attacks/replay_attack.py`

**Context:** Both attacks currently truncate the ground-truth ID list to 20 entries via `[:20]`, which causes `detection_metrics.py` to under-report TP counts severely (fuzzing recall reported as 1% when actual is ~96%).

- [ ] **Step 1: Read both attack files and confirm the current line content**

```bash
grep -n "injected_ids=" attack_generator/attacks/fuzzing_attack.py
grep -n "injected_ids=" attack_generator/attacks/replay_attack.py
```

Expected output (line numbers may differ):
```
fuzzing_attack.py:NN: injected_ids=list(injected_ids)[:20],  # Sample of IDs used
replay_attack.py:MM: injected_ids=unique_ids[:20],
```

- [ ] **Step 2: Edit `fuzzing_attack.py`**

Replace the truncating line:

```python
injected_ids=list(injected_ids)[:20],  # Sample of IDs used
```

with the full sorted list:

```python
injected_ids=sorted(injected_ids),
```

(`sorted()` gives deterministic JSON output that diffs cleanly run-to-run.)

- [ ] **Step 3: Edit `replay_attack.py`**

Find the line (it occurs once near the end of `execute()` in the successful-replay return path; there's also an empty-list version in the no-traffic-captured path — leave that one alone):

```python
injected_ids=unique_ids[:20],
```

Replace with:

```python
injected_ids=unique_ids,
```

- [ ] **Step 4: Run the existing unit test suite to confirm no regression**

```bash
cd /home/vlad/Documents/Automotive/01_Work/CAN_injection
source venv/bin/activate
pytest tests/ -v
```

Expected: 23 passed.

- [ ] **Step 5: SKIP commit (no-auto-commit rule)**

---

## Task 2 — Stop concurrent gateway during benchmark

**Files:**
- Modify: `analysis/scripts/benchmark.py`

**Context:** The benchmark spawns its own gateway `can-ips-bench-gw`. But the testbed's main `can-ips-gateway` (started by `make run`) keeps running and also forwards vcan0 → vcan1, producing 2× the expected traffic on vcan1. Fix: stop the main gateway before scenarios and restart it after (only if it was previously running).

- [ ] **Step 1: Add helper + state-capture at the top of `main()`**

Locate the `main()` function in `analysis/scripts/benchmark.py`. After argument parsing, before the `run_id = datetime.now()...` line, insert this block:

```python
    # Concurrent-gateway guard: the main testbed `can-ips-gateway` (started by
    # `make run`) and our `can-ips-bench-gw` would both forward vcan0 → vcan1,
    # inflating vcan1 throughput by 2×. Pause it for the benchmark, restore later.
    def _is_running(name: str) -> bool:
        r = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", name],
            capture_output=True, text=True,
        )
        return r.returncode == 0 and r.stdout.strip() == "true"

    restore_main_gw = _is_running("can-ips-gateway")
    if restore_main_gw:
        print("Pausing can-ips-gateway to avoid double-forwarding on vcan1...")
        subprocess.run(["docker", "stop", "can-ips-gateway"],
                       capture_output=True)
```

- [ ] **Step 2: Wrap the scenario loop and final write in a try/finally**

The current code in `main()` reads roughly:

```python
    all_results = []
    for name, cfg in to_run.items():
        result = run_scenario(...)
        all_results.append(result)

    (run_dir / "all_results.json").write_text(json.dumps(all_results, indent=2))
    print(f"\nAll results → {run_dir / 'all_results.json'}")
    print(f"Generate report:\n  python analysis/scripts/benchmark_report.py {run_dir}")
```

Wrap it like this:

```python
    all_results = []
    try:
        for name, cfg in to_run.items():
            result = run_scenario(run_id, name, cfg, run_dir, args.duration,
                                  with_attacks=args.with_attacks)
            all_results.append(result)

        (run_dir / "all_results.json").write_text(json.dumps(all_results, indent=2))
        print(f"\nAll results → {run_dir / 'all_results.json'}")
        print(f"Generate report:\n  python analysis/scripts/benchmark_report.py {run_dir}")
    finally:
        if restore_main_gw:
            print("Restarting can-ips-gateway...")
            subprocess.run(["docker", "start", "can-ips-gateway"],
                           capture_output=True)
```

- [ ] **Step 3: Smoke-check with `make -n`**

```bash
make -n benchmark | head -3
```

Expected: shows the benchmark.py invocation. (The new logic only activates at runtime; dry-run only validates the Make target.)

- [ ] **Step 4: Run a single-scenario manual check**

This is the lightest end-to-end smoke test — runs only the `no_gateway` scenario, takes ~90 s:

```bash
source venv/bin/activate
python3 analysis/scripts/benchmark.py --scenario no_gateway --duration 30
```

Expected: prints "Pausing can-ips-gateway..." at start and "Restarting can-ips-gateway..." at end. After it finishes, verify the main gateway is back up:

```bash
docker ps --format "{{.Names}} {{.Status}}" | grep can-ips-gateway
```

Expected: container running (status `Up`).

- [ ] **Step 5: SKIP commit**

---

## Task 3 — Trainer Docker image: CPU-only PyTorch

**Files:**
- Modify: `ips_gateway/models/Dockerfile.train`

**Context:** The current Dockerfile pulls the full CUDA PyTorch wheel (~5.23 GB image). CPU-only is sufficient (training is CPU-only here) and shrinks the image to ~1.5 GB.

- [ ] **Step 1: Update the Dockerfile**

Replace the existing `RUN pip install ...` block in `ips_gateway/models/Dockerfile.train`:

```dockerfile
RUN pip install --no-cache-dir \
        torch==2.* \
        numpy \
        pandas \
        onnxruntime \
        onnxscript
```

with:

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

- [ ] **Step 2: Remove the old image and rebuild**

```bash
docker rmi can-ips/trainer 2>/dev/null
make build-trainer
```

Expected: build succeeds; new image is produced.

- [ ] **Step 3: Verify image size dropped**

```bash
docker images can-ips/trainer --format "{{.Repository}} {{.Size}}"
```

Expected: size shown as `< 2GB` (likely ~1.4–1.7 GB).

- [ ] **Step 4: Run training end-to-end with the new image**

```bash
make train-model
```

Expected:
- Training runs to completion in ~3–10 min (similar to before; CPU torch is the same code path that was running anyway).
- New `ips_gateway/models/trained/lstm_ae.onnx` and `lstm_ae_params.npz` are written.
- Validation FPR logged at end is < 10% (guardrail does not trip).

Verify the npz parameters:

```bash
source venv/bin/activate
python3 -c "
import numpy as np
p = np.load('ips_gateway/models/trained/lstm_ae_params.npz')
print('threshold:', float(p['threshold']))
print('active:', int(p['active_features'].sum()), '/', len(p['active_features']))
"
```

Expected: threshold roughly 1.3–1.5; active features 14/16.

- [ ] **Step 5: SKIP commit**

---

## Task 4 — Lengthen `make benchmark-quick`

**Files:**
- Modify: `Makefile`

**Context:** The current `benchmark-quick` runs 30 s per scenario. Attacks need 5 + 6×5 + 5×2 = 45 s wall time, so the last attacks fall outside the collection window. Fix: bump to 60 s (same as `benchmark`). The two targets are now functionally identical except for the echo message; we keep both as aliases.

- [ ] **Step 1: Edit the `benchmark-quick` rule in `Makefile`**

Locate the rule (around line 168):

```make
benchmark-quick:
	@echo "Quick benchmark (30s per scenario, ~5 min)..."
	@echo "Note: 30s may be too short for all 6 attacks; use 'make benchmark' for full run."
	venv/bin/python3 analysis/scripts/benchmark.py --duration 30 --with-attacks
```

Replace with:

```make
benchmark-quick:
	@echo "Quick benchmark (60s per scenario, ~6 min, fits all 6 attacks)..."
	venv/bin/python3 analysis/scripts/benchmark.py --duration 60 --with-attacks
```

- [ ] **Step 2: Smoke-check the target parses**

```bash
make -n benchmark-quick
```

Expected: shows the `--duration 60 --with-attacks` invocation.

- [ ] **Step 3: SKIP commit**

---

## Task 5 — Emit raw ML errors and build the ROC plot

**Files:**
- Modify: `ips_gateway/detectors/ml_detector.py`
- Modify: `ips_gateway/gateway.py`
- Modify: `analysis/scripts/benchmark.py`
- Modify: `analysis/scripts/plot_results.py`

**Context:** Currently `plot_ml_roc` looks for `ml_errors_normal.json` + `ml_errors_attack.json` and silently skips because nothing writes those. We change the producer side to emit one JSON-lines file per scenario (`ml_errors.jsonl`) recording every ML inference, and we change `plot_ml_roc` to label and plot from that file.

### 5.1 Add error logging to `MLDetector`

- [ ] **Step 1: Add `errors_log_path` parameter to `MLDetector`**

Edit `ips_gateway/detectors/ml_detector.py`. In the `MLDetector.__init__` method, after the existing `self.active = ...` assignment in the params-loading block, add:

```python
        # Optional per-inference error log (used by the benchmark for ROC plots).
        self.errors_log_path = os.environ.get("ML_ERRORS_LOG")
        if self.errors_log_path:
            try:
                Path(self.errors_log_path).parent.mkdir(parents=True, exist_ok=True)
                # Truncate any previous file so each gateway run starts fresh.
                Path(self.errors_log_path).write_text("")
                logger.info(f"ML errors will be logged to {self.errors_log_path}")
            except Exception as e:
                logger.warning(f"Cannot prepare ML errors log: {e}")
                self.errors_log_path = None
```

Also add `import os` and `import json` at the top of the file if not already imported (`os` is imported at line 8; check whether `json` is needed — if not present, add `import json`).

- [ ] **Step 2: Write to the log on every inference**

In `MLDetector.check`, locate the block where `reconstruction_error` is computed:

```python
            # Reconstruction error – high value means anomaly
            reconstruction_error = float(np.mean((input_data - output) ** 2))

            if reconstruction_error > self.threshold:
                ...
```

Insert, immediately after `reconstruction_error = ...` and **before** the `if reconstruction_error > self.threshold` line:

```python
            if self.errors_log_path:
                try:
                    with open(self.errors_log_path, "a") as f:
                        f.write(json.dumps({
                            "ts": time.time(),
                            "arb_id": arb_id,
                            "error": reconstruction_error,
                        }) + "\n")
                except Exception as e:
                    # Logging must never break detection. Swallow errors silently
                    # after first warning.
                    if not getattr(self, "_errlog_warned", False):
                        logger.warning(f"ML error log write failed: {e}")
                        self._errlog_warned = True
```

- [ ] **Step 3: Run the existing tests to confirm no regression**

```bash
source venv/bin/activate
pytest tests/ -v
```

Expected: 23 passed. The new behaviour is only active when `ML_ERRORS_LOG` is set in the environment; tests do not set it.

### 5.2 Pass the env var into the benchmark's gateway

- [ ] **Step 4: Wire `ML_ERRORS_LOG` in `benchmark.py:_start_gateway`**

Edit `analysis/scripts/benchmark.py`. Locate `_start_gateway`:

```python
def _start_gateway(mode: str, no_ml: bool):
    cmd = [
        "docker", "run", "-d",
        "--name", BENCH_GW,
        "--network", "host",
        "--privileged",
        "-v", f"{PROJECT_DIR}/common:/app/common:ro",
        "-v", f"{PROJECT_DIR}/logs:/app/logs",
        "-v", f"{PROJECT_DIR}/ips_gateway/models/trained:/app/models/trained:ro",
        GATEWAY_IMAGE,
        ...
    ]
    if no_ml:
        cmd.append("--no-ml")
    _run(cmd)
```

Change the function signature and body to accept a `ml_errors_log_in_container` argument and pass it as a `-e ML_ERRORS_LOG=...` flag:

```python
def _start_gateway(mode: str, no_ml: bool, ml_errors_log: str = None):
    cmd = [
        "docker", "run", "-d",
        "--name", BENCH_GW,
        "--network", "host",
        "--privileged",
        "-v", f"{PROJECT_DIR}/common:/app/common:ro",
        "-v", f"{PROJECT_DIR}/logs:/app/logs",
        "-v", f"{PROJECT_DIR}/ips_gateway/models/trained:/app/models/trained:ro",
    ]
    if ml_errors_log:
        cmd += ["-e", f"ML_ERRORS_LOG={ml_errors_log}"]
    cmd += [
        GATEWAY_IMAGE,
        "python", "gateway.py",
        "--mode", mode,
        "--unsafe-interface", "vcan0",
        "--safe-interface",   "vcan1",
    ]
    if no_ml:
        cmd.append("--no-ml")
    _run(cmd)
```

- [ ] **Step 5: Pass the env var from `run_scenario`**

Locate `run_scenario` in `benchmark.py`. Find the `_start_gateway(mode, config["no_ml"])` call. Replace it with:

```python
        ml_errors_log = (f"/app/logs/benchmark/{run_id}/{scenario_name}/ml_errors.jsonl"
                         if not config["no_ml"] else None)
        _start_gateway(mode, config["no_ml"], ml_errors_log=ml_errors_log)
```

This produces a `ml_errors.jsonl` file inside each ML-enabled scenario's directory.

- [ ] **Step 6: Tests still pass**

```bash
source venv/bin/activate
pytest tests/ -v
```

Expected: 23 passed.

### 5.3 Rewrite `plot_ml_roc` to use the new log + attack-window labels

- [ ] **Step 7: Replace `plot_ml_roc` in `plot_results.py`**

Locate the existing `def plot_ml_roc(run_dir: Path, fig_dir: Path):` block in `analysis/scripts/plot_results.py`. Replace the entire function with:

```python
def plot_ml_roc(run_dir: Path, fig_dir: Path):
    """ROC for ML detector, labelled by attack-window membership.

    Reads `<run>/ips_ml/ml_errors.jsonl` and the attack JSONs in
    `<run>/ips_ml/attacks/`. Labels each error record as attack (1) if its
    timestamp falls inside any attack window AND its arb_id is among the
    attack's injected_ids, otherwise normal (0). Sweeps thresholds and plots
    TPR vs FPR. Marks the deployed threshold (from params.npz) on the curve.
    """
    errors_path = run_dir / "ips_ml" / "ml_errors.jsonl"
    attacks_dir = run_dir / "ips_ml" / "attacks"

    if not errors_path.exists():
        logger.info(f"ML errors log not found at {errors_path}; skipping ROC plot.")
        return

    # Load attack windows for labelling.
    attacks = []
    if attacks_dir.exists():
        for p in sorted(attacks_dir.glob("*.json")):
            try:
                data = json.loads(p.read_text())
                attacks.append({
                    "start": float(data["start_time"]),
                    "end": float(data["end_time"]),
                    "ids": {int(s, 16) for s in data.get("injected_ids", [])},
                })
            except Exception:
                continue

    # Stream the error log.
    errs = []
    labels = []
    with open(errors_path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            ts = rec["ts"]
            arb_id = rec["arb_id"]
            err = rec["error"]
            is_attack = 0
            for atk in attacks:
                if atk["start"] <= ts <= atk["end"] and arb_id in atk["ids"]:
                    is_attack = 1
                    break
            errs.append(err)
            labels.append(is_attack)

    errs = np.array(errs)
    labels = np.array(labels)

    if errs.size == 0 or labels.sum() == 0 or (labels == 0).sum() == 0:
        logger.info("ROC plot needs both attack and benign samples; skipping.")
        return

    # Threshold sweep.
    lo = float(errs.min())
    hi = float(errs.max())
    thresholds = np.linspace(lo, hi, 200)
    tpr = np.array([
        ((errs > t) & (labels == 1)).sum() / max(labels.sum(), 1)
        for t in thresholds
    ])
    fpr = np.array([
        ((errs > t) & (labels == 0)).sum() / max((labels == 0).sum(), 1)
        for t in thresholds
    ])

    # AUC via trapezoidal rule (fpr ascending → reverse).
    order = np.argsort(fpr)
    auc = float(np.trapz(tpr[order], fpr[order]))

    # Deployed threshold marker.
    deployed_threshold = None
    params_path = run_dir.parent.parent / "ips_gateway" / "models" / "trained" / "lstm_ae_params.npz"
    if params_path.exists():
        try:
            deployed_threshold = float(np.load(params_path)["threshold"])
        except Exception:
            pass

    fig, ax = plt.subplots(figsize=(5, 5))
    ax.plot(fpr, tpr, label=f"ML detector (AUC={auc:.3f})")
    ax.plot([0, 1], [0, 1], "k--", alpha=0.4, label="chance")
    if deployed_threshold is not None:
        # Find the closest swept threshold.
        idx = int(np.argmin(np.abs(thresholds - deployed_threshold)))
        ax.scatter([fpr[idx]], [tpr[idx]], color="red", zorder=5,
                   label=f"deployed (thr={deployed_threshold:.3f})")
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC — ML anomaly detection")
    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(-0.02, 1.02)
    ax.grid(True, alpha=0.3)
    ax.legend(loc="lower right")
    out = fig_dir / "roc_ml.png"
    fig.tight_layout()
    fig.savefig(out, dpi=150)
    plt.close(fig)
    logger.info(f"Wrote {out}")
```

Make sure `import json` is at the top of `plot_results.py` (it's already there — verify by looking near the existing `import matplotlib`).

- [ ] **Step 8: Smoke-check the script still runs without the new data**

```bash
source venv/bin/activate
RUN=/tmp/roc_smoke; rm -rf $RUN; mkdir -p $RUN/ips_ml
cat > $RUN/all_results.json << 'EOF'
[{"scenario":"ips_ml","total_received":1000}]
EOF
cat > $RUN/detection_metrics.json << 'EOF'
{"_global":{"rules":{"FP":0},"stats":{"FP":0},"ml":{"FP":0}}}
EOF
python3 analysis/scripts/plot_results.py $RUN
```

Expected: prints `ML errors log not found at .../ml_errors.jsonl; skipping ROC plot.` and produces the other plots without crashing.

- [ ] **Step 9: SKIP commit**

---

## Task 6 — Archive stale benchmark runs

**Files:**
- Created: `logs/benchmark/archive/README.md`

**Context:** Two old benchmark runs predate the bug fixes from the previous sprint and contain inflated FPR. Move them out of the way to avoid confusion.

- [ ] **Step 1: Create the archive directory and move the old runs**

```bash
cd /home/vlad/Documents/Automotive/01_Work/CAN_injection
mkdir -p logs/benchmark/archive
for d in logs/benchmark/20260501_204836 logs/benchmark/20260506_135128; do
    if [ -d "$d" ]; then
        mv "$d" logs/benchmark/archive/
    fi
done
ls logs/benchmark/
```

Expected: only the post-fix benchmark runs and `archive/` remain at the top level.

- [ ] **Step 2: Write the README**

Create `logs/benchmark/archive/README.md` with:

```markdown
# Archived benchmark runs

These runs pre-date the bug fixes documented in
`docs/thesis/review_report.md`. They are kept for reference only — do not
cite them in the thesis or in any reports.

- `20260501_204836`: pre-active-features-fix; ML stage produced ~600 alerts
  per scenario due to degenerate normalization.
- `20260506_135128`: pre-detection-metrics-integration; no per-attack TP/FP
  breakdown available.

For valid benchmark results, see runs at the top level of
`logs/benchmark/`.
```

- [ ] **Step 3: SKIP commit**

---

## Task V — Validation re-run and documentation updates

**Files:**
- Read-only: previous step outputs
- Modify: `docs/thesis/review_report.md`
- Modify: `docs/thesis/inventory.md`

**Context:** Final integration test. Runs the full pipeline with all six fixes applied and verifies acceptance criteria. Then updates the review report and inventory with the new numbers.

- [ ] **Step 1: Confirm preconditions**

```bash
cd /home/vlad/Documents/Automotive/01_Work/CAN_injection
docker ps --format "{{.Names}}" | grep -E "can-ecu-simulator|can-attack-generator|can-data-collector" | wc -l
```

Expected: `3` (the three supporting containers must be up; the gateway may or may not be, that's handled by Task 2).

If fewer than 3:

```bash
make run
sleep 10
```

- [ ] **Step 2: Run the full benchmark with all fixes**

```bash
make benchmark
```

Expected: completes in ~6 min. Final log line says `All results → logs/benchmark/<new-run>/all_results.json`.

If `Pausing can-ips-gateway` is printed at start, Task 2 is active. If `Restarting can-ips-gateway` is printed at end, the restore worked.

- [ ] **Step 3: Generate metrics, plots, and report**

```bash
make benchmark-metrics
make benchmark-plots
make benchmark-report
```

Expected:
- `detection_metrics.json` written.
- All four PNG figures present in `<run>/figures/`:
  - `latency_cdf.png`
  - `detection_rate_per_attack.png`
  - `fpr_per_detector.png`
  - **`roc_ml.png` (new, must exist)**
- `report.md` printed to stdout.

- [ ] **Step 4: Verify acceptance criteria**

Capture the new run path:

```bash
LATEST=$(ls -td logs/benchmark/*/  | grep -v archive | head -1)
echo "Checking $LATEST"
```

Run the verification:

```bash
source venv/bin/activate
python3 << EOF
import json
from pathlib import Path
run = Path("$LATEST".strip())
results = {r["scenario"]: r for r in json.loads((run/"all_results.json").read_text())}
metrics = json.loads((run/"detection_metrics.json").read_text())

# 1. ML FPR on ips_ml < 5%
ml_fp_rate = results["ips_ml"]["ml_fp_rate"]
assert ml_fp_rate < 0.05, f"FAIL: ML FPR = {ml_fp_rate}"
print(f"PASS: ML FPR = {ml_fp_rate:.4%}")

# 2. Fuzzing recall > 0.9 in at least one stage
fz = metrics.get("fuzzing", {})
fz_recalls = {d: fz.get(d, {}).get("recall", 0) or 0 for d in ("rules","stats","ml")}
assert max(fz_recalls.values()) > 0.9, f"FAIL: fuzzing recalls = {fz_recalls}"
print(f"PASS: fuzzing recall = {max(fz_recalls.values()):.2%} (best stage)")

# 3. Replay recall > 0.3 in at least one stage
rp = metrics.get("replay", {})
rp_recalls = {d: rp.get(d, {}).get("recall", 0) or 0 for d in ("rules","stats","ml")}
assert max(rp_recalls.values()) > 0.3, f"FAIL: replay recalls = {rp_recalls}"
print(f"PASS: replay recall = {max(rp_recalls.values()):.2%}")

# 4. forward_rate ≤ 1.05 in all 4 scenarios (small margin for measurement noise)
for s, r in results.items():
    fr = r.get("forward_rate")
    if fr is not None:
        assert fr <= 1.05, f"FAIL: {s} forward_rate = {fr}"
        print(f"PASS: {s} forward_rate = {fr:.3f}")

# 5. All 4 plots exist
for fn in ("latency_cdf.png","detection_rate_per_attack.png","fpr_per_detector.png","roc_ml.png"):
    p = run / "figures" / fn
    assert p.exists(), f"FAIL: {fn} missing"
print(f"PASS: all 4 figures present in {run/'figures'}")

print("\nALL ACCEPTANCE CRITERIA MET")
EOF
```

If any assertion fails, the corresponding bug fix did not work — stop and surface the failure as `BLOCKED` to the controller.

- [ ] **Step 5: Verify trainer image size**

```bash
docker images can-ips/trainer --format "{{.Size}}"
```

Expected: under 2 GB (likely 1.4–1.7 GB).

- [ ] **Step 6: Update `docs/thesis/review_report.md`**

Edit `docs/thesis/review_report.md`:

**(a) Update §4.2 "Root cause" paragraph.** Find:

```
**Root cause.** SocketCAN virtual interfaces by default loop back transmitted
frames to all listeners on the same interface.
```

Replace with:

```
**Root cause (corrected during fix sprint).** The `make run` testbed leaves
`can-ips-gateway` running while the benchmark spawns its own
`can-ips-bench-gw`. Both containers read vcan0 and forward to vcan1, so each
forwarded frame appears twice on vcan1.
```

Then in the same section, find:

```
**Fix priority:** medium. Cosmetic for the central methodology but visible in every benchmark table. Fixable in `data_collector` by setting `bus.recv_own_messages = False` or by deduplicating in `latency_analyzer.compute_latency`...
```

Replace with:

```
**Fix priority (closed).** Resolved in the 2026-05-16 bug-fix sprint by
pausing `can-ips-gateway` for the duration of the benchmark and restoring
it after. See `analysis/scripts/benchmark.py:main()` and the spec at
`docs/superpowers/specs/2026-05-16-review-bug-fixes-design.md` §"Fix 2".
```

**(b) Add a Status column / closed marker to §8 "Summary Table".** Find:

```
| Fuzzing/replay recall under-reported | **CRITICAL** | 5 min code + 15 min re-run | Open |
| vcan1 throughput double-counted | MAJOR | 30–60 min | Open |
| Trainer image size | MINOR | 10 min | Open |
| ROC plot not produced | MINOR | 1–2 h | Open |
| Stale benchmark runs in `logs/benchmark/` | MINOR | 5 min | Open |
| `benchmark-quick` duration too short | MINOR | 5 min | Open |
```

Replace each "Open" with "**Closed (2026-05-16)**".

- [ ] **Step 7: Update `docs/thesis/inventory.md`**

Edit `docs/thesis/inventory.md`. Section 5 currently lists two benchmark runs (`20260510_210532` and `20260510_225326`).

Append a new bullet for the new run produced by the validation step, copying the structure of the existing two. Fill in:
- ML FPR from `results["ips_ml"]["ml_fp_rate"]` (multiply by 100 for %)
- Recall per attack from `detection_metrics.json` — the max across stages, per attack

Use this command to produce the values:

```bash
LATEST=$(ls -td logs/benchmark/*/  | grep -v archive | head -1)
source venv/bin/activate
python3 << EOF
import json
from pathlib import Path
run = Path("$LATEST".strip())
results = {r["scenario"]: r for r in json.loads((run/"all_results.json").read_text())}
metrics = json.loads((run/"detection_metrics.json").read_text())
print(f"Run: {run.name}")
print(f"ML FPR: {results['ips_ml']['ml_fp_rate']:.4%}")
for atk in sorted(metrics.keys()):
    if atk.startswith("_"): continue
    recalls = {d: (metrics[atk][d].get("recall") or 0) for d in ("rules","stats","ml")}
    best = max(recalls.items(), key=lambda x: x[1])
    print(f"  {atk}: best recall {best[1]:.2%} ({best[0]})")
EOF
```

Take the printed values and add them as a third sub-section "### Rulare 3 — `logs/benchmark/<new>/` (post bug-fix sprint, 30-min model)" mirroring the format of the existing sub-sections 1 and 2 in inventory.md §5.

- [ ] **Step 8: SKIP commit**

---

## End-of-plan checklist

- [ ] All 6 fixes implemented
- [ ] All existing unit tests still pass (23/23)
- [ ] New benchmark run produced, with all 4 PNGs (including new `roc_ml.png`)
- [ ] Acceptance criteria from spec satisfied (see Task V Step 4)
- [ ] Review report and inventory updated
- [ ] Trainer image < 2 GB
- [ ] No files committed (user will review the diff and decide commit strategy)

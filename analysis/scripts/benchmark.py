#!/usr/bin/env python3
# analysis/scripts/benchmark.py
"""CAN IPS Benchmark Orchestrator.

Runs 4 scenarios sequentially, collecting traffic CSV + gateway logs +
docker resource stats per scenario.

Usage:
    python analysis/scripts/benchmark.py --duration 60
    python analysis/scripts/benchmark.py --scenario ips_ml --duration 30

Prerequisites:
    make setup        # vcan0 + vcan1 must exist
    make build        # Docker images must be built
    docker start can-ecu-simulator   # ECU traffic must be flowing
"""
import sys, os
_SCRIPTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _SCRIPTS)
sys.path.insert(0, os.path.dirname(os.path.dirname(_SCRIPTS)))

import argparse
import json
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

from latency_analyzer import compute_latency
from log_parser import parse_gateway_log

PROJECT_DIR    = Path(__file__).parent.parent.parent.resolve()
GATEWAY_IMAGE  = "can-ips/ips-gateway:latest"
COLLECTOR_IMAGE = "can-ips/data-collector:latest"
BENCH_GW       = "can-ips-bench-gw"
WARMUP_S       = 15   # statistical detector learning phase

SCENARIOS = {
    "no_gateway": {"mode": None,  "no_ml": True},
    "ids_no_ml":  {"mode": "ids", "no_ml": True},
    "ips_no_ml":  {"mode": "ips", "no_ml": True},
    "ips_ml":     {"mode": "ips", "no_ml": False},
}


# ── Docker helpers ──────────────────────────────────────────────────────────

def _run(cmd: list, **kwargs) -> subprocess.CompletedProcess:
    print("  $", " ".join(cmd))
    return subprocess.run(cmd, check=True, **kwargs)


def _silent(cmd: list) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True)


def _stop_bench_gw():
    _silent(["docker", "stop", BENCH_GW])
    _silent(["docker", "rm",   BENCH_GW])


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
        "python", "gateway.py",
        "--mode", mode,
        "--unsafe-interface", "vcan0",
        "--safe-interface",   "vcan1",
    ]
    if no_ml:
        cmd.append("--no-ml")
    _run(cmd)


# ── Collection helpers ──────────────────────────────────────────────────────

def _collect_traffic(run_id: str, scenario: str, duration: int):
    """Blocking: starts a data-collector container and waits for it to finish."""
    out_path = f"/app/logs/benchmark/{run_id}/{scenario}/traffic.csv"
    _run([
        "docker", "run", "--rm",
        "--network", "host", "--privileged",
        "-v", f"{PROJECT_DIR}/logs:/app/logs",
        COLLECTOR_IMAGE,
        "python", "collector.py",
        "--interfaces", "vcan0", "vcan1",
        "--output", out_path,
        "--duration", str(duration),
    ])


def _poll_resources(duration: int, interval: float = 2.0) -> list:
    """Poll docker stats for BENCH_GW every `interval` seconds."""
    samples = []
    end = time.time() + duration
    while time.time() < end:
        r = subprocess.run(
            ["docker", "stats", BENCH_GW, "--no-stream", "--format", "{{json .}}"],
            capture_output=True, text=True,
        )
        if r.returncode == 0 and r.stdout.strip():
            try:
                samples.append(json.loads(r.stdout.strip()))
            except json.JSONDecodeError:
                pass
        time.sleep(interval)
    return samples


def _parse_cpu(s: str) -> float:
    return float(s.strip().rstrip('%'))


def _parse_mem_mb(s: str) -> float:
    used = s.split('/')[0].strip()
    if used.endswith('GiB'):
        return float(used[:-3]) * 1024
    if used.endswith('MiB'):
        return float(used[:-3])
    if used.endswith('KiB'):
        return float(used[:-3]) / 1024
    return 0.0


def _summarize_resources(samples: list) -> dict:
    if not samples:
        return {'cpu_mean_pct': None, 'cpu_max_pct': None,
                'mem_mean_mb': None,  'mem_max_mb': None}
    cpus = [_parse_cpu(s['CPUPerc']) for s in samples]
    mems = [_parse_mem_mb(s['MemUsage']) for s in samples]
    return {
        'cpu_mean_pct': round(sum(cpus) / len(cpus), 2),
        'cpu_max_pct':  round(max(cpus), 2),
        'mem_mean_mb':  round(sum(mems) / len(mems), 1),
        'mem_max_mb':   round(max(mems), 1),
    }


# ── Scenario runner ─────────────────────────────────────────────────────────

def run_scenario(run_id: str, scenario_name: str, config: dict,
                 run_dir: Path, duration: int) -> dict:
    print(f"\n{'='*60}")
    print(f"Scenario: {scenario_name}")
    print(f"{'='*60}")

    scenario_dir = run_dir / scenario_name
    scenario_dir.mkdir(parents=True, exist_ok=True)

    _stop_bench_gw()  # remove any leftover container

    mode = config["mode"]
    if mode is not None:
        print(f"  Starting gateway (mode={mode}, no_ml={config['no_ml']})...")
        _start_gateway(mode, config["no_ml"])
        print(f"  Warming up {WARMUP_S}s (statistical detector learning)...")
        time.sleep(WARMUP_S)

    # Parallel: collect traffic + poll docker stats
    print(f"  Collecting {duration}s of data...")
    resource_samples: list = []
    lock = threading.Lock()

    def _res_worker():
        s = _poll_resources(duration)
        with lock:
            resource_samples.extend(s)

    t_traffic  = threading.Thread(
        target=_collect_traffic, args=(run_id, scenario_name, duration))
    t_resources = threading.Thread(target=_res_worker)

    t_traffic.start()
    if mode is not None:
        t_resources.start()

    t_traffic.join()
    if mode is not None:
        t_resources.join()

    # Capture gateway logs then stop
    gateway_log = ""
    if mode is not None:
        r = subprocess.run(["docker", "logs", BENCH_GW],
                           capture_output=True, text=True)
        gateway_log = r.stdout + r.stderr
        (scenario_dir / "gateway.log").write_text(gateway_log)
        _stop_bench_gw()

    (scenario_dir / "resources.json").write_text(
        json.dumps(resource_samples, indent=2))

    # Compute all metrics
    traffic_csv = scenario_dir / "traffic.csv"
    latency_stats  = compute_latency(str(traffic_csv)) if traffic_csv.exists() else {}
    log_stats      = parse_gateway_log(gateway_log)
    resource_stats = _summarize_resources(resource_samples)

    results = {
        "scenario":   scenario_name,
        "duration_s": duration,
        "timestamp":  datetime.now().isoformat(),
        **latency_stats,
        **log_stats,
        **resource_stats,
    }

    (scenario_dir / "results.json").write_text(json.dumps(results, indent=2))
    print(f"  Saved → {scenario_dir / 'results.json'}")
    return results


# ── Entry point ─────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="CAN IPS Benchmark Orchestrator")
    parser.add_argument("--duration", "-d", type=int, default=60,
                        help="Seconds of traffic collection per scenario (default: 60)")
    parser.add_argument("--scenario", "-s", choices=list(SCENARIOS.keys()),
                        default=None,
                        help="Run only one scenario (default: all four)")
    args = parser.parse_args()

    run_id  = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = PROJECT_DIR / "logs" / "benchmark" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    print(f"Benchmark run: {run_id}")
    print(f"Output dir:    {run_dir}")

    to_run = ({args.scenario: SCENARIOS[args.scenario]}
              if args.scenario else SCENARIOS)

    all_results = []
    for name, cfg in to_run.items():
        result = run_scenario(run_id, name, cfg, run_dir, args.duration)
        all_results.append(result)

    (run_dir / "all_results.json").write_text(json.dumps(all_results, indent=2))
    print(f"\nAll results → {run_dir / 'all_results.json'}")
    print(f"Generate report:\n  python analysis/scripts/benchmark_report.py {run_dir}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# analysis/scripts/benchmark_report.py
"""Generate markdown comparison table from benchmark results.

Usage:
    python analysis/scripts/benchmark_report.py logs/benchmark/20260501_120000
    python analysis/scripts/benchmark_report.py logs/benchmark/20260501_120000 --output report.md
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import argparse
import json
from pathlib import Path

SCENARIO_LABELS = {
    "no_gateway": "No Gateway",
    "ids_no_ml":  "IDS (no ML)",
    "ips_no_ml":  "IPS (no ML)",
    "ips_ml":     "IPS + ML",
}
SCENARIO_ORDER = ["no_gateway", "ids_no_ml", "ips_no_ml", "ips_ml"]


def _fmt(val, spec=".2f", na="N/A"):
    return na if val is None else format(val, spec)


def _detection_table(run_dir: Path) -> str:
    metrics_path = run_dir / "detection_metrics.json"
    if not metrics_path.exists():
        return ""
    metrics = json.loads(metrics_path.read_text())
    attacks = [a for a in metrics if not a.startswith("_")]
    if not attacks:
        return ""

    lines = ["", "## Detection Performance", "",
             "| Attack | Rules (P/R/F1) | Stats (P/R/F1) | ML (P/R/F1) |",
             "|---|---|---|---|"]
    for atk in attacks:
        cells = [atk]
        for d in ("rules", "stats", "ml"):
            m = metrics[atk][d]
            p, r, f1 = m.get("precision"), m.get("recall"), m.get("f1")
            cells.append(
                f"{(p or 0):.2f} / {(r or 0):.2f} / {(f1 or 0):.2f}"
            )
        lines.append("| " + " | ".join(cells) + " |")

    fp_row = ["**Global FP**", "", "", ""]
    for i, d in enumerate(("rules", "stats", "ml")):
        fp_row[i + 1] = str(metrics["_global"][d]["FP"])
    lines.append("| " + " | ".join(fp_row) + " |")
    return "\n".join(lines) + "\n"


def _figures_section(run_dir: Path) -> str:
    fig_dir = run_dir / "figures"
    if not fig_dir.exists():
        return ""
    pngs = sorted(fig_dir.glob("*.png"))
    if not pngs:
        return ""
    lines = ["", "## Figures", ""]
    for p in pngs:
        rel = f"figures/{p.name}"
        lines.append(f"![{p.stem}]({rel})")
        lines.append("")
    return "\n".join(lines) + "\n"


def generate_report(run_dir) -> str:
    run_dir = Path(run_dir)
    summary = run_dir / "all_results.json"
    if not summary.exists():
        return f"ERROR: {summary} not found. Run benchmark first."

    all_results = json.loads(summary.read_text())
    by_scenario = {r["scenario"]: r for r in all_results}
    cols = [s for s in SCENARIO_ORDER if s in by_scenario]
    headers = ["Metric"] + [SCENARIO_LABELS.get(c, c) for c in cols]

    def row(label, key, spec=".2f", scale=1.0):
        cells = [label]
        for s in cols:
            v = by_scenario[s].get(key)
            cells.append(_fmt(None if v is None else v * scale, spec))
        return cells

    rows = [
        row("Throughput vcan0 (fps)",       "throughput_vcan0_fps", ".1f"),
        row("Throughput vcan1 (fps)",        "throughput_vcan1_fps", ".1f"),
        row("Forward rate (%)",              "forward_rate",         ".1f", 100),
        row("Frames matched for latency",    "n_matched",            ".0f"),
        row("Latency mean (ms)",             "latency_mean_ms",      ".3f"),
        row("Latency median (ms)",           "latency_median_ms",    ".3f"),
        row("Latency p95 (ms)",              "latency_p95_ms",       ".3f"),
        row("Latency p99 (ms)",              "latency_p99_ms",       ".3f"),
        row("Latency std (ms)",              "latency_std_ms",       ".3f"),
        row("Gateway frames received",       "total_received",       ".0f"),
        row("Gateway frames blocked",        "total_blocked",        ".0f"),
        row("CPU mean (%)",                  "cpu_mean_pct",         ".1f"),
        row("CPU max (%)",                   "cpu_max_pct",          ".1f"),
        row("Memory mean (MB)",              "mem_mean_mb",          ".1f"),
        row("Memory max (MB)",               "mem_max_mb",           ".1f"),
        row("ML anomaly alerts",             "ml_anomaly_count",     ".0f"),
        row("ML false positive rate (%)",    "ml_fp_rate",           ".3f", 100),
    ]

    col_w = [max(len(r[i]) for r in [headers] + rows) for i in range(len(headers))]

    def md_row(r):
        return "| " + " | ".join(r[i].ljust(col_w[i]) for i in range(len(r))) + " |"

    sep = "| " + " | ".join("-" * w for w in col_w) + " |"

    duration = all_results[0].get("duration_s", "?")
    lines = [
        "# CAN IPS Benchmark Report",
        "",
        f"**Run:** `{run_dir.name}`  ",
        f"**Collection duration per scenario:** {duration}s",
        "",
        md_row(headers),
        sep,
        *[md_row(r) for r in rows],
        "",
        "## Notes",
        "- **Latency** = forwarding delay vcan0→vcan1; frames matched by (arb_id, payload).",
        "- **Forward rate** = vcan1 frames / vcan0 frames.",
        "- **ML false positive rate** = ML_ANOMALY alerts / total frames received (normal traffic only).",
        "- **N/A** = metric not applicable for this scenario.",
    ]
    body = "\n".join(lines)
    body += _detection_table(run_dir)
    body += _figures_section(run_dir)
    return body


def main():
    parser = argparse.ArgumentParser(description="CAN IPS Benchmark Report Generator")
    parser.add_argument("run_dir", help="Path to benchmark run directory "
                                        "(e.g. logs/benchmark/20260501_120000)")
    parser.add_argument("--output", "-o", default=None,
                        help="Save to file instead of printing to stdout")
    args = parser.parse_args()

    report = generate_report(args.run_dir)

    if args.output:
        Path(args.output).write_text(report)
        print(f"Report saved to {args.output}")
    else:
        print(report)


if __name__ == "__main__":
    main()

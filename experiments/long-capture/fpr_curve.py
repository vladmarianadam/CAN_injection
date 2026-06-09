#!/usr/bin/env python3
"""Generate the FPR-vs-training-duration figure for the Discussion chapter.

Reads ML FPR from three reference benchmark runs and plots them on a
log-scaled training-duration axis. Threshold values from each model's
params.npz are shown as annotations.
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

PROJECT_DIR = Path(__file__).resolve().parents[2]

POINTS = [
    {
        "label": "5 min",
        "duration_min": 5,
        "run_dir": "logs/benchmark/20260510_210532",
        "threshold": 1.42,
    },
    {
        "label": "30 min",
        "duration_min": 30,
        "run_dir": "logs/benchmark/20260516_004112",
        "threshold": 1.38,
    },
    {
        "label": "2 h",
        "duration_min": 120,
        "run_dir": "logs/benchmark/20260516_084606",
        "threshold": 2.46,
    },
]


def ml_fpr_from_run(run_dir: Path) -> float:
    """Return the ips_ml scenario's `ml_fp_rate` from all_results.json."""
    summary = json.loads((run_dir / "all_results.json").read_text())
    for r in summary:
        if r["scenario"] == "ips_ml":
            return float(r["ml_fp_rate"])
    raise KeyError("ips_ml scenario not in summary")


def main():
    out_dir = Path(__file__).parent / "figures"
    out_dir.mkdir(parents=True, exist_ok=True)

    xs = []
    ys = []
    labels = []
    thresholds = []
    for p in POINTS:
        run = PROJECT_DIR / p["run_dir"]
        fpr = ml_fpr_from_run(run)
        xs.append(p["duration_min"])
        ys.append(fpr * 100)  # percent
        labels.append(p["label"])
        thresholds.append(p["threshold"])

    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.plot(xs, ys, marker="o", linewidth=2, markersize=10, color="C0")
    for x, y, lab, th in zip(xs, ys, labels, thresholds):
        ax.annotate(
            f"{lab}\nthr={th:.2f}\nFPR={y:.3f}%",
            xy=(x, y),
            xytext=(8, 8),
            textcoords="offset points",
            fontsize=9,
        )

    ax.set_xscale("log")
    ax.set_xlabel("Benign training data (minutes, log scale)")
    ax.set_ylabel("ML False Positive Rate (%) — 60 s benchmark window")
    ax.set_title("ML FPR vs. benign-training-data duration")
    ax.set_xticks(xs)
    ax.set_xticklabels([str(x) for x in xs])
    ax.grid(True, alpha=0.3, which="both")
    ax.set_ylim(0, max(ys) * 1.4)
    out = out_dir / "fpr_vs_training_duration.png"
    fig.tight_layout()
    fig.savefig(out, dpi=150)
    plt.close(fig)
    print(f"Wrote {out}")

    # Also dump the underlying numbers as a CSV for easy citation.
    csv_out = out_dir / "fpr_vs_training_duration.csv"
    with open(csv_out, "w") as f:
        f.write("training_duration_min,training_data_label,ml_fpr_pct,deployed_threshold\n")
        for x, y, lab, th in zip(xs, ys, labels, thresholds):
            f.write(f"{x},{lab},{y:.4f},{th}\n")
    print(f"Wrote {csv_out}")


if __name__ == "__main__":
    main()

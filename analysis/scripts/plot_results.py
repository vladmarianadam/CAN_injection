"""Generate the four benchmark figures.

Usage:
    python analysis/scripts/plot_results.py logs/benchmark/<run>
"""
import argparse
import json
import logging
from pathlib import Path

import matplotlib
matplotlib.use("Agg")  # headless
import matplotlib.pyplot as plt
import numpy as np

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


SCENARIO_LABELS = {
    "no_gateway": "No Gateway",
    "ids_no_ml":  "IDS",
    "ips_no_ml":  "IPS",
    "ips_ml":     "IPS+ML",
}


def plot_latency_cdf(run_dir: Path, fig_dir: Path):
    """Step-CDF of per-frame latency for each scenario."""
    fig, ax = plt.subplots(figsize=(7, 4))
    plotted = False
    for sid, label in SCENARIO_LABELS.items():
        lat_path = run_dir / sid / "latencies_ms.json"
        if not lat_path.exists():
            continue
        lats = np.array(json.loads(lat_path.read_text()))
        if len(lats) == 0:
            continue
        x = np.sort(lats)
        y = np.arange(1, len(x) + 1) / len(x)
        ax.step(x, y, where="post", label=label)
        plotted = True
    if not plotted:
        plt.close(fig)
        logger.info("No latency data found; skipping latency_cdf.png")
        return
    ax.set_xlabel("Latency (ms)")
    ax.set_ylabel("CDF")
    ax.set_title("Per-frame latency CDF")
    ax.set_xscale("log")
    ax.grid(True, alpha=0.3)
    ax.legend()
    out = fig_dir / "latency_cdf.png"
    fig.tight_layout(); fig.savefig(out, dpi=150); plt.close(fig)
    logger.info(f"Wrote {out}")


def plot_detection_rate_per_attack(metrics: dict, fig_dir: Path):
    """Grouped bar chart: x=attack, color=detector, y=recall."""
    detectors = ["rules", "stats", "ml"]
    attacks = [a for a in metrics if not a.startswith("_")]
    if not attacks:
        return
    width = 0.25
    x = np.arange(len(attacks))
    fig, ax = plt.subplots(figsize=(8, 4))
    for i, d in enumerate(detectors):
        vals = [(metrics[a][d].get("recall") or 0.0) * 100 for a in attacks]
        ax.bar(x + (i - 1) * width, vals, width, label=d.upper())
    ax.set_xticks(x); ax.set_xticklabels(attacks, rotation=15)
    ax.set_ylabel("Recall (%)")
    ax.set_title("Detection rate per attack, per detector stage")
    ax.set_ylim(0, 105)
    ax.legend()
    ax.grid(True, axis="y", alpha=0.3)
    out = fig_dir / "detection_rate_per_attack.png"
    fig.tight_layout(); fig.savefig(out, dpi=150); plt.close(fig)
    logger.info(f"Wrote {out}")


def plot_fpr_per_detector(metrics: dict, run_dir: Path, fig_dir: Path):
    """Bar chart of FPR per detector, on the no-attack baseline."""
    summary = run_dir / "all_results.json"
    if not summary.exists():
        return
    by_scn = {r["scenario"]: r for r in json.loads(summary.read_text())}
    n_received = by_scn.get("ips_ml", {}).get("total_received", 0) or 1

    detectors = ["rules", "stats", "ml"]
    fprs = [metrics["_global"][d]["FP"] / n_received * 100 for d in detectors]

    fig, ax = plt.subplots(figsize=(5, 4))
    ax.bar(detectors, fprs, color=["C0", "C1", "C2"])
    ax.set_ylabel("False Positive Rate (%)")
    ax.set_title("False positives per detector (normal traffic)")
    ax.grid(True, axis="y", alpha=0.3)
    out = fig_dir / "fpr_per_detector.png"
    fig.tight_layout(); fig.savefig(out, dpi=150); plt.close(fig)
    logger.info(f"Wrote {out}")


def plot_ml_roc(run_dir: Path, fig_dir: Path):
    """ROC for ML detector, labelled by attack-window membership.

    Reads `<run>/ips_ml/ml_errors.jsonl` and the attack JSONs in
    `<run>/ips_ml/attacks/`. Labels each error record as attack (1) if its
    timestamp falls inside any attack window AND its arb_id is among that
    attack's injected_ids, otherwise normal (0). Sweeps thresholds and plots
    TPR vs FPR. Marks the deployed threshold on the curve.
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

    order = np.argsort(fpr)
    # np.trapezoid (numpy>=2.0); fall back to np.trapz on older numpy.
    _trapz = getattr(np, "trapezoid", None) or np.trapz
    auc = float(_trapz(tpr[order], fpr[order]))

    deployed_threshold = None
    params_path = Path(__file__).resolve().parents[2] / "ips_gateway" / "models" / "trained" / "lstm_ae_params.npz"
    if params_path.exists():
        try:
            deployed_threshold = float(np.load(params_path)["threshold"])
        except Exception:
            pass

    fig, ax = plt.subplots(figsize=(5, 5))
    ax.plot(fpr, tpr, label=f"ML detector (AUC={auc:.3f})")
    ax.plot([0, 1], [0, 1], "k--", alpha=0.4, label="chance")
    if deployed_threshold is not None:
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


def main():
    p = argparse.ArgumentParser()
    p.add_argument("run_dir", help="benchmark run directory")
    args = p.parse_args()
    run_dir = Path(args.run_dir)
    fig_dir = run_dir / "figures"
    fig_dir.mkdir(exist_ok=True)

    metrics_path = run_dir / "detection_metrics.json"
    metrics = (json.loads(metrics_path.read_text())
               if metrics_path.exists() else {"_global": {
                   "rules": {"FP": 0}, "stats": {"FP": 0}, "ml": {"FP": 0}}})

    plot_latency_cdf(run_dir, fig_dir)
    plot_detection_rate_per_attack(metrics, fig_dir)
    plot_fpr_per_detector(metrics, run_dir, fig_dir)
    plot_ml_roc(run_dir, fig_dir)


if __name__ == "__main__":
    main()

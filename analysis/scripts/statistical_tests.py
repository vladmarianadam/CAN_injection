#!/usr/bin/env python3
"""Statistical Analysis for CAN IPS Experiments.

Computes detection metrics, confidence intervals, and statistical tests.

Usage:
    python statistical_tests.py --logs-dir logs/trials
"""
import argparse
import json
import glob
import os
from pathlib import Path
from typing import List, Dict, Tuple
from collections import defaultdict

import numpy as np

try:
    from scipy import stats
except ImportError:
    print("WARNING: scipy not installed. Some tests unavailable.")
    stats = None


def wilson_confidence_interval(successes: int, total: int,
                                confidence: float = 0.95) -> Tuple[float, float]:
    """Wilson score interval for a proportion.

    More accurate than normal approximation for small samples or extreme proportions.

    Args:
        successes: Number of successes
        total: Total trials
        confidence: Confidence level (default 0.95)

    Returns:
        Tuple of (lower, upper) bounds
    """
    if total == 0:
        return 0.0, 0.0

    if stats is None:
        # Fallback to simple interval
        p = successes / total
        margin = 1.96 * np.sqrt(p * (1-p) / total)
        return max(0, p - margin), min(1, p + margin)

    z = stats.norm.ppf(1 - (1 - confidence) / 2)
    p = successes / total
    denom = 1 + z**2 / total
    center = (p + z**2 / (2 * total)) / denom
    spread = z * np.sqrt((p * (1 - p) + z**2 / (4 * total)) / total) / denom

    return max(0, center - spread), min(1, center + spread)


def compute_mcc(tp: int, tn: int, fp: int, fn: int) -> float:
    """Matthews Correlation Coefficient.

    Ranges from -1 to +1, with 0 being random.
    Better than accuracy for imbalanced datasets.

    Args:
        tp: True positives
        tn: True negatives
        fp: False positives
        fn: False negatives

    Returns:
        MCC value
    """
    numerator = (tp * tn) - (fp * fn)
    denominator = np.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))

    if denominator == 0:
        return 0.0

    return numerator / denominator


def wilcoxon_test(a: List[float], b: List[float],
                   name_a: str, name_b: str) -> Dict:
    """Wilcoxon signed-rank test for paired samples.

    Args:
        a: First sample
        b: Second sample
        name_a: Name of first sample
        name_b: Name of second sample

    Returns:
        Dictionary with test results
    """
    if stats is None:
        return {"error": "scipy not installed"}

    # Filter to pairs where both have values
    pairs = [(x, y) for x, y in zip(a, b) if x is not None and y is not None]
    if len(pairs) < 10:
        return {"error": f"Insufficient paired data ({len(pairs)} pairs)"}

    a_vals = [p[0] for p in pairs]
    b_vals = [p[1] for p in pairs]

    stat, p_value = stats.wilcoxon(a_vals, b_vals)

    # Cliff's delta (effect size)
    n = len(pairs)
    dominance = sum(1 for a, b in pairs if a > b) - sum(1 for a, b in pairs if a < b)
    cliffs_d = dominance / (n * n) if n > 0 else 0

    return {
        "test": "Wilcoxon signed-rank",
        "comparison": f"{name_a} vs {name_b}",
        "n_pairs": len(pairs),
        "statistic": float(stat),
        "p_value": float(p_value),
        "cliffs_delta": float(cliffs_d),
        "significant": p_value < 0.05,
        "median_a": float(np.median(a_vals)),
        "median_b": float(np.median(b_vals))
    }


def analyze_trial_results(trial_dir: Path) -> Dict:
    """Analyze results from a single trial.

    Args:
        trial_dir: Path to trial directory

    Returns:
        Analysis results dictionary
    """
    metadata_path = trial_dir / "metadata.json"
    if not metadata_path.exists():
        return {"error": "No metadata.json found"}

    with open(metadata_path) as f:
        metadata = json.load(f)

    # Look for attack result JSON
    result_files = list(trial_dir.glob("*_result.json"))
    attack_result = None
    if result_files:
        with open(result_files[0]) as f:
            attack_result = json.load(f)

    return {
        "trial_id": metadata.get("trial_id"),
        "attack_type": metadata.get("attack_type"),
        "attack_duration": metadata.get("attack_duration_s"),
        "frames_injected": attack_result.get("frames_injected", 0) if attack_result else 0,
        "success": metadata.get("attack_return_code", -1) == 0
    }


def generate_report(logs_dir: str) -> str:
    """Generate statistical analysis report.

    Args:
        logs_dir: Path to logs/trials directory

    Returns:
        Report text
    """
    trials_path = Path(logs_dir)
    if not trials_path.exists():
        return f"ERROR: Directory not found: {logs_dir}"

    # Collect all trial results
    results_by_attack = defaultdict(list)
    trial_dirs = list(trials_path.glob("*/"))

    for trial_dir in trial_dirs:
        result = analyze_trial_results(trial_dir)
        if "error" not in result:
            attack_type = result.get("attack_type", "unknown")
            results_by_attack[attack_type].append(result)

    # Generate report
    lines = []
    lines.append("=" * 70)
    lines.append("CAN IPS EXPERIMENT ANALYSIS REPORT")
    lines.append("=" * 70)
    lines.append("")

    total_trials = sum(len(v) for v in results_by_attack.values())
    lines.append(f"Total trials analyzed: {total_trials}")
    lines.append(f"Attack types: {list(results_by_attack.keys())}")
    lines.append("")

    # Per-attack analysis
    lines.append("-" * 70)
    lines.append("PER-ATTACK ANALYSIS")
    lines.append("-" * 70)

    for attack_type, trials in sorted(results_by_attack.items()):
        lines.append(f"\n{attack_type.upper()}:")
        lines.append(f"  Trials: {len(trials)}")

        successful = sum(1 for t in trials if t.get("success", False))
        frames = [t.get("frames_injected", 0) for t in trials]

        lines.append(f"  Successful: {successful}/{len(trials)}")
        lines.append(f"  Frames injected: mean={np.mean(frames):.0f}, "
                    f"std={np.std(frames):.0f}")

        # Detection rate CI
        # (Assuming detected = blocked in IPS mode)
        lower, upper = wilson_confidence_interval(successful, len(trials))
        lines.append(f"  Success rate: {successful/len(trials)*100:.1f}% "
                    f"(95% CI: {lower*100:.1f}-{upper*100:.1f}%)")

    lines.append("")
    lines.append("-" * 70)
    lines.append("RECOMMENDED METRICS FOR PAPER")
    lines.append("-" * 70)
    lines.append("""
Key metrics to report:
  - Detection rate with 95% Wilson CI per attack type
  - Detection latency: median, 95th, 99th percentile
  - Per-attack-type confusion matrix
  - MCC (Matthews Correlation Coefficient)
  - Wilcoxon signed-rank test for tool comparisons
  - Cliff's delta effect sizes
  - Resource usage: CPU, memory by component
""")

    lines.append("=" * 70)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Statistical Analysis for CAN IPS Experiments"
    )
    parser.add_argument(
        "--logs-dir",
        default="logs/trials",
        help="Directory containing trial results"
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Output file for report (default: stdout)"
    )
    args = parser.parse_args()

    report = generate_report(args.logs_dir)

    if args.output:
        with open(args.output, "w") as f:
            f.write(report)
        print(f"Report saved to {args.output}")
    else:
        print(report)


if __name__ == "__main__":
    main()

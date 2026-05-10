"""Compute per-detector / per-attack detection metrics from gateway logs.

Inputs:
    --gateway-log : path to a file containing the IPS gateway stdout/stderr
    --attacks-dir : directory with <attack>_<timestamp>.json files (from
                    attack_runner.py save_result)
Output:
    JSON with TP/FP/FN/TN, precision, recall, F1 per (attack, detector).
"""
import argparse
import datetime as dt
import json
import logging
import re
from pathlib import Path

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

# Map alert prefix → detector stage
DETECTOR_FOR_ALERT = {
    "BLACKLIST":           "rules",
    "DANGEROUS_UDS":       "rules",
    "DIAGNOSTIC_BLOCKED":  "rules",
    "UNKNOWN_ID":          "rules",
    "MALICIOUS_PAYLOAD":   "rules",
    "RATE_EXCEEDED":       "stats",
    "HIGH_ENTROPY":        "stats",
    "PAYLOAD_JUMP":        "stats",
    "IAT_ANOMALY":         "stats",
    "ML_ANOMALY":          "ml",
}

ALERT_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2}[,\.]\d+)\s+"
    r"\[IPS\]\s+WARNING:\s+ALERT:\s+(\w+):\s+(?:ID\s+)?0x([0-9A-Fa-f]+)"
)


def _to_epoch(day: str, hms: str) -> float:
    """Convert 'YYYY-MM-DD' + 'HH:MM:SS[.,]ffff' to a Unix epoch.

    The IPS gateway runs in a Docker container with default UTC system
    timezone, so its log timestamps are UTC wall-clock strings (no tz
    suffix). Attack JSONs use time.time() which is UTC epoch directly. We
    parse the log time as UTC so both align in epoch space.

    If a future deployment localizes the container's timezone, this needs
    to follow that change (or, better, the gateway logger should emit ISO
    timestamps with explicit tz suffix).
    """
    hms = hms.replace(",", ".")
    t = dt.datetime.fromisoformat(f"{day}T{hms}")
    return t.replace(tzinfo=dt.timezone.utc).timestamp()


def parse_alerts(log_text: str, day: str | None = None) -> list[dict]:
    """Extract alerts from gateway log text. `day` overrides the date for
    tests that build short fixture lines without a full datetime."""
    out = []
    for line in log_text.splitlines():
        m = ALERT_RE.match(line)
        if not m:
            continue
        d, hms, alert_type, arb_hex = m.groups()
        out.append({
            "timestamp": _to_epoch(day or d, hms),
            "alert_type": alert_type,
            "detector": DETECTOR_FOR_ALERT.get(alert_type, "unknown"),
            "arb_id": int(arb_hex, 16),
        })
    return out


def _load_attacks(attacks_dir: Path) -> list[dict]:
    attacks = []
    for p in sorted(attacks_dir.glob("*.json")):
        try:
            data = json.loads(p.read_text())
        except (json.JSONDecodeError, OSError):
            continue
        if "attack_type" not in data or "start_time" not in data:
            continue
        attacks.append({
            "type": data["attack_type"],
            "start": float(data["start_time"]),
            "end": float(data["end_time"]),
            "ids": {int(s, 16) for s in data.get("injected_ids", [])},
            "frames_injected": int(data.get("frames_injected", 0)),
        })
    return attacks


def classify_alerts(alerts: list[dict], attacks_dir: Path) -> list[dict]:
    """Tag each alert as TP / FP based on attack windows."""
    attacks = _load_attacks(attacks_dir)
    rows = []
    for a in alerts:
        label = "FP"
        attack_type = None
        for atk in attacks:
            if atk["start"] <= a["timestamp"] <= atk["end"] and a["arb_id"] in atk["ids"]:
                label = "TP"
                attack_type = atk["type"]
                break
        rows.append({**a, "label": label, "attack": attack_type})
    return rows


def aggregate_metrics(rows: list[dict], attacks_dir: Path) -> dict:
    """Roll alerts up into per-(attack, detector) and global counts."""
    attacks = _load_attacks(attacks_dir)
    by_attack_type: dict = {}
    for atk in attacks:
        by_attack_type.setdefault(atk["type"], {"frames_injected": 0})
        by_attack_type[atk["type"]]["frames_injected"] += atk["frames_injected"]

    detectors = sorted(set(DETECTOR_FOR_ALERT.values()))
    metrics: dict = {atype: {d: {"TP": 0, "FN": 0} for d in detectors}
                     for atype in by_attack_type}
    metrics["_global"] = {d: {"FP": 0} for d in detectors}

    # Count TPs per (attack, detector)
    for r in rows:
        if r["label"] == "TP":
            metrics[r["attack"]][r["detector"]]["TP"] += 1
        else:
            metrics["_global"][r["detector"]]["FP"] += 1

    # FN per detector = injected - TP. precision/recall/F1 per (attack, detector)
    for atype, info in by_attack_type.items():
        injected = info["frames_injected"]
        for d in detectors:
            tp = metrics[atype][d]["TP"]
            metrics[atype][d]["FN"] = max(0, injected - tp)
            denom_p = tp + metrics["_global"][d]["FP"]
            metrics[atype][d]["precision"] = (
                tp / denom_p if denom_p > 0 else None
            )
            metrics[atype][d]["recall"] = (
                tp / injected if injected > 0 else None
            )
            p, r = (metrics[atype][d]["precision"],
                    metrics[atype][d]["recall"])
            metrics[atype][d]["f1"] = (
                2 * p * r / (p + r) if p and r and (p + r) > 0 else None
            )
    return metrics


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--gateway-log", required=True,
                        help="Path to gateway stdout log file")
    parser.add_argument("--attacks-dir", required=True,
                        help="Directory with <attack>_*.json files")
    parser.add_argument("--output", required=True,
                        help="Output JSON path")
    args = parser.parse_args()

    log_text = Path(args.gateway_log).read_text()
    alerts = parse_alerts(log_text)
    rows = classify_alerts(alerts, Path(args.attacks_dir))
    metrics = aggregate_metrics(rows, Path(args.attacks_dir))

    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(metrics, indent=2))
    logger.info(f"Detection metrics written to {args.output}")


if __name__ == "__main__":
    main()

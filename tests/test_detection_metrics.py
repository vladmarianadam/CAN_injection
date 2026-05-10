import datetime as dt
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "analysis" / "scripts"))


# Attack windows are UTC epochs (matching detection_metrics._to_epoch which
# parses log timestamps as UTC). Computed via dt.datetime(...,
# tzinfo=UTC).timestamp() so the test is timezone-robust.
ATTACK_START = dt.datetime(2026, 5, 6, 10, 0, 0, tzinfo=dt.timezone.utc).timestamp()
ATTACK_END   = dt.datetime(2026, 5, 6, 10, 0, 10, tzinfo=dt.timezone.utc).timestamp()


SAMPLE_LOG = """\
2026-05-06 10:00:00,000 [IPS] WARNING: ALERT: BLACKLIST: ID 0x999
2026-05-06 10:00:01,500 [IPS] WARNING: ALERT: RATE_EXCEEDED: ID 0x2A4 rate=200
2026-05-06 10:00:02,000 [IPS] WARNING: ALERT: ML_ANOMALY: ID 0x2A4 error=5.0 (threshold=1.3)
2026-05-06 10:00:30,000 [IPS] WARNING: ALERT: ML_ANOMALY: ID 0x098 error=4.2 (threshold=1.3)
2026-05-06 10:00:00,000 [IPS] INFO: Stats: recv=1000 fwd=900 blocked=100
"""


def _attack_json(tmp_path, name, start, end, ids, frames_injected=100):
    p = tmp_path / f"{name}_20260506_100000.json"
    p.write_text(json.dumps({
        "attack_type": name,
        "start_time": start,
        "end_time": end,
        "frames_injected": frames_injected,
        "injected_ids": [f"0x{i:03X}" for i in ids],
        "description": "test",
    }))
    return p


def test_classify_alert_marks_in_window_injected_id_as_tp(tmp_path):
    from detection_metrics import classify_alerts, parse_alerts

    # injection runs 10:00:00 — 10:00:10 (local time) with id 0x2A4
    _attack_json(tmp_path, "injection", ATTACK_START, ATTACK_END, [0x2A4])

    alerts = parse_alerts(SAMPLE_LOG, day="2026-05-06")
    rows = classify_alerts(alerts, tmp_path)

    # ID 0x2A4 RATE_EXCEEDED at 10:00:01.5 (within window) → TP / stats / injection
    rate_alert = next(r for r in rows if r["alert_type"] == "RATE_EXCEEDED")
    assert rate_alert["label"] == "TP"
    assert rate_alert["attack"] == "injection"
    assert rate_alert["detector"] == "stats"

    # ID 0x999 BLACKLIST at 10:00:00 (within window but ID not injected) → FP
    bl = next(r for r in rows if r["alert_type"] == "BLACKLIST")
    assert bl["label"] == "FP"

    # ML_ANOMALY at 10:00:30 → outside window → FP
    ml_outside = next(r for r in rows if r["alert_type"] == "ML_ANOMALY"
                      and r["arb_id"] == 0x098)
    assert ml_outside["label"] == "FP"


def test_aggregate_metrics_per_detector_attack(tmp_path):
    from detection_metrics import (
        parse_alerts, classify_alerts, aggregate_metrics
    )

    _attack_json(tmp_path, "injection", ATTACK_START, ATTACK_END, [0x2A4])

    alerts = parse_alerts(SAMPLE_LOG, day="2026-05-06")
    rows = classify_alerts(alerts, tmp_path)

    metrics = aggregate_metrics(rows, attacks_dir=tmp_path)

    inj_stats = metrics["injection"]["stats"]
    assert inj_stats["TP"] == 1
    assert inj_stats["FN"] == 99  # 100 injected - 1 caught

    assert metrics["_global"]["rules"]["FP"] == 1   # BLACKLIST 0x999
    assert metrics["_global"]["ml"]["FP"] == 1      # ML_ANOMALY 0x098 outside window

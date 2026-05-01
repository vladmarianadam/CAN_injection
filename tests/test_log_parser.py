from log_parser import parse_gateway_log

LOG = """\
2026-05-01 12:00:00,000 [IPS] INFO: Starting IPS Gateway in IPS mode
2026-05-01 12:00:10,000 [IPS] INFO: Stats: recv=200 fwd=185 blocked=15 (7.5%) rate=20 fps
2026-05-01 12:00:15,000 [IPS] WARNING: ALERT: ML_ANOMALY: ID 0x043 error=1.2345 (threshold=0.6148)
2026-05-01 12:00:15,001 [IPS] WARNING: ALERT: ML_ANOMALY: ID 0x058 error=0.9200 (threshold=0.6148)
2026-05-01 12:00:20,000 [IPS] INFO: Stats: recv=400 fwd=370 blocked=30 (7.5%) rate=20 fps
"""

def test_uses_last_stats_line():
    r = parse_gateway_log(LOG)
    assert r['total_received'] == 400
    assert r['total_forwarded'] == 370
    assert r['total_blocked'] == 30

def test_ml_anomaly_count():
    r = parse_gateway_log(LOG)
    assert r['ml_anomaly_count'] == 2

def test_ml_fp_rate():
    r = parse_gateway_log(LOG)
    assert abs(r['ml_fp_rate'] - 2 / 400) < 1e-9

def test_empty_log():
    r = parse_gateway_log("")
    assert r['total_received'] == 0
    assert r['ml_anomaly_count'] == 0
    assert r['ml_fp_rate'] == 0.0

def test_no_ml_lines():
    log = "2026-05-01 12:00:10,000 [IPS] INFO: Stats: recv=100 fwd=100 blocked=0 (0%) rate=10 fps\n"
    r = parse_gateway_log(log)
    assert r['ml_anomaly_count'] == 0

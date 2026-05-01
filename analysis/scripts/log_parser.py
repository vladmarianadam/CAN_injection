# analysis/scripts/log_parser.py
"""Parse IPS gateway log output for benchmark metrics."""
import re

_STATS_RE      = re.compile(r'Stats: recv=(\d+) fwd=(\d+) blocked=(\d+)')
_ML_ANOMALY_RE = re.compile(r'ALERT: ML_ANOMALY')


def parse_gateway_log(log_text: str) -> dict:
    """Extract frame counts and ML alert count from gateway log text.

    Uses the last periodic 'Stats:' line for cumulative frame totals.
    Counts every 'ALERT: ML_ANOMALY' line for false-positive tracking.

    Args:
        log_text: Full text of `docker logs` output for the gateway container.

    Returns:
        dict with keys:
            total_received   (int)
            total_forwarded  (int)
            total_blocked    (int)
            ml_anomaly_count (int)
            ml_fp_rate       (float)  — alerts / total_received
    """
    stats_matches = _STATS_RE.findall(log_text)
    if stats_matches:
        last = stats_matches[-1]
        recv, fwd, blk = int(last[0]), int(last[1]), int(last[2])
    else:
        recv = fwd = blk = 0

    ml_count = len(_ML_ANOMALY_RE.findall(log_text))

    return {
        'total_received':   recv,
        'total_forwarded':  fwd,
        'total_blocked':    blk,
        'ml_anomaly_count': ml_count,
        'ml_fp_rate':       ml_count / recv if recv > 0 else 0.0,
    }

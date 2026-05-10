# analysis/scripts/latency_analyzer.py
"""Compute per-frame CAN forwarding latency from a combined traffic CSV."""
from collections import defaultdict

import numpy as np
import pandas as pd


def compute_latency(traffic_csv: str, max_window_s: float = 0.5,
                    return_raw: bool = False) -> dict:
    """Match vcan0 frames to vcan1 frames and compute forwarding latency.

    Frames are matched by (arbitration_id, data_hex). ECU payloads contain
    random bytes, so collision rate is negligible. Each vcan1 frame is
    assigned to the nearest earlier unmatched vcan0 frame with the same key
    within max_window_s.

    Args:
        traffic_csv:   Path to combined CSV (columns: timestamp, interface,
                       arbitration_id, data_hex, dlc, hw_timestamp).
        max_window_s:  Maximum vcan0→vcan1 gap to consider a valid match.
        return_raw:    If True, include 'raw_latencies_ms' (list) in result.
                       Used by callers that need the full distribution
                       (e.g. CDF plotting). Default False keeps result.json
                       small.

    Returns:
        dict with throughput, forward_rate, match_rate, and latency
        percentiles in milliseconds. Latency fields are None when no matches
        were found (e.g., no_gateway scenario).
    """
    df = pd.read_csv(traffic_csv,
                     dtype={'arbitration_id': str, 'data_hex': str})
    df['timestamp'] = df['timestamp'].astype(float)
    df['key'] = (df['arbitration_id'].str.lower()
                 + '_'
                 + df['data_hex'].str.lower())

    df0 = df[df['interface'] == 'vcan0'].sort_values('timestamp').reset_index(drop=True)
    df1 = df[df['interface'] == 'vcan1'].sort_values('timestamp').reset_index(drop=True)

    t_min = df['timestamp'].min()
    t_max = df['timestamp'].max()
    duration = max(t_max - t_min, 1.0)

    result = {
        'n_vcan0':              len(df0),
        'n_vcan1':              len(df1),
        'throughput_vcan0_fps': len(df0) / duration,
        'throughput_vcan1_fps': len(df1) / duration,
        'forward_rate':         len(df1) / len(df0) if len(df0) > 0 else 0.0,
        'n_matched':            0,
        'match_rate':           0.0,
        'latency_mean_ms':      None,
        'latency_median_ms':    None,
        'latency_p95_ms':       None,
        'latency_p99_ms':       None,
        'latency_std_ms':       None,
    }

    if df1.empty:
        return result

    # Build lookup: key → sorted list of (timestamp, dataframe-index)
    vcan1_by_key: dict = defaultdict(list)
    for idx, row in df1.iterrows():
        vcan1_by_key[row['key']].append((row['timestamp'], idx))

    used: set = set()
    latencies: list = []

    for _, row0 in df0.iterrows():
        for ts1, idx1 in vcan1_by_key.get(row0['key'], []):
            if idx1 in used:
                continue
            delta = ts1 - row0['timestamp']
            if 0 < delta <= max_window_s:
                latencies.append(delta * 1000.0)
                used.add(idx1)
                break

    if latencies:
        arr = np.array(latencies)
        result.update({
            'n_matched':         len(arr),
            'match_rate':        len(arr) / len(df0),
            'latency_mean_ms':   float(np.mean(arr)),
            'latency_median_ms': float(np.median(arr)),
            'latency_p95_ms':    float(np.percentile(arr, 95)),
            'latency_p99_ms':    float(np.percentile(arr, 99)),
            'latency_std_ms':    float(np.std(arr)),
        })
        if return_raw:
            result['raw_latencies_ms'] = latencies

    return result

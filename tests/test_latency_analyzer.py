# tests/test_latency_analyzer.py
import csv
from pathlib import Path
from latency_analyzer import compute_latency


def _write_csv(path, rows):
    with open(path, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['timestamp', 'interface', 'arbitration_id',
                    'data_hex', 'dlc', 'hw_timestamp'])
        w.writerows(rows)


def test_latency_computed_correctly(tmp_path):
    # Two matched pairs: 2 ms and 5 ms → mean 3.5 ms
    _write_csv(tmp_path / 'traffic.csv', [
        [1.000, 'vcan0', '0x043', 'aabbccdd11223300', 8, ''],
        [1.002, 'vcan1', '0x043', 'aabbccdd11223300', 8, ''],
        [2.000, 'vcan0', '0x043', 'aabbccdd11223301', 8, ''],
        [2.005, 'vcan1', '0x043', 'aabbccdd11223301', 8, ''],
    ])
    r = compute_latency(str(tmp_path / 'traffic.csv'))
    assert r['n_matched'] == 2
    assert abs(r['latency_mean_ms'] - 3.5) < 0.1


def test_no_vcan1_frames(tmp_path):
    _write_csv(tmp_path / 'traffic.csv', [
        [1.0, 'vcan0', '0x043', 'aabb000000000000', 2, ''],
    ])
    r = compute_latency(str(tmp_path / 'traffic.csv'))
    assert r['n_matched'] == 0
    assert r['latency_mean_ms'] is None


def test_forward_rate_blocked_frame(tmp_path):
    # 4 frames in, 3 forwarded (1 attack blocked)
    _write_csv(tmp_path / 'traffic.csv', [
        [1.0,   'vcan0', '0x043', 'aa00000000000001', 8, ''],
        [1.001, 'vcan1', '0x043', 'aa00000000000001', 8, ''],
        [2.0,   'vcan0', '0x043', 'bb00000000000002', 8, ''],
        [2.001, 'vcan1', '0x043', 'bb00000000000002', 8, ''],
        [3.0,   'vcan0', '0x043', 'cc00000000000003', 8, ''],
        [3.001, 'vcan1', '0x043', 'cc00000000000003', 8, ''],
        [4.0,   'vcan0', '0x2a4', 'deadbeef00000000', 8, ''],
        # blocked — no vcan1 entry
    ])
    r = compute_latency(str(tmp_path / 'traffic.csv'))
    assert r['n_vcan0'] == 4
    assert r['n_vcan1'] == 3
    assert abs(r['forward_rate'] - 0.75) < 0.01


def test_throughput_fps(tmp_path):
    # 10 frames over 1 second on vcan0 → 10 fps
    rows = [[1.0 + i * 0.1, 'vcan0', '0x043', f'aa{i:014x}', 8, '']
            for i in range(10)]
    _write_csv(tmp_path / 'traffic.csv', rows)
    r = compute_latency(str(tmp_path / 'traffic.csv'))
    assert abs(r['throughput_vcan0_fps'] - 10.0) < 1.0
    assert r['latency_mean_ms'] is None  # no vcan1 frames

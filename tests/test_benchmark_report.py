# tests/test_benchmark_report.py
import json
from pathlib import Path
from benchmark_report import generate_report

RESULTS = [
    {
        "scenario": "no_gateway", "duration_s": 60,
        "n_vcan0": 12000, "n_vcan1": 0,
        "throughput_vcan0_fps": 200.0, "throughput_vcan1_fps": 0.0,
        "forward_rate": 0.0, "n_matched": 0, "match_rate": 0.0,
        "latency_mean_ms": None, "latency_median_ms": None,
        "latency_p95_ms": None, "latency_p99_ms": None, "latency_std_ms": None,
        "total_received": 0, "total_forwarded": 0, "total_blocked": 0,
        "ml_anomaly_count": 0, "ml_fp_rate": 0.0,
        "cpu_mean_pct": None, "cpu_max_pct": None,
        "mem_mean_mb": None,  "mem_max_mb": None,
    },
    {
        "scenario": "ips_ml", "duration_s": 60,
        "n_vcan0": 12000, "n_vcan1": 11800,
        "throughput_vcan0_fps": 200.0, "throughput_vcan1_fps": 196.7,
        "forward_rate": 0.983, "n_matched": 11500, "match_rate": 0.958,
        "latency_mean_ms": 0.45, "latency_median_ms": 0.38,
        "latency_p95_ms": 1.2, "latency_p99_ms": 2.1, "latency_std_ms": 0.3,
        "total_received": 12000, "total_forwarded": 11800, "total_blocked": 200,
        "ml_anomaly_count": 15, "ml_fp_rate": 0.00125,
        "cpu_mean_pct": 12.5, "cpu_max_pct": 28.0,
        "mem_mean_mb": 45.2,  "mem_max_mb": 46.8,
    },
]


def test_report_has_scenario_labels(tmp_path):
    _make_run(tmp_path)
    report = generate_report(tmp_path)
    assert "No Gateway" in report
    assert "IPS + ML" in report


def test_report_has_metric_rows(tmp_path):
    _make_run(tmp_path)
    report = generate_report(tmp_path)
    assert "Latency mean (ms)" in report
    assert "ML false positive rate (%)" in report
    assert "CPU mean (%)" in report


def test_na_for_missing_latency(tmp_path):
    _make_run(tmp_path)
    report = generate_report(tmp_path)
    # no_gateway has no latency → should show N/A
    assert "N/A" in report


def test_missing_run_dir(tmp_path):
    report = generate_report(tmp_path / "nonexistent")
    assert "ERROR" in report


def _make_run(run_dir: Path):
    run_dir.mkdir(exist_ok=True)
    (run_dir / "all_results.json").write_text(json.dumps(RESULTS))

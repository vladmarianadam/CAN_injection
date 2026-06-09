"""Tests for the attack-window-based labelling in plot_results.plot_ml_roc.

We isolate the labelling logic -- feeding error records and attack-window
JSONs through the function and asserting the produced ROC PNG plus the
labelling decisions on a hand-built fixture.
"""
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "analysis" / "scripts"))


def _make_run(tmp_path, attacks=(), error_records=()):
    """Build a fake benchmark-run directory layout for plot_results.

    attacks: iterable of dicts {start, end, ids: [int]}
    error_records: iterable of dicts {ts, arb_id, error}
    """
    run = tmp_path / "run"
    (run / "ips_ml").mkdir(parents=True)
    (run / "figures").mkdir()
    if attacks:
        atk_dir = run / "ips_ml" / "attacks"
        atk_dir.mkdir()
        for i, a in enumerate(attacks):
            (atk_dir / f"atk_{i}.json").write_text(json.dumps({
                "attack_type": f"atk_{i}",
                "start_time": a["start"],
                "end_time": a["end"],
                "frames_injected": len(a["ids"]),
                "injected_ids": [f"0x{x:03X}" for x in a["ids"]],
                "description": "fixture",
            }))
    log = run / "ips_ml" / "ml_errors.jsonl"
    log.write_text("\n".join(json.dumps(r) for r in error_records) + "\n")
    return run


def test_plot_ml_roc_skips_silently_without_log(tmp_path):
    """No ml_errors.jsonl -> log info and return, no exception."""
    from plot_results import plot_ml_roc

    run = tmp_path / "run"
    (run / "ips_ml").mkdir(parents=True)
    fig_dir = run / "figures"
    fig_dir.mkdir()

    plot_ml_roc(run, fig_dir)  # must not raise
    assert not (fig_dir / "roc_ml.png").exists()


def test_plot_ml_roc_skips_when_only_one_class(tmp_path):
    """All-normal or all-attack input -> no curve drawn."""
    from plot_results import plot_ml_roc
    run = _make_run(
        tmp_path,
        attacks=[],  # no attack windows -> everything labelled normal
        error_records=[
            {"ts": 100.0, "arb_id": 0x123, "error": 0.5},
            {"ts": 101.0, "arb_id": 0x123, "error": 0.6},
        ],
    )
    plot_ml_roc(run, run / "figures")  # must not raise
    assert not (run / "figures" / "roc_ml.png").exists()


def test_plot_ml_roc_produces_png_with_mixed_classes(tmp_path):
    """Mixed normal/attack records -> ROC PNG is produced."""
    from plot_results import plot_ml_roc
    run = _make_run(
        tmp_path,
        attacks=[
            {"start": 100.0, "end": 200.0, "ids": [0x2A4]},
        ],
        error_records=[
            # Normal samples (outside attack window OR wrong ID)
            {"ts": 50.0, "arb_id": 0x2A4, "error": 0.1},   # outside window
            {"ts": 150.0, "arb_id": 0x999, "error": 0.2},  # in window but wrong ID
            {"ts": 250.0, "arb_id": 0x2A4, "error": 0.3},  # after window
            # Attack samples (in window AND injected_id)
            {"ts": 130.0, "arb_id": 0x2A4, "error": 5.0},
            {"ts": 170.0, "arb_id": 0x2A4, "error": 7.0},
        ],
    )
    plot_ml_roc(run, run / "figures")
    out = run / "figures" / "roc_ml.png"
    assert out.exists()
    assert out.stat().st_size > 0


def test_plot_ml_roc_labels_id_outside_injected_set_as_normal(tmp_path):
    """A frame inside an attack window but with an arb_id not in injected_ids
    must be labelled normal (label=0), even if its error is huge."""
    from plot_results import plot_ml_roc
    run = _make_run(
        tmp_path,
        attacks=[
            {"start": 100.0, "end": 200.0, "ids": [0x2A4]},
        ],
        error_records=[
            # In-window but wrong ID -- must end up labelled normal.
            {"ts": 150.0, "arb_id": 0x111, "error": 100.0},
            # In-window AND right ID -- must end up labelled attack.
            {"ts": 150.0, "arb_id": 0x2A4, "error": 50.0},
        ],
    )
    plot_ml_roc(run, run / "figures")
    out = run / "figures" / "roc_ml.png"
    # Two records, one attack, one normal -> both classes present, PNG drawn.
    assert out.exists()
    assert out.stat().st_size > 0


def test_plot_ml_roc_handles_multiple_attack_windows(tmp_path):
    """Multiple attack windows: a record matches if any window contains it."""
    from plot_results import plot_ml_roc
    run = _make_run(
        tmp_path,
        attacks=[
            {"start": 100.0, "end": 200.0, "ids": [0x2A4]},
            {"start": 300.0, "end": 400.0, "ids": [0x140]},
        ],
        error_records=[
            {"ts": 50.0,  "arb_id": 0x2A4, "error": 0.1},  # normal: before all windows
            {"ts": 150.0, "arb_id": 0x2A4, "error": 5.0},  # attack: window 1
            {"ts": 350.0, "arb_id": 0x140, "error": 6.0},  # attack: window 2
            {"ts": 350.0, "arb_id": 0x2A4, "error": 0.2},  # normal: wrong ID for window 2
            {"ts": 250.0, "arb_id": 0x2A4, "error": 0.3},  # normal: between windows
        ],
    )
    plot_ml_roc(run, run / "figures")
    out = run / "figures" / "roc_ml.png"
    assert out.exists()
    assert out.stat().st_size > 0


def test_plot_ml_roc_tolerates_blank_lines_in_log(tmp_path):
    """Blank lines in the JSONL log should be silently skipped."""
    from plot_results import plot_ml_roc
    run = tmp_path / "run"
    (run / "ips_ml").mkdir(parents=True)
    (run / "figures").mkdir()
    (run / "ips_ml" / "attacks").mkdir()
    (run / "ips_ml" / "attacks" / "atk_0.json").write_text(json.dumps({
        "attack_type": "atk_0",
        "start_time": 100.0,
        "end_time": 200.0,
        "frames_injected": 1,
        "injected_ids": ["0x2A4"],
        "description": "fixture",
    }))
    log = run / "ips_ml" / "ml_errors.jsonl"
    log.write_text(
        json.dumps({"ts": 50.0, "arb_id": 0x2A4, "error": 0.1}) + "\n"
        + "\n"  # stray blank line
        + json.dumps({"ts": 150.0, "arb_id": 0x2A4, "error": 5.0}) + "\n"
        + "\n"  # trailing blank line
    )
    plot_ml_roc(run, run / "figures")  # must not raise
    assert (run / "figures" / "roc_ml.png").exists()

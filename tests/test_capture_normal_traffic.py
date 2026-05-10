import csv
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "analysis" / "scripts"))


def _fake_message(arb_id: int, data: bytes, ts: float):
    m = MagicMock()
    m.arbitration_id = arb_id
    m.data = data
    m.timestamp = ts
    return m


def test_capture_writes_csv_with_expected_columns(tmp_path):
    from capture_normal_traffic import capture

    msgs = [
        _fake_message(0x1A, b"\x00\x1a\x01\x02\x03\x04\x00\x00", 1000.0),
        _fake_message(0x24, b"\x00\x24\x05\x06\x07\x08\x00\x00", 1000.01),
    ]
    fake_bus = MagicMock()
    fake_bus.recv.side_effect = msgs + [None]  # None ends the loop

    out = tmp_path / "out.csv"

    with patch("capture_normal_traffic.can.Bus", return_value=fake_bus):
        capture(interface="vcan1", duration_s=0.05, output_path=str(out))

    with open(out) as f:
        rows = list(csv.reader(f))

    assert rows[0] == ["timestamp", "arbitration_id", "data_hex"]
    assert len(rows) == 3
    assert rows[1][1] == "0x1a"
    assert rows[1][2] == "001a010203040000"


def test_capture_warns_on_missing_ids(tmp_path, caplog):
    from capture_normal_traffic import capture
    from common.can_id_sheet import CANFrame

    only_one = _fake_message(int(list(CANFrame)[0]), b"\x00" * 8, 1000.0)
    fake_bus = MagicMock()
    fake_bus.recv.side_effect = [only_one, None]

    out = tmp_path / "out.csv"
    with patch("capture_normal_traffic.can.Bus", return_value=fake_bus):
        capture(interface="vcan1", duration_s=0.05, output_path=str(out))

    assert "missing ids" in caplog.text.lower()

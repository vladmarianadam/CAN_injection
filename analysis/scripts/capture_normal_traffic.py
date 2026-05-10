"""Capture live CAN traffic into CSV training data.

Drop-in replacement for generate_training_data.py output format:
columns = timestamp, arbitration_id, data_hex.

Usage:
    python analysis/scripts/capture_normal_traffic.py \
        --interface vcan0 --duration 300 \
        --output logs/normal_traffic.csv
"""
import argparse
import csv
import logging
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import can  # noqa: E402

from common.can_id_sheet import CANFrame  # noqa: E402

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


def capture(interface: str, duration_s: float, output_path: str,
            recv_timeout_s: float = 1.0) -> int:
    """Capture CAN frames from `interface` for `duration_s` seconds.

    Returns total frames captured. Warns (does not raise) if any CAN ID
    from the CANFrame enum is absent — likely the ECU simulator is not
    running for that segment.
    """
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    bus = can.Bus(channel=interface, bustype="socketcan")
    seen_ids = set()
    count = 0

    start = time.time()
    deadline = start + duration_s
    with open(output_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["timestamp", "arbitration_id", "data_hex"])
        while time.time() < deadline:
            msg = bus.recv(timeout=recv_timeout_s)
            if msg is None:
                # No frame within the recv timeout — end capture.
                break
            ts = msg.timestamp if msg.timestamp else time.time()
            arb_id = msg.arbitration_id
            data_hex = bytes(msg.data).hex()
            w.writerow([f"{ts:.6f}", hex(arb_id), data_hex])
            seen_ids.add(arb_id)
            count += 1

    expected = {int(f) for f in CANFrame}
    missing = sorted(expected - seen_ids)
    logger.info(f"Captured {count} frames, {len(seen_ids)} distinct IDs")
    if missing:
        logger.warning(
            f"missing IDs (ECU simulator may not be running): "
            f"{[hex(i) for i in missing]}"
        )
    logger.info(f"Saved to {output_path}")
    return count


def main():
    p = argparse.ArgumentParser(description="Capture normal CAN traffic for ML training")
    p.add_argument("--interface", "-i", default="vcan0",
                   help="CAN interface (default: vcan0, the side the IPS "
                        "gateway inspects — matches what MLDetector sees at runtime)")
    p.add_argument("--duration", "-d", type=float, default=300.0,
                   help="Capture duration in seconds (default: 300)")
    p.add_argument("--output", "-o", default="logs/normal_traffic.csv",
                   help="Output CSV path")
    args = p.parse_args()

    capture(args.interface, args.duration, args.output)


if __name__ == "__main__":
    main()

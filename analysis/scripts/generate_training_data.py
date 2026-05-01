#!/usr/bin/env python3
"""Generate synthetic normal CAN traffic CSV for LSTM autoencoder training.

Simulates ECU traffic patterns using the same CAN ID sheet and frequency
definitions as the real ECU simulator, but without needing SocketCAN.

Output CSV columns: timestamp, arbitration_id, data_hex
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import argparse
import csv
import random
import time
from pathlib import Path

from common.can_id_sheet import CANFrame, Frequency


def _payload(frame_id: int) -> str:
    """Generate a realistic-looking 8-byte payload for a given CAN ID."""
    base = int(time.time() * 10) & 0xFF
    data = bytes([
        (frame_id >> 8) & 0xFF,
        frame_id & 0xFF,
        base & 0xFF,
        (base + 1) & 0xFF,
        random.randint(0, 255),
        random.randint(0, 255),
        0x00,
        0x00,
    ])
    return data.hex()


def generate(duration_s: float, output_path: str, jitter_sigma_s: float = 0.001):
    """Generate synthetic normal CAN traffic and write to CSV.

    Args:
        duration_s: Simulated traffic duration in seconds
        output_path: Destination CSV file path
        jitter_sigma_s: Gaussian timing jitter std-dev in seconds
    """
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    # Build per-frame schedule: {CANFrame: next_send_time}
    now = 0.0
    schedule = {frame: now + frame.interval for frame in CANFrame}
    events: list[tuple[float, CANFrame]] = []

    # Advance simulation time step by step
    t = 0.0
    while t < duration_s:
        # Find next event
        next_frame = min(schedule, key=lambda f: schedule[f])
        t = schedule[next_frame]
        if t > duration_s:
            break

        # Apply jitter
        actual_t = max(0.0, t + random.gauss(0, jitter_sigma_s))
        events.append((actual_t, next_frame))

        # Reschedule
        schedule[next_frame] = t + next_frame.interval

    # Sort by actual timestamp (jitter can reorder nearby events slightly)
    events.sort(key=lambda e: e[0])

    print(f"Generated {len(events):,} frames over {duration_s:.0f}s")

    with open(output_path, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['timestamp', 'arbitration_id', 'data_hex'])
        for ts, frame in events:
            writer.writerow([f'{ts:.6f}', hex(frame.value), _payload(frame.value)])

    print(f"Saved to {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Generate synthetic normal CAN traffic for ML training"
    )
    parser.add_argument('--duration', '-d', type=float, default=120.0,
                        help='Simulated traffic duration in seconds (default: 120)')
    parser.add_argument('--output', '-o', default='logs/normal_traffic.csv',
                        help='Output CSV path (default: logs/normal_traffic.csv)')
    parser.add_argument('--jitter', type=float, default=0.001,
                        help='Timing jitter std-dev in seconds (default: 0.001)')
    args = parser.parse_args()

    generate(args.duration, args.output, args.jitter)


if __name__ == '__main__':
    main()

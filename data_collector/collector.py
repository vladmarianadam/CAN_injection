#!/usr/bin/env python3
"""CAN Traffic Data Collector - Log all CAN traffic to CSV.

Logs from multiple interfaces in parallel with timestamps.

Usage:
    python collector.py --interfaces vcan0 vcan1 --duration 60
"""
import sys
import os
import csv
import time
import argparse
import threading
import logging
from pathlib import Path
from typing import List

try:
    import can
except ImportError:
    print("ERROR: python-can not installed. Run: pip install python-can")
    sys.exit(1)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)s: %(message)s'
)
logger = logging.getLogger(__name__)


class CANTrafficLogger:
    """Logs CAN traffic from multiple interfaces to CSV."""

    def __init__(self, output_path: str, interfaces: List[str]):
        """Initialize traffic logger.

        Args:
            output_path: Path to output CSV file
            interfaces: List of CAN interface names
        """
        self.output_path = output_path
        self.interfaces = interfaces
        self.running = False
        self.threads = []
        self.csv_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.frame_count = 0

        # Ensure output directory exists
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    def _log_interface(self, interface: str, csv_writer):
        """Log all frames from a single CAN interface.

        Args:
            interface: CAN interface name
            csv_writer: CSV writer object
        """
        try:
            bus = can.Bus(interface, interface='socketcan')
        except Exception as e:
            logger.error(f"Failed to open {interface}: {e}")
            return

        logger.info(f"Started logging from {interface}")

        while not self.stop_event.is_set():
            try:
                msg = bus.recv(timeout=0.5)
                if msg:
                    with self.csv_lock:
                        csv_writer.writerow([
                            f"{time.time():.6f}",
                            interface,
                            f"0x{msg.arbitration_id:03X}",
                            msg.data.hex(),
                            msg.dlc,
                            f"{msg.timestamp:.6f}" if msg.timestamp else ""
                        ])
                        self.frame_count += 1
            except can.CanError as e:
                logger.warning(f"CAN error on {interface}: {e}")
            except Exception as e:
                logger.error(f"Error on {interface}: {e}")
                break

        bus.shutdown()
        logger.info(f"Stopped logging from {interface}")

    def run(self, duration: float):
        """Run the collector for specified duration.

        Args:
            duration: Logging duration in seconds
        """
        logger.info(f"Starting CAN traffic logging to {self.output_path}")
        logger.info(f"Interfaces: {self.interfaces}")
        logger.info(f"Duration: {duration}s")

        self.running = True
        self.stop_event.clear()
        start_time = time.time()

        with open(self.output_path, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow([
                'timestamp', 'interface', 'arbitration_id',
                'data_hex', 'dlc', 'hw_timestamp'
            ])

            # Start threads for each interface
            for iface in self.interfaces:
                t = threading.Thread(
                    target=self._log_interface,
                    args=(iface, writer),
                    daemon=True,
                    name=f"logger-{iface}"
                )
                self.threads.append(t)
                t.start()

            # Wait for duration or keyboard interrupt
            try:
                while time.time() - start_time < duration:
                    time.sleep(0.5)
                    elapsed = time.time() - start_time
                    rate = self.frame_count / max(elapsed, 1)
                    # Progress update every 10 seconds
                    if int(elapsed) % 10 == 0 and int(elapsed) > 0:
                        logger.info(f"Progress: {elapsed:.0f}s, "
                                   f"{self.frame_count} frames ({rate:.0f} fps)")
            except KeyboardInterrupt:
                logger.info("Interrupted by user")

            # Stop all threads
            self.stop_event.set()
            for t in self.threads:
                t.join(timeout=5)

        self.running = False
        elapsed = time.time() - start_time
        logger.info(f"Logging complete: {self.frame_count} frames in {elapsed:.1f}s")
        logger.info(f"Output saved to {self.output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="CAN Traffic Data Collector"
    )
    parser.add_argument(
        "--interfaces", "-i",
        nargs='+',
        default=["vcan0", "vcan1"],
        help="CAN interfaces to log from"
    )
    parser.add_argument(
        "--output", "-o",
        default="./logs/can_traffic.csv",
        help="Output CSV file path"
    )
    parser.add_argument(
        "--duration", "-d",
        type=float,
        default=120.0,
        help="Logging duration in seconds"
    )
    args = parser.parse_args()

    collector = CANTrafficLogger(args.output, args.interfaces)
    collector.run(args.duration)


if __name__ == "__main__":
    main()

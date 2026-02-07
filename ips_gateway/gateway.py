#!/usr/bin/env python3
"""CAN IPS Gateway - Core Intrusion Prevention System.

Bridges vcan0 (unsafe) to vcan1 (safe) with three-stage detection pipeline:
- Stage 1: Rule-based detection (microseconds)
- Stage 2: Statistical detection (sub-millisecond)
- Stage 3: ML-based detection (optional)

Usage:
    python gateway.py --mode ips
    python gateway.py --mode ids --interface vcan0
"""
import sys
import os

# Add parent directory to path for common imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import argparse
import logging
import threading
import time
from collections import defaultdict
from typing import List, Tuple

try:
    import can
except ImportError:
    print("ERROR: python-can not installed. Run: pip install python-can")
    sys.exit(1)

from common.config import CANConfig
from detectors.rule_based import RuleBasedDetector
from detectors.statistical import StatisticalDetector
from detectors.ml_detector import create_ml_detector
from detectors.base_detector import BaseDetector, DetectionResult

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [IPS] %(levelname)s: %(message)s'
)
logger = logging.getLogger(__name__)


class IPSGateway:
    """CAN bus Intrusion Prevention System gateway.

    Reads frames from unsafe interface, runs detection pipeline,
    and only forwards clean frames to safe interface.
    """

    def __init__(self, config: CANConfig, mode: str = "ips",
                 enable_ml: bool = True):
        """Initialize IPS Gateway.

        Args:
            config: CANConfig with interface names and thresholds
            mode: "ips" to block malicious, "ids" to alert only
            enable_ml: Whether to load ML detector
        """
        self.config = config
        self.mode = mode  # "ips" = block, "ids" = detect only
        self.running = False

        # Detection stages
        self.detectors: List[BaseDetector] = [
            RuleBasedDetector(config),      # Stage 1: microseconds
            StatisticalDetector(config),    # Stage 2: sub-millisecond
        ]

        # Optional ML detector (Stage 3)
        if enable_ml:
            ml_detector = create_ml_detector(config)
            self.detectors.append(ml_detector)
            logger.info(f"ML detector: {ml_detector.name}")

        # Statistics
        self.stats = {
            'total_received': 0,
            'total_forwarded': 0,
            'total_blocked': 0,
            'alerts': defaultdict(int),  # alert_type -> count
        }
        self.start_time = None

        # CAN buses (initialized on run)
        self.bus_in = None
        self.bus_out = None

    def inspect(self, msg: can.Message) -> Tuple[bool, List[str]]:
        """Run all detection stages on a CAN message.

        Args:
            msg: CAN message to inspect

        Returns:
            Tuple of (should_forward, list of alert messages)
        """
        alerts = []

        for detector in self.detectors:
            result = detector.check(msg)

            if result.has_alert:
                alerts.append(result.alert)

            if result.block and self.mode == "ips":
                # In IPS mode, one "block" verdict is enough
                return False, alerts

        return True, alerts

    def _stats_printer(self):
        """Background thread to print statistics periodically."""
        while self.running:
            time.sleep(10)
            if not self.running:
                break

            elapsed = time.time() - self.start_time
            rate = self.stats['total_received'] / max(elapsed, 1)
            block_pct = (self.stats['total_blocked'] /
                        max(self.stats['total_received'], 1) * 100)

            logger.info(
                f"Stats: recv={self.stats['total_received']} "
                f"fwd={self.stats['total_forwarded']} "
                f"blocked={self.stats['total_blocked']} ({block_pct:.1f}%) "
                f"rate={rate:.0f} fps"
            )

    def _print_final_stats(self):
        """Print final statistics summary."""
        elapsed = time.time() - self.start_time
        total = self.stats['total_received']
        block_pct = self.stats['total_blocked'] / max(total, 1) * 100

        logger.info("=" * 60)
        logger.info("FINAL STATISTICS")
        logger.info(f"  Mode: {self.mode.upper()}")
        logger.info(f"  Runtime: {elapsed:.1f}s")
        logger.info(f"  Received: {self.stats['total_received']}")
        logger.info(f"  Forwarded: {self.stats['total_forwarded']}")
        logger.info(f"  Blocked: {self.stats['total_blocked']} ({block_pct:.1f}%)")
        logger.info(f"  Unique alert types: {len(self.stats['alerts'])}")

        # Top alerts
        if self.stats['alerts']:
            logger.info("  Top alerts:")
            sorted_alerts = sorted(self.stats['alerts'].items(),
                                  key=lambda x: -x[1])
            for alert, count in sorted_alerts[:10]:
                logger.info(f"    {alert}: {count}x")

        # Per-detector stats
        logger.info("  Detector statistics:")
        for detector in self.detectors:
            s = detector.stats
            logger.info(f"    {s['name']}: checks={s['checks']} "
                       f"alerts={s['alerts']} blocks={s['blocks']}")

        logger.info("=" * 60)

    def run(self):
        """Main gateway loop."""
        logger.info("=" * 60)
        logger.info(f"Starting IPS Gateway in {self.mode.upper()} mode")
        logger.info(f"  Receiving from: {self.config.unsafe_interface}")
        if self.mode == "ips":
            logger.info(f"  Forwarding to:  {self.config.safe_interface}")
        logger.info(f"  Detection stages: {len(self.detectors)}")
        for d in self.detectors:
            logger.info(f"    - {d.name}")
        logger.info("=" * 60)

        try:
            self.bus_in = can.Bus(
                self.config.unsafe_interface,
                interface='socketcan'
            )
            if self.mode == "ips":
                self.bus_out = can.Bus(
                    self.config.safe_interface,
                    interface='socketcan'
                )
        except Exception as e:
            logger.error(f"Failed to open CAN interfaces: {e}")
            return

        self.running = True
        self.start_time = time.time()

        # Start stats printer thread
        stats_thread = threading.Thread(target=self._stats_printer, daemon=True)
        stats_thread.start()

        try:
            while self.running:
                msg = self.bus_in.recv(timeout=1.0)
                if msg is None:
                    continue

                self.stats['total_received'] += 1

                # Run detection pipeline
                should_forward, alerts = self.inspect(msg)

                # Log alerts
                for alert_msg in alerts:
                    self.stats['alerts'][alert_msg] += 1
                    logger.warning(f"ALERT: {alert_msg} | "
                                  f"ID=0x{msg.arbitration_id:03X} "
                                  f"Data={msg.data.hex()}")

                # Forward or block
                if should_forward:
                    if self.bus_out:
                        try:
                            self.bus_out.send(msg)
                        except can.CanError:
                            pass
                    self.stats['total_forwarded'] += 1
                else:
                    self.stats['total_blocked'] += 1
                    logger.info(f"BLOCKED: ID=0x{msg.arbitration_id:03X} "
                               f"Data={msg.data.hex()}")

        except KeyboardInterrupt:
            logger.info("Shutdown requested")
        finally:
            self.running = False
            if self.bus_in:
                self.bus_in.shutdown()
            if self.bus_out:
                self.bus_out.shutdown()
            self._print_final_stats()

    def stop(self):
        """Stop the gateway gracefully."""
        self.running = False


def main():
    parser = argparse.ArgumentParser(
        description="CAN IPS Gateway - Intrusion Prevention System"
    )
    parser.add_argument(
        "--mode", "-m",
        choices=["ips", "ids"],
        default="ips",
        help="ips=block malicious frames, ids=alert only (default: ips)"
    )
    parser.add_argument(
        "--unsafe-interface",
        default="vcan0",
        help="Unsafe/input CAN interface (default: vcan0)"
    )
    parser.add_argument(
        "--safe-interface",
        default="vcan1",
        help="Safe/output CAN interface (default: vcan1)"
    )
    parser.add_argument(
        "--no-ml",
        action="store_true",
        help="Disable ML-based detection"
    )
    parser.add_argument(
        "--learning-time",
        type=float,
        default=10.0,
        help="Statistical detector learning duration (default: 10s)"
    )
    args = parser.parse_args()

    # Create config with command-line overrides
    config = CANConfig()
    config.unsafe_interface = args.unsafe_interface
    config.safe_interface = args.safe_interface

    gateway = IPSGateway(
        config,
        mode=args.mode,
        enable_ml=not args.no_ml
    )
    gateway.run()


if __name__ == "__main__":
    main()

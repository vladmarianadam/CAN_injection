#!/usr/bin/env python3
"""ECU Coordinator - Orchestrates multi-process ECU simulation.

Usage:
    python ecu_coordinator.py --interface vcan0 --duration 60
"""
import sys
import os

# Add parent directory to path for common imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import argparse
import logging
import signal
from typing import List

from common.can_id_sheet import VehicleSegment
from ecu_process import ECUProcess

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(name)s] %(levelname)s: %(message)s'
)
logger = logging.getLogger(__name__)


def main():
    parser = argparse.ArgumentParser(
        description="ECU Simulator - Simulates vehicle ECU traffic on CAN bus"
    )
    parser.add_argument(
        "--interface", "-i",
        default="vcan0",
        help="CAN interface to send on (default: vcan0)"
    )
    parser.add_argument(
        "--duration", "-d",
        type=float,
        default=60.0,
        help="Simulation duration in seconds (default: 60)"
    )
    parser.add_argument(
        "--jitter", "-j",
        type=float,
        default=1.0,
        help="Timing jitter sigma in ms (default: 1.0)"
    )
    parser.add_argument(
        "--segments", "-s",
        nargs='+',
        choices=['Chassis', 'PowerTrain', 'Body', 'all'],
        default=['all'],
        help="Vehicle segments to simulate (default: all)"
    )
    args = parser.parse_args()

    # Determine which segments to simulate
    if 'all' in args.segments:
        segments = [VehicleSegment.Chassis, VehicleSegment.PowerTrain,
                    VehicleSegment.Body]
    else:
        segments = [VehicleSegment[s] for s in args.segments]

    logger.info("=" * 60)
    logger.info("ECU Simulator Starting")
    logger.info(f"  Interface: {args.interface}")
    logger.info(f"  Duration: {args.duration}s")
    logger.info(f"  Jitter: {args.jitter}ms sigma")
    logger.info(f"  Segments: {[s.name for s in segments]}")
    logger.info("=" * 60)

    # Create ECU processes
    processes: List[ECUProcess] = []
    for segment in segments:
        p = ECUProcess(
            segment=segment,
            interface=args.interface,
            duration_s=args.duration,
            jitter_sigma_ms=args.jitter
        )
        processes.append(p)

    # Handle graceful shutdown
    def signal_handler(sig, frame):
        logger.info("Shutdown signal received, stopping ECUs...")
        for p in processes:
            if p.is_alive():
                p.terminate()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    # Start all ECU processes
    for p in processes:
        p.start()
        logger.info(f"Started {p.name}")

    # Wait for all processes to complete
    for p in processes:
        p.join()

    logger.info("=" * 60)
    logger.info("All ECUs finished.")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()

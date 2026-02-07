#!/usr/bin/env python3
"""CAN Attack Runner - CLI to launch various CAN bus attacks.

Usage:
    python attack_runner.py --attack injection --duration 10
    python attack_runner.py --attack dos --interface vcan0
    python attack_runner.py --attack all --duration 5
"""
import sys
import os

# Add parent directory to path for common imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import argparse
import json
import logging
import time
from pathlib import Path
from typing import Callable

from attacks.injection_attack import InjectionAttack
from attacks.dos_attack import DoSAttack
from attacks.fuzzing_attack import FuzzingAttack
from attacks.replay_attack import ReplayAttack
from attacks.diagnostic_attack import DiagnosticAttack
from attacks.masquerade_attack import MasqueradeAttack
from attacks.base_attack import AttackResult

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)s: %(message)s'
)
logger = logging.getLogger(__name__)

# Attack factory functions
ATTACKS = {
    "injection": lambda iface, **kw: InjectionAttack(
        iface,
        target_id=kw.get('target_id', 0x2A4),
        rate_hz=kw.get('rate', 50.0)
    ),
    "dos": lambda iface, **kw: DoSAttack(
        iface,
        rate_hz=kw.get('rate', 3000.0)
    ),
    "fuzzing": lambda iface, **kw: FuzzingAttack(
        iface,
        rate_hz=kw.get('rate', 500.0)
    ),
    "replay": lambda iface, **kw: ReplayAttack(
        iface,
        capture_duration_s=kw.get('capture_time', 5.0)
    ),
    "diagnostic": lambda iface, **kw: DiagnosticAttack(iface),
    "masquerade": lambda iface, **kw: MasqueradeAttack(
        iface,
        target_id=kw.get('target_id', 0x43),
        drift_rate=kw.get('drift', 0.02)
    ),
}


def save_result(result: AttackResult, log_dir: str = "./logs"):
    """Save attack result to JSON file.

    Args:
        result: AttackResult from attack execution
        log_dir: Directory to save results
    """
    Path(log_dir).mkdir(parents=True, exist_ok=True)
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    filename = f"{result.attack_type}_{timestamp}.json"
    filepath = os.path.join(log_dir, filename)

    data = {
        "attack_type": result.attack_type,
        "start_time": result.start_time,
        "end_time": result.end_time,
        "duration_s": result.end_time - result.start_time,
        "frames_injected": result.frames_injected,
        "injected_ids": [f"0x{i:03X}" for i in result.injected_ids],
        "description": result.description
    }

    with open(filepath, 'w') as f:
        json.dump(data, f, indent=2)

    logger.info(f"Result saved to {filepath}")


def run_attack(attack_name: str, interface: str, duration: float,
               log_dir: str, **kwargs) -> AttackResult:
    """Run a single attack.

    Args:
        attack_name: Name of attack to run
        interface: CAN interface
        duration: Attack duration
        log_dir: Directory for result logs
        **kwargs: Additional attack parameters

    Returns:
        AttackResult from the attack
    """
    logger.info("=" * 60)
    logger.info(f"Starting {attack_name} attack")
    logger.info(f"  Interface: {interface}")
    logger.info(f"  Duration: {duration}s")
    logger.info("=" * 60)

    attack_factory = ATTACKS[attack_name]
    attack = attack_factory(interface, **kwargs)

    with attack:
        result = attack.execute(duration_s=duration)

    logger.info(f"Attack complete: {result.description}")
    logger.info(f"  Frames injected: {result.frames_injected}")
    logger.info(f"  IDs used: {[f'0x{i:03X}' for i in result.injected_ids]}")

    save_result(result, log_dir)
    return result


def main():
    parser = argparse.ArgumentParser(
        description="CAN Attack Generator - Launch CAN bus attacks for IPS testing"
    )
    parser.add_argument(
        "--attack", "-a",
        required=True,
        choices=list(ATTACKS.keys()) + ["all"],
        help="Attack type to execute"
    )
    parser.add_argument(
        "--duration", "-d",
        type=float,
        default=5.0,
        help="Attack duration in seconds (default: 5)"
    )
    parser.add_argument(
        "--interface", "-i",
        default="vcan0",
        help="CAN interface (default: vcan0)"
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Delay before starting attack in seconds"
    )
    parser.add_argument(
        "--target-id",
        type=lambda x: int(x, 0),  # Accept hex (0x) or decimal
        default=None,
        help="Target CAN ID for injection/masquerade (hex: 0x2A4)"
    )
    parser.add_argument(
        "--rate",
        type=float,
        default=None,
        help="Attack rate in Hz"
    )
    parser.add_argument(
        "--log-dir",
        default="./logs",
        help="Directory for result logs (default: ./logs)"
    )
    parser.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Reduce output verbosity"
    )

    args = parser.parse_args()

    if args.quiet:
        logging.getLogger().setLevel(logging.WARNING)

    # Collect optional kwargs
    kwargs = {}
    if args.target_id is not None:
        kwargs['target_id'] = args.target_id
    if args.rate is not None:
        kwargs['rate'] = args.rate

    # Apply delay if specified
    if args.delay > 0:
        logger.info(f"Waiting {args.delay}s before attack...")
        time.sleep(args.delay)

    # Run attack(s)
    if args.attack == "all":
        # Run all attacks sequentially
        results = []
        for attack_name in ATTACKS.keys():
            try:
                result = run_attack(
                    attack_name,
                    args.interface,
                    args.duration,
                    args.log_dir,
                    **kwargs
                )
                results.append(result)
                # Small delay between attacks
                time.sleep(2)
            except Exception as e:
                logger.error(f"Attack {attack_name} failed: {e}")

        # Summary
        logger.info("=" * 60)
        logger.info("ALL ATTACKS COMPLETE")
        total_frames = sum(r.frames_injected for r in results)
        logger.info(f"Total attacks: {len(results)}")
        logger.info(f"Total frames injected: {total_frames}")
        logger.info("=" * 60)
    else:
        run_attack(
            args.attack,
            args.interface,
            args.duration,
            args.log_dir,
            **kwargs
        )


if __name__ == "__main__":
    main()

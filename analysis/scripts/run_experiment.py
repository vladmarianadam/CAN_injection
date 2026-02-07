#!/usr/bin/env python3
"""Automated Experiment Runner.

Runs controlled experiments with baseline collection, attack injection,
and result logging.

Usage:
    python run_experiment.py --attack injection --trials 30
    python run_experiment.py --attack all --trials 10
"""
import subprocess
import time
import argparse
import json
import os
from pathlib import Path
from datetime import datetime


ATTACK_TYPES = ["injection", "dos", "fuzzing", "replay", "diagnostic", "masquerade"]


def run_command(cmd: list, timeout: int = 300) -> tuple:
    """Run a command and return output.

    Args:
        cmd: Command list
        timeout: Timeout in seconds

    Returns:
        Tuple of (return_code, stdout, stderr)
    """
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "Command timed out"
    except Exception as e:
        return -1, "", str(e)


def run_single_trial(attack_type: str, trial_num: int,
                     attack_duration: float = 10.0,
                     baseline_duration: float = 15.0) -> dict:
    """Run a single experiment trial.

    Args:
        attack_type: Type of attack to run
        trial_num: Trial number
        attack_duration: Duration of attack phase
        baseline_duration: Duration of baseline phase

    Returns:
        Trial metadata dictionary
    """
    trial_id = f"{attack_type}_{trial_num:03d}"
    trial_dir = Path(f"logs/trials/{trial_id}")
    trial_dir.mkdir(parents=True, exist_ok=True)

    print(f"\n{'='*60}")
    print(f"Trial {trial_num}: {attack_type}")
    print(f"{'='*60}")

    metadata = {
        "trial_id": trial_id,
        "trial_num": trial_num,
        "attack_type": attack_type,
        "baseline_duration_s": baseline_duration,
        "attack_duration_s": attack_duration,
        "start_time": datetime.now().isoformat(),
    }

    # Phase 1: Baseline traffic collection
    print(f"  Phase 1: Baseline collection ({baseline_duration}s)...")
    baseline_start = time.time()
    time.sleep(baseline_duration)
    baseline_end = time.time()
    metadata["baseline_start"] = baseline_start
    metadata["baseline_end"] = baseline_end

    # Phase 2: Attack execution
    print(f"  Phase 2: Attack execution ({attack_duration}s)...")
    attack_start = time.time()

    # Run attack via docker exec
    cmd = [
        "docker", "exec", "can-attack-generator",
        "python", "attack_runner.py",
        "--attack", attack_type,
        "--duration", str(attack_duration),
        "--interface", "vcan0",
        "--log-dir", f"/app/logs/trials/{trial_id}"
    ]

    ret, stdout, stderr = run_command(cmd, timeout=int(attack_duration + 30))

    attack_end = time.time()
    metadata["attack_start"] = attack_start
    metadata["attack_end"] = attack_end
    metadata["attack_return_code"] = ret
    metadata["attack_stdout"] = stdout[-1000:] if stdout else ""  # Last 1000 chars
    metadata["attack_stderr"] = stderr[-500:] if stderr else ""

    # Phase 3: Post-attack observation
    print(f"  Phase 3: Post-attack observation (10s)...")
    time.sleep(10)

    metadata["end_time"] = datetime.now().isoformat()

    # Save metadata
    with open(trial_dir / "metadata.json", "w") as f:
        json.dump(metadata, f, indent=2)

    print(f"  Trial complete. Results in {trial_dir}")
    return metadata


def main():
    parser = argparse.ArgumentParser(
        description="Automated CAN IPS Experiment Runner"
    )
    parser.add_argument(
        "--attack", "-a",
        required=True,
        choices=ATTACK_TYPES + ["all"],
        help="Attack type to run"
    )
    parser.add_argument(
        "--trials", "-t",
        type=int,
        default=30,
        help="Number of trials per attack type"
    )
    parser.add_argument(
        "--attack-duration",
        type=float,
        default=10.0,
        help="Duration of each attack in seconds"
    )
    parser.add_argument(
        "--baseline-duration",
        type=float,
        default=15.0,
        help="Duration of baseline collection in seconds"
    )
    parser.add_argument(
        "--cooldown",
        type=float,
        default=3.0,
        help="Cooldown between trials in seconds"
    )
    args = parser.parse_args()

    # Determine attacks to run
    attacks = [args.attack] if args.attack != "all" else ATTACK_TYPES

    print("="*60)
    print("CAN IPS Experiment Runner")
    print("="*60)
    print(f"Attacks: {attacks}")
    print(f"Trials per attack: {args.trials}")
    print(f"Attack duration: {args.attack_duration}s")
    print(f"Baseline duration: {args.baseline_duration}s")
    print("="*60)

    all_results = []

    for attack in attacks:
        print(f"\n>>> Starting {attack} experiments ({args.trials} trials)")

        for trial in range(1, args.trials + 1):
            try:
                result = run_single_trial(
                    attack,
                    trial,
                    args.attack_duration,
                    args.baseline_duration
                )
                all_results.append(result)
            except Exception as e:
                print(f"  ERROR: Trial {trial} failed: {e}")
                continue

            # Cooldown between trials
            time.sleep(args.cooldown)

    # Save summary
    summary_path = Path("logs/experiment_summary.json")
    with open(summary_path, "w") as f:
        json.dump({
            "timestamp": datetime.now().isoformat(),
            "attacks": attacks,
            "trials_per_attack": args.trials,
            "total_trials": len(all_results),
            "results": all_results
        }, f, indent=2)

    print("\n" + "="*60)
    print("ALL EXPERIMENTS COMPLETE")
    print(f"Total trials: {len(all_results)}")
    print(f"Summary saved to: {summary_path}")
    print("="*60)


if __name__ == "__main__":
    main()

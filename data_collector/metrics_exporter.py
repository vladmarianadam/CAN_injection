#!/usr/bin/env python3
"""Resource Metrics Exporter - Track CPU, memory, and I/O.

Monitors system and process-level resource usage for performance analysis.

Usage:
    python metrics_exporter.py --processes gateway collector --duration 60
"""
import sys
import csv
import time
import argparse
import threading
import logging
from pathlib import Path
from typing import List, Optional

try:
    import psutil
except ImportError:
    print("ERROR: psutil not installed. Run: pip install psutil")
    sys.exit(1)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)s: %(message)s'
)
logger = logging.getLogger(__name__)


def find_processes_by_name(name_pattern: str) -> List[psutil.Process]:
    """Find processes matching a name pattern.

    Args:
        name_pattern: Substring to match in process name

    Returns:
        List of matching Process objects
    """
    matching = []
    for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
        try:
            pname = proc.info['name'].lower()
            cmdline = ' '.join(proc.info['cmdline'] or []).lower()
            if name_pattern.lower() in pname or name_pattern.lower() in cmdline:
                matching.append(proc)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return matching


class MetricsExporter:
    """Export resource metrics to CSV."""

    def __init__(self, output_path: str, process_names: List[str],
                 interval: float = 1.0):
        """Initialize metrics exporter.

        Args:
            output_path: Path to output CSV file
            process_names: Process names to monitor
            interval: Sampling interval in seconds
        """
        self.output_path = output_path
        self.process_names = process_names
        self.interval = interval
        self.running = False

        # Ensure output directory exists
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    def run(self, duration: float):
        """Run metrics collection for specified duration.

        Args:
            duration: Collection duration in seconds
        """
        logger.info(f"Starting metrics collection to {self.output_path}")
        logger.info(f"Monitoring processes: {self.process_names}")
        logger.info(f"Duration: {duration}s, Interval: {self.interval}s")

        self.running = True
        start_time = time.time()

        with open(self.output_path, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow([
                'timestamp', 'process_name', 'pid', 'cpu_percent',
                'memory_mb', 'memory_percent', 'threads', 'io_read_mb',
                'io_write_mb', 'system_cpu', 'system_memory'
            ])

            try:
                while time.time() - start_time < duration and self.running:
                    timestamp = time.time()

                    # System-level metrics
                    system_cpu = psutil.cpu_percent(interval=None)
                    system_memory = psutil.virtual_memory().percent

                    # Process-level metrics
                    for name in self.process_names:
                        processes = find_processes_by_name(name)
                        for proc in processes:
                            try:
                                with proc.oneshot():
                                    cpu = proc.cpu_percent()
                                    mem = proc.memory_info()
                                    mem_mb = mem.rss / 1024 / 1024
                                    mem_pct = proc.memory_percent()
                                    threads = proc.num_threads()

                                    # I/O counters (may not be available)
                                    try:
                                        io = proc.io_counters()
                                        io_read = io.read_bytes / 1024 / 1024
                                        io_write = io.write_bytes / 1024 / 1024
                                    except (psutil.NoSuchProcess, AttributeError):
                                        io_read = io_write = 0

                                    writer.writerow([
                                        f"{timestamp:.3f}",
                                        proc.name(),
                                        proc.pid,
                                        f"{cpu:.1f}",
                                        f"{mem_mb:.1f}",
                                        f"{mem_pct:.1f}",
                                        threads,
                                        f"{io_read:.2f}",
                                        f"{io_write:.2f}",
                                        f"{system_cpu:.1f}",
                                        f"{system_memory:.1f}"
                                    ])
                            except (psutil.NoSuchProcess, psutil.AccessDenied):
                                continue

                    # Also log system metrics as a separate row
                    writer.writerow([
                        f"{timestamp:.3f}",
                        "_system_",
                        0,
                        f"{system_cpu:.1f}",
                        f"{psutil.virtual_memory().used / 1024 / 1024:.1f}",
                        f"{system_memory:.1f}",
                        len(psutil.pids()),
                        0, 0,
                        f"{system_cpu:.1f}",
                        f"{system_memory:.1f}"
                    ])

                    f.flush()
                    time.sleep(self.interval)

            except KeyboardInterrupt:
                logger.info("Interrupted by user")

        self.running = False
        logger.info(f"Metrics collection complete: {self.output_path}")

    def stop(self):
        """Stop metrics collection."""
        self.running = False


def main():
    parser = argparse.ArgumentParser(
        description="Resource Metrics Exporter"
    )
    parser.add_argument(
        "--processes", "-p",
        nargs='+',
        default=["python", "gateway", "collector"],
        help="Process names to monitor"
    )
    parser.add_argument(
        "--output", "-o",
        default="./logs/metrics.csv",
        help="Output CSV file path"
    )
    parser.add_argument(
        "--duration", "-d",
        type=float,
        default=120.0,
        help="Collection duration in seconds"
    )
    parser.add_argument(
        "--interval", "-i",
        type=float,
        default=1.0,
        help="Sampling interval in seconds"
    )
    args = parser.parse_args()

    exporter = MetricsExporter(args.output, args.processes, args.interval)
    exporter.run(args.duration)


if __name__ == "__main__":
    main()

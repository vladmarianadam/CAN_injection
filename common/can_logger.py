"""Structured logging utility for CAN IPS testbed."""
import logging
import sys
import os
from datetime import datetime
from typing import Optional


def setup_logger(
    name: str,
    log_dir: str = "./logs",
    level: int = logging.INFO,
    log_to_file: bool = True,
    log_to_console: bool = True
) -> logging.Logger:
    """Set up a structured logger with file and console handlers.

    Args:
        name: Logger name (typically module name)
        log_dir: Directory for log files
        level: Logging level
        log_to_file: Whether to write to file
        log_to_console: Whether to write to console

    Returns:
        Configured logger instance
    """
    logger = logging.getLogger(name)
    logger.setLevel(level)

    # Avoid adding handlers multiple times
    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        '%(asctime)s [%(name)s] %(levelname)s: %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )

    if log_to_console:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(level)
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)

    if log_to_file:
        os.makedirs(log_dir, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        log_file = os.path.join(log_dir, f"{name}_{timestamp}.log")
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


class CANMessageLogger:
    """Logger specifically for CAN message events."""

    def __init__(self, log_dir: str = "./logs", name: str = "can_traffic"):
        self.logger = setup_logger(name, log_dir)
        self._frame_count = 0
        self._alert_count = 0
        self._block_count = 0

    def log_frame(self, arb_id: int, data: bytes, interface: str,
                  direction: str = "RX") -> None:
        """Log a CAN frame."""
        self._frame_count += 1
        self.logger.debug(
            f"{direction} [{interface}] ID=0x{arb_id:03X} "
            f"DLC={len(data)} Data={data.hex()}"
        )

    def log_alert(self, alert_type: str, arb_id: int, data: bytes,
                  confidence: float = 0.0, details: str = "") -> None:
        """Log a security alert."""
        self._alert_count += 1
        self.logger.warning(
            f"ALERT [{alert_type}] ID=0x{arb_id:03X} "
            f"Data={data.hex()} Confidence={confidence:.2f} {details}"
        )

    def log_block(self, reason: str, arb_id: int, data: bytes) -> None:
        """Log a blocked frame."""
        self._block_count += 1
        self.logger.info(
            f"BLOCKED [{reason}] ID=0x{arb_id:03X} Data={data.hex()}"
        )

    def log_stats(self) -> None:
        """Log current statistics."""
        self.logger.info(
            f"Stats: frames={self._frame_count} "
            f"alerts={self._alert_count} blocks={self._block_count}"
        )

    @property
    def frame_count(self) -> int:
        return self._frame_count

    @property
    def alert_count(self) -> int:
        return self._alert_count

    @property
    def block_count(self) -> int:
        return self._block_count

"""Base class for all CAN bus attacks."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import List, Optional

try:
    import can
except ImportError:
    print("ERROR: python-can not installed. Run: pip install python-can")
    sys.exit(1)

logger = logging.getLogger(__name__)


@dataclass
class AttackResult:
    """Metadata about a completed attack for evaluation."""
    attack_type: str
    start_time: float        # time.time()
    end_time: float
    frames_injected: int
    injected_ids: List[int]  # CAN IDs used
    description: str


class BaseAttack(ABC):
    """Abstract base class for all CAN bus attacks.

    Usage:
        with InjectionAttack("vcan0") as attack:
            result = attack.execute(duration_s=5.0)
    """

    def __init__(self, interface: str = "vcan0"):
        self.interface = interface
        self.bus: Optional[can.Bus] = None
        self._frames_sent = 0

    def __enter__(self):
        try:
            self.bus = can.Bus(self.interface, interface='socketcan')
        except Exception as e:
            logger.error(f"Failed to open CAN interface {self.interface}: {e}")
            raise
        return self

    def __exit__(self, *args):
        if self.bus:
            self.bus.shutdown()
            self.bus = None

    @abstractmethod
    def execute(self, duration_s: float = 5.0) -> AttackResult:
        """Run the attack for the specified duration.

        Args:
            duration_s: Attack duration in seconds

        Returns:
            AttackResult with attack metadata
        """
        pass

    def _send(self, arb_id: int, data: bytes) -> bool:
        """Send a single CAN frame with error handling.

        Args:
            arb_id: CAN arbitration ID (11-bit)
            data: Payload data (max 8 bytes)

        Returns:
            True if sent successfully, False otherwise
        """
        if self.bus is None:
            logger.error("CAN bus not opened. Use context manager.")
            return False

        msg = can.Message(
            arbitration_id=arb_id,
            data=data,
            is_extended_id=False
        )
        try:
            self.bus.send(msg)
            self._frames_sent += 1
            return True
        except can.CanError as e:
            logger.warning(f"Send failed: {e}")
            return False

    def _recv(self, timeout: float = 0.1) -> Optional[can.Message]:
        """Receive a CAN message (for attacks that need to listen).

        Args:
            timeout: Receive timeout in seconds

        Returns:
            CAN message or None if timeout
        """
        if self.bus is None:
            return None
        return self.bus.recv(timeout=timeout)

    @property
    def frames_sent(self) -> int:
        """Total frames sent during attack."""
        return self._frames_sent

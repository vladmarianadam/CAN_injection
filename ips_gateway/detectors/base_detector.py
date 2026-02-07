"""Base detector interface for IPS detection stages."""
from dataclasses import dataclass
from abc import ABC, abstractmethod
from typing import Optional

try:
    import can
except ImportError:
    can = None


@dataclass
class DetectionResult:
    """Result from a single detection stage."""
    alert: str = ""          # Empty = no alert
    block: bool = False      # True = recommend blocking
    confidence: float = 0.0  # 0.0 to 1.0
    detector_name: str = ""

    @property
    def has_alert(self) -> bool:
        """Check if this result contains an alert."""
        return bool(self.alert)


class BaseDetector(ABC):
    """Abstract interface for all detection stages.

    Detection stages are run in sequence for each CAN message.
    If any stage returns block=True, the message is dropped.
    """

    def __init__(self, name: str = "base"):
        self._name = name
        self._alert_count = 0
        self._block_count = 0
        self._check_count = 0

    @property
    def name(self) -> str:
        """Detector name for logging."""
        return self._name

    @abstractmethod
    def check(self, msg: 'can.Message') -> DetectionResult:
        """Check a CAN message for anomalies.

        Args:
            msg: CAN message to inspect

        Returns:
            DetectionResult with alert/block decision
        """
        pass

    def reset_stats(self):
        """Reset detection statistics."""
        self._alert_count = 0
        self._block_count = 0
        self._check_count = 0

    @property
    def stats(self) -> dict:
        """Get detection statistics."""
        return {
            'name': self._name,
            'checks': self._check_count,
            'alerts': self._alert_count,
            'blocks': self._block_count
        }

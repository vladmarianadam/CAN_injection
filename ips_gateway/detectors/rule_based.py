"""Rule-Based / Signature Detector - Stage 1 detection.

Provides microsecond-latency detection using static rules:
1. Whitelist: only known CAN IDs allowed
2. Blacklist: explicitly banned IDs
3. Diagnostic blocking: UDS IDs blocked outside maintenance
4. Payload signature matching: known malicious payloads
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from typing import Set
import can
from .base_detector import BaseDetector, DetectionResult
from common.config import CANConfig


class RuleBasedDetector(BaseDetector):
    """Stage 1: Static rule matching with microsecond latency.

    Rules are evaluated in order of severity:
    1. Blacklist (always block)
    2. Diagnostic IDs (block outside maintenance mode)
    3. Unknown IDs (not in whitelist)
    4. Payload signatures (known malicious patterns)
    """

    # UDS diagnostic ID ranges
    UDS_BROADCAST = 0x7DF
    UDS_PHYSICAL_MIN = 0x7E0
    UDS_PHYSICAL_MAX = 0x7EF
    UDS_RESPONSE_MIN = 0x7E8
    UDS_RESPONSE_MAX = 0x7F7

    def __init__(self, config: CANConfig):
        """Initialize rule-based detector.

        Args:
            config: CANConfig with whitelist, blacklist, etc.
        """
        super().__init__(name="rule_based")
        self.whitelist = config.whitelist_ids
        self.blacklist = config.blacklist_ids
        self.safety_critical = config.safety_critical_ids
        self.maintenance_mode = False  # Can be set externally

        # Build UDS ID set
        self.uds_ids: Set[int] = set()
        self.uds_ids.add(self.UDS_BROADCAST)
        self.uds_ids.update(range(self.UDS_PHYSICAL_MIN, self.UDS_PHYSICAL_MAX + 1))
        self.uds_ids.update(range(self.UDS_RESPONSE_MIN, self.UDS_RESPONSE_MAX + 1))

        # Known malicious payload patterns
        self.malicious_payloads = {
            b'\xDE\xAD\xBE\xEF',      # Common test payload
            b'\xCA\xFE\xBA\xBE',      # Another test pattern
        }

        # UDS service IDs that are high-risk
        self.dangerous_uds_services = {
            0x11,  # ECU Reset
            0x27,  # Security Access
            0x34,  # Request Download
            0x36,  # Transfer Data
            0x37,  # Request Transfer Exit
            0x3E,  # Tester Present
        }

    def _check_uds_payload(self, data: bytes) -> bool:
        """Check if payload contains dangerous UDS commands.

        Args:
            data: CAN frame payload

        Returns:
            True if dangerous UDS command detected
        """
        if len(data) < 2:
            return False

        # ISO-TP single frame format: first byte is length
        if data[0] <= 7:
            service_id = data[1] if len(data) > 1 else 0
            return service_id in self.dangerous_uds_services

        return False

    def check(self, msg: can.Message) -> DetectionResult:
        """Check message against rule set.

        Args:
            msg: CAN message to check

        Returns:
            DetectionResult with detection decision
        """
        self._check_count += 1
        arb_id = msg.arbitration_id
        data = bytes(msg.data)

        # Rule 1: Explicit blacklist - always block
        if arb_id in self.blacklist:
            self._alert_count += 1
            self._block_count += 1
            return DetectionResult(
                alert=f"BLACKLIST: ID 0x{arb_id:03X}",
                block=True,
                confidence=1.0,
                detector_name=self._name
            )

        # Rule 2: Diagnostic IDs blocked outside maintenance
        if arb_id in self.uds_ids and not self.maintenance_mode:
            self._alert_count += 1
            self._block_count += 1

            # Extra detail if dangerous UDS service
            if self._check_uds_payload(data):
                return DetectionResult(
                    alert=f"DANGEROUS_UDS: ID 0x{arb_id:03X} "
                          f"service=0x{data[1]:02X}",
                    block=True,
                    confidence=0.98,
                    detector_name=self._name
                )

            return DetectionResult(
                alert=f"DIAGNOSTIC_BLOCKED: ID 0x{arb_id:03X}",
                block=True,
                confidence=0.95,
                detector_name=self._name
            )

        # Rule 3: Unknown ID (not in whitelist)
        if self.whitelist and arb_id not in self.whitelist:
            self._alert_count += 1
            self._block_count += 1
            return DetectionResult(
                alert=f"UNKNOWN_ID: 0x{arb_id:03X}",
                block=True,
                confidence=0.9,
                detector_name=self._name
            )

        # Rule 4: Payload signature match
        for sig in self.malicious_payloads:
            if sig in data:
                self._alert_count += 1
                self._block_count += 1
                return DetectionResult(
                    alert=f"MALICIOUS_PAYLOAD: ID 0x{arb_id:03X} "
                          f"pattern={sig.hex()}",
                    block=True,
                    confidence=0.85,
                    detector_name=self._name
                )

        # No rule triggered - frame is clean
        return DetectionResult(detector_name=self._name)

    def add_to_blacklist(self, arb_id: int):
        """Add an ID to the blacklist at runtime.

        Args:
            arb_id: CAN ID to blacklist
        """
        self.blacklist.add(arb_id)

    def add_malicious_signature(self, pattern: bytes):
        """Add a malicious payload pattern at runtime.

        Args:
            pattern: Byte pattern to detect
        """
        self.malicious_payloads.add(pattern)

    def set_maintenance_mode(self, enabled: bool):
        """Enable or disable maintenance mode.

        In maintenance mode, diagnostic IDs are allowed through.

        Args:
            enabled: True to enable maintenance mode
        """
        self.maintenance_mode = enabled

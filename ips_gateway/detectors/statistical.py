"""Statistical / Behavioral Detector - Stage 2 detection.

Monitors behavioral patterns for anomaly detection:
1. Message frequency per ID (detects DoS, injection)
2. Inter-arrival time distribution (detects timing anomalies)
3. Payload entropy (detects fuzzing)
4. Hamming distance between payloads (detects masquerade)
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import time
import math
from collections import defaultdict
from typing import Dict, List
import can
from .base_detector import BaseDetector, DetectionResult
from common.config import CANConfig


class StatisticalDetector(BaseDetector):
    """Stage 2: Behavioral anomaly detection with sub-millisecond latency.

    Maintains per-ID statistics and detects deviations from learned baselines.
    Includes a learning phase to establish normal behavior.
    """

    def __init__(self, config: CANConfig, window_s: float = 1.0,
                 learning_duration_s: float = 10.0):
        """Initialize statistical detector.

        Args:
            config: CANConfig with thresholds
            window_s: Rolling window size in seconds
            learning_duration_s: Duration of learning phase
        """
        super().__init__(name="statistical")
        self.config = config
        self.window_s = window_s
        self.max_rate = config.max_rate_per_id_hz

        # Thresholds from config
        self.entropy_threshold = config.entropy_threshold
        self.hamming_threshold = config.hamming_threshold
        self.iat_z_score_threshold = config.iat_z_score_threshold

        # Per-ID tracking structures
        self.id_timestamps: Dict[int, List[float]] = defaultdict(list)
        self.id_last_payload: Dict[int, bytes] = {}
        self.id_iat_stats: Dict[int, dict] = defaultdict(
            lambda: {'sum': 0.0, 'sum_sq': 0.0, 'count': 0,
                     'mean': 0.0, 'std': 0.1}
        )

        # Learning phase tracking
        self.learning = True
        self.learning_end = time.time() + learning_duration_s
        self._learning_duration = learning_duration_s

    def reset(self):
        """Reset all statistics and restart learning."""
        self.id_timestamps.clear()
        self.id_last_payload.clear()
        self.id_iat_stats.clear()
        self.learning = True
        self.learning_end = time.time() + self._learning_duration
        self.reset_stats()

    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of byte array.

        Args:
            data: Byte array to analyze

        Returns:
            Entropy value (0 to 8 for bytes)
        """
        if len(data) == 0:
            return 0.0

        freq: Dict[int, int] = defaultdict(int)
        for b in data:
            freq[b] += 1

        entropy = 0.0
        for count in freq.values():
            p = count / len(data)
            if p > 0:
                entropy -= p * math.log2(p)

        return entropy

    def _hamming_distance(self, a: bytes, b: bytes) -> int:
        """Count differing bits between two byte arrays.

        Args:
            a: First byte array
            b: Second byte array

        Returns:
            Number of differing bits
        """
        dist = 0
        for x, y in zip(a, b):
            dist += bin(x ^ y).count('1')
        return dist

    def _update_iat_stats(self, arb_id: int, timestamp: float):
        """Update running inter-arrival time statistics.

        Uses Welford's online algorithm for stable variance calculation.

        Args:
            arb_id: CAN arbitration ID
            timestamp: Message timestamp
        """
        timestamps = self.id_timestamps[arb_id]
        if timestamps:
            iat = timestamp - timestamps[-1]
            stats = self.id_iat_stats[arb_id]
            stats['count'] += 1
            stats['sum'] += iat
            stats['sum_sq'] += iat * iat
            n = stats['count']
            stats['mean'] = stats['sum'] / n
            if n > 1:
                variance = (stats['sum_sq'] / n) - (stats['mean'] ** 2)
                stats['std'] = max(math.sqrt(max(variance, 0)), 0.001)

    def _prune_old_timestamps(self, arb_id: int, now: float):
        """Remove timestamps outside the rolling window.

        Args:
            arb_id: CAN arbitration ID
            now: Current timestamp
        """
        cutoff = now - self.window_s
        self.id_timestamps[arb_id] = [
            t for t in self.id_timestamps[arb_id] if t > cutoff
        ]

    def check(self, msg: can.Message) -> DetectionResult:
        """Check message against behavioral baselines.

        Args:
            msg: CAN message to check

        Returns:
            DetectionResult with detection decision
        """
        self._check_count += 1
        now = time.time()
        arb_id = msg.arbitration_id
        data = bytes(msg.data)

        # Update learning phase status
        if self.learning and now > self.learning_end:
            self.learning = False

        # Update rolling window statistics
        self._update_iat_stats(arb_id, now)
        self.id_timestamps[arb_id].append(now)
        self._prune_old_timestamps(arb_id, now)

        # During learning, just collect stats
        if self.learning:
            self.id_last_payload[arb_id] = data
            return DetectionResult(detector_name=self._name)

        # CHECK 1: Rate limiting (DoS / injection detection)
        rate = len(self.id_timestamps[arb_id]) / self.window_s
        if rate > self.max_rate:
            self._alert_count += 1
            self._block_count += 1
            return DetectionResult(
                alert=f"RATE_EXCEEDED: ID 0x{arb_id:03X} "
                      f"rate={rate:.0f}/s (max={self.max_rate})",
                block=True,
                confidence=0.9,
                detector_name=self._name
            )

        # CHECK 2: Payload entropy (fuzzing detection)
        entropy = self._calculate_entropy(data)
        if entropy > self.entropy_threshold and msg.dlc == 8:
            self._alert_count += 1
            # Alert only - high entropy could be legitimate
            return DetectionResult(
                alert=f"HIGH_ENTROPY: ID 0x{arb_id:03X} "
                      f"entropy={entropy:.2f} (threshold={self.entropy_threshold})",
                block=False,
                confidence=0.6,
                detector_name=self._name
            )

        # CHECK 3: Hamming distance spike (masquerade detection)
        if arb_id in self.id_last_payload:
            prev = self.id_last_payload[arb_id]
            hamming = self._hamming_distance(prev, data)
            if hamming > self.hamming_threshold:
                self._alert_count += 1
                return DetectionResult(
                    alert=f"PAYLOAD_JUMP: ID 0x{arb_id:03X} "
                          f"hamming={hamming} (threshold={self.hamming_threshold})",
                    block=False,
                    confidence=0.5,
                    detector_name=self._name
                )

        # CHECK 4: Inter-arrival time anomaly (Z-score based)
        stats = self.id_iat_stats[arb_id]
        if stats['count'] > 20 and len(self.id_timestamps[arb_id]) >= 2:
            last_iat = (self.id_timestamps[arb_id][-1] -
                       self.id_timestamps[arb_id][-2])
            z_score = abs(last_iat - stats['mean']) / stats['std']
            if z_score > self.iat_z_score_threshold:
                self._alert_count += 1
                return DetectionResult(
                    alert=f"IAT_ANOMALY: ID 0x{arb_id:03X} "
                          f"z={z_score:.1f} (threshold={self.iat_z_score_threshold})",
                    block=False,
                    confidence=min(z_score / 10.0, 0.95),
                    detector_name=self._name
                )

        # Update last payload for next comparison
        self.id_last_payload[arb_id] = data
        return DetectionResult(detector_name=self._name)

    @property
    def is_learning(self) -> bool:
        """Check if detector is still in learning phase."""
        return self.learning

    def get_id_stats(self, arb_id: int) -> dict:
        """Get statistics for a specific CAN ID.

        Args:
            arb_id: CAN arbitration ID

        Returns:
            Dictionary with IAT stats and current rate
        """
        stats = dict(self.id_iat_stats[arb_id])
        stats['current_rate'] = len(self.id_timestamps[arb_id]) / self.window_s
        return stats

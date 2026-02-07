"""Feature extraction for ML-based CAN anomaly detection."""
import time
import math
import numpy as np
from collections import defaultdict, deque
from typing import Dict, Optional


class CANFeatureExtractor:
    """Extract ML features from a window of CAN messages.

    Features per window (per CAN ID):
    1. Inter-arrival time: mean, std, min, max
    2. Payload: byte means, stds, entropy
    3. Frequency: count in window
    4. Hamming: mean hamming distance between consecutive payloads
    """

    FEATURE_DIM = 16  # Total number of features

    def __init__(self, window_size: int = 20):
        """Initialize feature extractor.

        Args:
            window_size: Number of messages per feature window
        """
        self.window_size = window_size
        self.id_windows: Dict[int, deque] = defaultdict(
            lambda: deque(maxlen=window_size)
        )

    def add_message(self, arb_id: int, data: bytes, timestamp: float):
        """Add a message to the window for a specific CAN ID.

        Args:
            arb_id: CAN arbitration ID
            data: Message payload
            timestamp: Message timestamp
        """
        self.id_windows[arb_id].append({
            'data': data,
            'timestamp': timestamp
        })

    def _entropy(self, data: np.ndarray) -> float:
        """Calculate Shannon entropy.

        Args:
            data: Byte array as numpy array

        Returns:
            Entropy value
        """
        if len(data) == 0:
            return 0.0

        counts = np.bincount(data.astype(np.int32).flatten(), minlength=256)
        probs = counts[counts > 0] / len(data)
        return float(-np.sum(probs * np.log2(probs)))

    def _hamming_distance(self, a: bytes, b: bytes) -> int:
        """Count differing bits between byte arrays.

        Args:
            a: First byte array
            b: Second byte array

        Returns:
            Hamming distance in bits
        """
        dist = 0
        for x, y in zip(a, b):
            dist += bin(x ^ y).count('1')
        return dist

    def extract_features(self, arb_id: int) -> Optional[np.ndarray]:
        """Extract feature vector for a specific CAN ID.

        Args:
            arb_id: CAN arbitration ID

        Returns:
            numpy array of shape (FEATURE_DIM,) or None if insufficient data
        """
        window = list(self.id_windows[arb_id])
        if len(window) < 2:
            return None

        # Inter-arrival times
        timestamps = [m['timestamp'] for m in window]
        iats = [timestamps[i+1] - timestamps[i]
                for i in range(len(timestamps)-1)]

        iat_mean = np.mean(iats) if iats else 0.0
        iat_std = np.std(iats) if len(iats) > 1 else 0.0
        iat_min = np.min(iats) if iats else 0.0
        iat_max = np.max(iats) if iats else 0.0

        # Payload statistics
        # Pad payloads to 8 bytes for consistent array shape
        padded_payloads = []
        for m in window:
            payload = list(m['data'])
            payload.extend([0] * (8 - len(payload)))  # Pad to 8 bytes
            padded_payloads.append(payload)

        payloads = np.array(padded_payloads, dtype=np.float32)
        byte_means = np.mean(payloads, axis=0)  # 8 values

        # Overall payload entropy
        all_bytes = np.concatenate([np.array(list(m['data']), dtype=np.uint8)
                                    for m in window])
        payload_entropy = self._entropy(all_bytes)

        # Hamming distances between consecutive payloads
        hamming_dists = []
        for i in range(len(window)-1):
            h = self._hamming_distance(window[i]['data'], window[i+1]['data'])
            hamming_dists.append(h)
        hamming_mean = np.mean(hamming_dists) if hamming_dists else 0.0

        # Frequency (messages per second)
        time_span = timestamps[-1] - timestamps[0] if len(timestamps) > 1 else 1.0
        frequency = len(window) / max(time_span, 0.001)

        # Payload variance
        payload_std = np.std(payloads.flatten())

        # Build feature vector
        features = np.array([
            iat_mean,           # 0
            iat_std,            # 1
            iat_min,            # 2
            iat_max,            # 3
            payload_entropy,    # 4
            hamming_mean,       # 5
            frequency,          # 6
            *byte_means[:8],    # 7-14 (8 features)
            payload_std,        # 15
        ], dtype=np.float32)

        return features[:self.FEATURE_DIM]

    def clear(self, arb_id: Optional[int] = None):
        """Clear stored messages.

        Args:
            arb_id: Specific ID to clear, or None for all
        """
        if arb_id is None:
            self.id_windows.clear()
        elif arb_id in self.id_windows:
            self.id_windows[arb_id].clear()

    def get_window_fill(self, arb_id: int) -> float:
        """Get how full the window is for an ID (0.0 to 1.0).

        Args:
            arb_id: CAN arbitration ID

        Returns:
            Fill ratio
        """
        if arb_id not in self.id_windows:
            return 0.0
        return len(self.id_windows[arb_id]) / self.window_size

"""ML-Based Detector - Stage 3 detection using ONNX models.

Supports:
- LSTM Autoencoder (unsupervised anomaly detection)
- Random Forest (supervised classification)
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import json
import time
import logging
from pathlib import Path
from typing import Optional

import numpy as np
from collections import deque

try:
    import onnxruntime as ort
except ImportError:
    ort = None

import can
from .base_detector import BaseDetector, DetectionResult
from .feature_extractor import CANFeatureExtractor
from common.config import CANConfig

logger = logging.getLogger(__name__)


NORMALIZED_CLIP = 10.0


def _normalize_and_mask(features: np.ndarray, mean: np.ndarray, std: np.ndarray,
                        active: np.ndarray, clip: float = NORMALIZED_CLIP) -> np.ndarray:
    """Normalize, drop inactive features, clip to bounded range."""
    z = (features - mean) / (std + 1e-8)
    z = z[active]
    return np.clip(z, -clip, clip).astype(np.float32)


class MLDetector(BaseDetector):
    """Stage 3: ML-based anomaly detection using ONNX Runtime.

    Uses pre-trained models for inference:
    - LSTM Autoencoder: Reconstruction error-based anomaly detection
    - Random Forest: Binary classification (normal/attack)

    Runs inference periodically to reduce computational overhead.
    """

    def __init__(self, config: CANConfig):
        """Initialize ML detector.

        Args:
            config: CANConfig with model path and thresholds

        Raises:
            ImportError: If onnxruntime is not installed
            FileNotFoundError: If model file doesn't exist
        """
        super().__init__(name="ml")
        self.config = config

        if ort is None:
            raise ImportError("onnxruntime not installed. "
                            "Run: pip install onnxruntime")

        self.extractor = CANFeatureExtractor(window_size=config.window_size)
        self.frame_count = 0
        self.inference_interval = config.window_size  # Infer every N frames

        # Load ONNX model
        model_path = Path(config.ml_model_path)
        if not model_path.exists():
            raise FileNotFoundError(f"Model not found: {model_path}")

        logger.info(f"Loading ML model from {model_path}")
        self.session = ort.InferenceSession(str(model_path))

        # Get input/output names
        self.input_name = self.session.get_inputs()[0].name
        self.output_name = self.session.get_outputs()[0].name

        # Rolling buffer of feature vectors – one per inference cycle.
        # Filled up to window_size before the first ONNX call.
        self.feature_history: deque = deque(maxlen=config.window_size)

        # Load normalization parameters
        params_path = str(model_path).replace('.onnx', '_params.npz')
        if Path(params_path).exists():
            params = np.load(params_path)
            self.mean = params['mean']
            self.std = params['std']
            self.threshold = float(params['threshold'])
            if 'active_features' in params.files:
                self.active = params['active_features'].astype(bool)
            else:
                # Backwards compat: old params files implicitly use all features
                self.active = np.ones(CANFeatureExtractor.FEATURE_DIM, dtype=bool)
            logger.info(
                f"Loaded params: threshold={self.threshold} "
                f"active_features={int(self.active.sum())}/{len(self.active)}"
            )
        else:
            logger.warning("No normalization params found, using defaults")
            self.mean = np.zeros(CANFeatureExtractor.FEATURE_DIM)
            self.std = np.ones(CANFeatureExtractor.FEATURE_DIM)
            self.threshold = config.anomaly_threshold
            self.active = np.ones(CANFeatureExtractor.FEATURE_DIM, dtype=bool)

        # Optional per-inference error log (used by benchmark for ROC plots).
        # Activated via ML_ERRORS_LOG env var pointing to a file path inside
        # the container. Truncated at startup so each gateway run is fresh.
        self.errors_log_path = os.environ.get("ML_ERRORS_LOG")
        if self.errors_log_path:
            try:
                Path(self.errors_log_path).parent.mkdir(parents=True, exist_ok=True)
                Path(self.errors_log_path).write_text("")
                logger.info(f"ML errors will be logged to {self.errors_log_path}")
            except Exception as e:
                logger.warning(f"Cannot prepare ML errors log: {e}")
                self.errors_log_path = None

    def check(self, msg: can.Message) -> DetectionResult:
        """Check message using ML model.

        Args:
            msg: CAN message to check

        Returns:
            DetectionResult with ML anomaly detection
        """
        self._check_count += 1
        arb_id = msg.arbitration_id

        # Add message to feature extractor
        self.extractor.add_message(arb_id, bytes(msg.data), time.time())
        self.frame_count += 1

        # Only run inference periodically (ML is expensive)
        if self.frame_count % self.inference_interval != 0:
            return DetectionResult(detector_name=self._name)

        # Extract features
        features = self.extractor.extract_features(arb_id)
        if features is None or np.all(features == 0):
            return DetectionResult(detector_name=self._name)

        # Normalize and accumulate into the rolling window
        features_norm = _normalize_and_mask(features, self.mean, self.std, self.active)
        self.feature_history.append(features_norm)

        # Wait until we have a full window before running inference
        if len(self.feature_history) < self.config.window_size:
            return DetectionResult(detector_name=self._name)

        # Build (1, window_size, feature_dim) tensor that matches training shape
        input_data = np.array(self.feature_history, dtype=np.float32).reshape(
            1, self.config.window_size, -1
        )

        try:
            # Run inference
            output = self.session.run(
                [self.output_name],
                {self.input_name: input_data}
            )[0]

            # Reconstruction error – high value means anomaly
            reconstruction_error = float(np.mean((input_data - output) ** 2))

            if self.errors_log_path:
                try:
                    with open(self.errors_log_path, "a") as f:
                        f.write(json.dumps({
                            "ts": time.time(),
                            "arb_id": arb_id,
                            "error": reconstruction_error,
                        }) + "\n")
                except Exception as e:
                    if not getattr(self, "_errlog_warned", False):
                        logger.warning(f"ML error log write failed: {e}")
                        self._errlog_warned = True

            if reconstruction_error > self.threshold:
                self._alert_count += 1
                confidence = min(reconstruction_error / self.threshold, 1.0)

                return DetectionResult(
                    alert=f"ML_ANOMALY: ID 0x{arb_id:03X} "
                          f"error={reconstruction_error:.4f} "
                          f"(threshold={self.threshold:.4f})",
                    block=True,
                    confidence=confidence,
                    detector_name=self._name
                )

        except Exception as e:
            logger.warning(f"ML inference failed: {e}")

        return DetectionResult(detector_name=self._name)

    @property
    def model_loaded(self) -> bool:
        """Check if model is loaded and ready."""
        return self.session is not None


class MLDetectorDummy(BaseDetector):
    """Dummy ML detector for when no model is available.

    Always returns clean results - used as placeholder.
    """

    def __init__(self):
        super().__init__(name="ml_dummy")

    def check(self, msg: can.Message) -> DetectionResult:
        """Always return clean result.

        Args:
            msg: CAN message (ignored)

        Returns:
            Empty DetectionResult
        """
        self._check_count += 1
        return DetectionResult(detector_name=self._name)


def create_ml_detector(config: CANConfig) -> BaseDetector:
    """Factory function to create ML detector.

    Attempts to create a real MLDetector, falls back to dummy if that fails.

    Args:
        config: CANConfig with model settings

    Returns:
        MLDetector or MLDetectorDummy
    """
    try:
        return MLDetector(config)
    except (ImportError, FileNotFoundError) as e:
        logger.warning(f"ML detector not available: {e}")
        logger.info("Using dummy ML detector (no ML-based detection)")
        return MLDetectorDummy()

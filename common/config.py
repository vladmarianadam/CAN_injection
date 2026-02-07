"""Centralized configuration for the CAN IPS testbed."""
from dataclasses import dataclass, field
from typing import Set
from .can_id_sheet import CANFrame


@dataclass
class CANConfig:
    """Centralized configuration for the entire IPS testbed."""
    # Bus interfaces
    unsafe_interface: str = "vcan0"      # Attacker side
    safe_interface: str = "vcan1"        # Protected side

    # ECU simulation
    ecu_run_duration_s: float = 60.0
    jitter_sigma_ms: float = 1.0         # Gaussian timing jitter

    # IPS Gateway - Build whitelist from CANFrame enum
    whitelist_ids: Set[int] = field(default_factory=lambda: {
        frame.value for frame in CANFrame
    })
    blacklist_ids: Set[int] = field(default_factory=lambda: set())
    max_rate_per_id_hz: float = 200.0    # Max frames/sec per CAN ID

    # Safety-critical IDs (brake, steering, airbag)
    safety_critical_ids: Set[int] = field(default_factory=lambda: {
        CANFrame.BrakeOperationIndicator.value,
        CANFrame.BrakeOutputIndicator.value,
        CANFrame.AntiLockBrakeOperation.value,
        CANFrame.SteeringWheelOperationPosition.value,
        CANFrame.PowerSteeringOutputIndicator.value,
        CANFrame.AirbagActivationSwitch.value,
    })

    # ML Detection
    ml_model_path: str = "models/trained/lstm_ae.onnx"
    anomaly_threshold: float = 0.95      # 95th percentile
    window_size: int = 20                # Frames per ML inference window

    # UDP forwarding for traditional IDS
    udp_forward_ip: str = "127.0.0.1"
    udp_forward_port: int = 4789

    # Logging
    log_dir: str = "./logs"
    csv_output: str = "./logs/experiment.csv"

    # Detection thresholds
    entropy_threshold: float = 2.8       # High entropy indicates fuzzing
    hamming_threshold: int = 32          # Max bits changed between frames
    iat_z_score_threshold: float = 4.0   # Inter-arrival time anomaly threshold

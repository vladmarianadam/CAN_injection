# CAN Bus Intrusion Prevention System (IPS) Testbed

A framework for developing and evaluating CAN bus intrusion prevention systems with rule-based, statistical, and ML-based detection.

## Architecture

```
┌────────────────────────────────────────────────────────────┐
│                     HOST MACHINE                           │
│                                                            │
│   ┌──────────┐         ┌──────────────┐      ┌──────────┐  │
│   │  vcan0   │◄───────►│  IPS GATEWAY │◄────►│  vcan1   │  │
│   │(unsafe)  │  recv   │  (Container) │ send │ (safe)   │  │
│   └────▲─────┘         │              │      └────▲─────┘  │
│        │               │ ┌──────────┐ │           │        │
│        │               │ │ Stage 1: │ │           │        │
│        │               │ │ Rules    │ │           │        │
│        │               │ ├──────────┤ │           │        │
│        │               │ │ Stage 2: │ │           │        │
│        │               │ │ Stats    │ │           │        │
│        │               │ ├──────────┤ │           │        │
│        │               │ │ Stage 3: │ │           │        │
│        │               │ │ ML Model │ │           │        │
│        │               │ └──────────┘ │           │        │
│   ┌────┴─────┐    ┌──────────────┐      ┌─────────┴──────┐ │
│   │ ATTACKER │    │   DATA       │      │  ECU           │ │
│   │(Container)│   │  COLLECTOR   │      │  SIMULATOR     │ │
│   │ 6 attack │    │  candump     │      │  Chassis       │ │
│   │ types    │    │  metrics     │      │  Powertrain    │ │
│   └──────────┘    └──────────────┘      │  Body          │ │
│                                         └────────────────┘ │
└────────────────────────────────────────────────────────────┘
```

## Detection Stages

1. **Rule-Based (Stage 1)** — microsecond latency
   - Whitelist/blacklist filtering
   - UDS diagnostic blocking
   - Payload signature matching

2. **Statistical (Stage 2)** — sub-millisecond latency
   - Rate limiting per CAN ID
   - Entropy analysis (fuzzing detection)
   - Hamming distance (masquerade detection)
   - Inter-arrival time anomaly detection

3. **ML-Based (Stage 3)** — optional
   - LSTM Autoencoder for anomaly detection
   - ONNX Runtime inference

## Attack Types

| Type | Description |
|------|-------------|
| `injection` | High-frequency message injection |
| `dos` | Bus flooding with priority ID |
| `fuzzing` | Random IDs and payloads |
| `replay` | Record and replay traffic |
| `diagnostic` | UDS service exploitation |
| `masquerade` | ECU impersonation with drift |

## ECU Simulation

- 46 unique CAN message types across three vehicle domains (Chassis, Powertrain, Body)
- Realistic timing with configurable jitter

## Quick Start

### Prerequisites

- Linux with SocketCAN support
- Docker and Docker Compose
- Python 3.11+

### Setup

```bash
# 1. Create virtual CAN interfaces
bash setup_vcan.sh

# 2. Build Docker images
make build

# 3. Start the testbed
make run

# 4. Run an attack
make attack-injection      # injection attack (5s)
make attack-all            # all attack types

# 5. Monitor the IPS
make logs
```

### Makefile targets

```
setup           - Create vcan0 and vcan1 interfaces
build           - Build all Docker images
run             - Start all services
stop            - Stop all services
clean           - Stop and remove containers/images

attack-injection  - Injection attack (5s)
attack-dos        - DoS attack (5s)
attack-fuzzing    - Fuzzing attack (5s)
attack-replay     - Replay attack (5s)
attack-diagnostic - Diagnostic attack (5s)
attack-masquerade - Masquerade attack (5s)
attack-all        - All attacks sequentially

logs            - View IPS gateway logs
stats           - Show container resource usage
candump         - Monitor vcan1 (safe side)
candump-unsafe  - Monitor vcan0 (unsafe side)

train           - Generate training data + train LSTM model
generate-data   - Generate synthetic normal traffic CSV
train-model     - Train LSTM Autoencoder (requires logs/normal_traffic.csv)

benchmark       - Run all 4 benchmark scenarios (~10 min)
benchmark-quick - Same but 30s per scenario (~5 min)
benchmark-report - Print comparison table from latest run
benchmark-test  - Run unit tests for analysis scripts
```

## Modes of Operation

### IPS Mode (default) — blocks malicious frames

```bash
python gateway.py --mode ips --unsafe-interface vcan0 --safe-interface vcan1
```

### IDS Mode — alert only, forwards all traffic

```bash
python gateway.py --mode ids --unsafe-interface vcan0
```

### Without ML (faster, no model required)

```bash
python gateway.py --mode ips --no-ml --unsafe-interface vcan0 --safe-interface vcan1
```

## ML Model Training

Train the LSTM Autoencoder on synthetic normal traffic:

```bash
sudo make train
```

This runs two steps:
1. `make generate-data` — generates 120s of synthetic normal CAN traffic to `logs/normal_traffic.csv`
2. `make train-model` — trains the model inside Docker and exports `ips_gateway/models/trained/lstm_ae.onnx`

After training, restart the gateway to activate ML detection:

```bash
make stop && make run
```

## Benchmarking

Measures latency, throughput, CPU/memory usage, and ML false-positive rate across four configurations:

| Scenario | Description |
|----------|-------------|
| `no_gateway` | Baseline — no IPS, raw ECU traffic |
| `ids_no_ml` | IDS mode, rule+stat detection only |
| `ips_no_ml` | IPS mode, rule+stat detection only |
| `ips_ml` | IPS mode with full ML detection |

### Run

```bash
# Prerequisites
make setup && make build
docker start can-ecu-simulator

# Fix log directory ownership if running after sudo make train
sudo chown -R $USER:$USER logs/

# Full benchmark (~10 min)
make benchmark

# Generate comparison table
make benchmark-report
```

### Example output

```
| Metric                     | No Gateway | IDS (no ML) | IPS (no ML) | IPS + ML |
| -------------------------- | ---------- | ----------- | ----------- | -------- |
| Throughput vcan0 (fps)     | 1776.1     | 1775.9      | 1776.0      | 1747.9   |
| Latency mean (ms)          | N/A        | 1.569       | 1.064       | 1.579    |
| Latency p95 (ms)           | N/A        | 3.726       | 2.633       | 3.705    |
| CPU mean (%)               | N/A        | 21.4        | 26.7        | 40.1     |
| Memory mean (MB)           | N/A        | 37.9        | 37.9        | 42.9     |
| ML false positive rate (%) | 0.000      | 0.000       | 0.000       | 5.374    |
```

Results are saved to `logs/benchmark/<run_id>/` with per-scenario CSVs, gateway logs, resource samples, and a `report.md`.

## Project Structure

```
can-ips/
├── common/                        # Shared utilities
│   ├── can_id_sheet.py            # CAN frame definitions (46 IDs)
│   ├── config.py                  # Centralized configuration
│   └── can_logger.py              # Logging utilities
│
├── ecu_simulator/                 # ECU traffic generator
│   ├── ecu_coordinator.py         # Multi-process orchestrator
│   └── ecu_process.py             # Individual ECU simulation
│
├── attack_generator/              # Attack implementations
│   ├── attack_runner.py           # CLI for launching attacks
│   └── attacks/
│       ├── injection_attack.py
│       ├── dos_attack.py
│       ├── fuzzing_attack.py
│       ├── replay_attack.py
│       ├── diagnostic_attack.py
│       └── masquerade_attack.py
│
├── ips_gateway/                   # Intrusion Prevention System
│   ├── gateway.py                 # Main gateway process
│   ├── detectors/
│   │   ├── rule_based.py          # Stage 1: signature detection
│   │   ├── statistical.py         # Stage 2: behavioral detection
│   │   ├── ml_detector.py         # Stage 3: ML-based detection
│   │   └── feature_extractor.py   # Feature engineering for ML
│   └── models/
│       ├── train_lstm_ae.py       # LSTM Autoencoder training script
│       └── trained/               # Trained ONNX models (after make train)
│
├── data_collector/                # Traffic logging
│   ├── collector.py               # CAN traffic to CSV
│   └── metrics_exporter.py        # Resource usage tracking
│
├── analysis/
│   └── scripts/
│       ├── generate_training_data.py  # Synthetic normal traffic generator
│       ├── benchmark.py               # Benchmark orchestrator (4 scenarios)
│       ├── benchmark_report.py        # Markdown comparison table generator
│       ├── latency_analyzer.py        # vcan0→vcan1 latency computation
│       └── log_parser.py              # Gateway log metrics extractor
│
├── tests/                         # Unit tests for analysis scripts
│   ├── conftest.py
│   ├── test_log_parser.py
│   ├── test_latency_analyzer.py
│   └── test_benchmark_report.py
│
├── logs/                          # Generated data (gitignored)
│   └── benchmark/                 # Benchmark run results
│
├── setup_vcan.sh                  # Virtual CAN interface setup
├── docker-compose.yml             # Docker orchestration
└── Makefile                       # Build and experiment automation
```

## Configuration

Edit `common/config.py` to customize detection parameters:

```python
@dataclass
class CANConfig:
    unsafe_interface: str = "vcan0"
    safe_interface: str = "vcan1"
    max_rate_per_id_hz: float = 200.0
    entropy_threshold: float = 2.8
    window_size: int = 20          # ML feature window (frames)
    # ... more options
```

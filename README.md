# CAN Bus Intrusion Prevention System (IPS) Testbed

A comprehensive framework for developing and evaluating CAN bus intrusion prevention systems with signature-based, behavioral, and ML-based detection.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     HOST MACHINE                            │
│                                                             │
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
│   ┌────┴─────┐    ┌──────────────┐     ┌─────────┴──────┐ │
│   │ ATTACKER │    │   DATA       │     │  ECU           │ │
│   │(Container)│    │  COLLECTOR   │     │  SIMULATOR     │ │
│   │ 6 attack │    │  candump     │     │  Chassis       │ │
│   │ types    │    │  metrics     │     │  Powertrain    │ │
│   └──────────┘    └──────────────┘     │  Body          │ │
│                                        └────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

## Features

### Detection Stages
1. **Rule-Based (Stage 1)**: Microsecond latency
   - Whitelist/blacklist filtering
   - UDS diagnostic blocking
   - Payload signature matching

2. **Statistical (Stage 2)**: Sub-millisecond latency
   - Rate limiting per CAN ID
   - Entropy analysis (fuzzing detection)
   - Hamming distance (masquerade detection)
   - Inter-arrival time anomaly detection

3. **ML-Based (Stage 3)**: Optional
   - LSTM Autoencoder for anomaly detection
   - Random Forest classification
   - ONNX Runtime for efficient inference

### Attack Types
- **Injection**: High-frequency message injection
- **DoS**: Bus flooding with priority ID
- **Fuzzing**: Random IDs and payloads
- **Replay**: Record and replay traffic
- **Diagnostic**: UDS service exploitation
- **Masquerade**: ECU impersonation with drift

### ECU Simulation
- 46 unique CAN message types
- Three vehicle domains (Chassis, Powertrain, Body)
- Realistic timing with configurable jitter

## Quick Start

### Prerequisites
- Linux with SocketCAN support
- Docker and Docker Compose
- Python 3.11+

### Setup

1. **Create virtual CAN interfaces:**
```bash
bash setup_vcan.sh
```

2. **Build Docker images:**
```bash
docker-compose -f docker-compose.yml build
```

3. **Start the testbed:**
```bash
docker-compose -f docker-compose.yml up -d
```

4. **Run an attack:**
```bash
# Injection attack
docker exec can-attack-generator python attack_runner.py --attack injection --duration 10

# All attacks
docker exec can-attack-generator python attack_runner.py --attack all --duration 5
```

5. **Monitor the IPS:**
```bash
docker logs -f can-ips-gateway
```

### Using the Makefile

```bash
make setup           # Create vcan interfaces
make build           # Build Docker images
make run             # Start all services
make attack-injection # Run injection attack
make attack-all      # Run all attacks
make logs            # View IPS logs
make clean           # Stop and clean up
```

## Project Structure

```
can-ips/
├── common/                    # Shared utilities
│   ├── can_id_sheet.py        # CAN frame definitions
│   ├── config.py              # Centralized configuration
│   └── can_logger.py          # Logging utilities
│
├── ecu_simulator/             # ECU traffic generator
│   ├── ecu_coordinator.py     # Multi-process orchestrator
│   └── ecu_process.py         # Individual ECU simulation
│
├── attack_generator/          # Attack implementations
│   ├── attack_runner.py       # CLI for launching attacks
│   └── attacks/
│       ├── injection_attack.py
│       ├── dos_attack.py
│       ├── fuzzing_attack.py
│       ├── replay_attack.py
│       ├── diagnostic_attack.py
│       └── masquerade_attack.py
│
├── ips_gateway/               # Intrusion Prevention System
│   ├── gateway.py             # Main gateway process
│   ├── detectors/
│   │   ├── rule_based.py      # Stage 1: signature detection
│   │   ├── statistical.py     # Stage 2: behavioral detection
│   │   └── ml_detector.py     # Stage 3: ML-based detection
│   └── models/
│       ├── train_lstm_ae.py   # LSTM autoencoder training
│       └── train_random_forest.py
│
├── data_collector/            # Traffic logging
│   ├── collector.py           # CAN traffic to CSV
│   └── metrics_exporter.py    # Resource usage tracking
│
├── traditional_ids/           # Snort/Suricata/Zeek configs
│
├── analysis/                  # Experiment analysis
│   └── scripts/
│       ├── run_experiment.py
│       └── statistical_tests.py
│
├── setup_vcan.sh              # Virtual CAN setup script
├── docker-compose.yml     # Docker orchestration
└── Makefile               # Build automation
```

## Configuration

Edit `common/config.py` to customize:

```python
@dataclass
class CANConfig:
    unsafe_interface: str = "vcan0"
    safe_interface: str = "vcan1"
    max_rate_per_id_hz: float = 200.0
    entropy_threshold: float = 2.8
    # ... more options
```

## Running Experiments

### Single Attack Test
```bash
python analysis/scripts/run_experiment.py --attack injection --trials 5
```

### Full Experiment Suite
```bash
python analysis/scripts/run_experiment.py --attack all --trials 30
```

### Generate Analysis Report
```bash
python analysis/scripts/statistical_tests.py --logs-dir logs/trials
```

## ML Model Training

### Collect Normal Traffic
```bash
docker exec can-data-collector python collector.py --output /app/logs/normal.csv --duration 300
```

### Train LSTM Autoencoder
```bash
python ips_gateway/models/train_lstm_ae.py --input logs/normal.csv --output models/trained/lstm_ae.onnx
```

### Train Random Forest (requires attack samples)
```bash
python ips_gateway/models/train_random_forest.py --normal logs/normal.csv --attack logs/attack.csv
```

## Modes of Operation

### IPS Mode (Default)
Blocks malicious frames, only forwards clean traffic:
```bash
python ips_gateway/gateway.py --mode ips
```

### IDS Mode
Alert only, forwards all traffic:
```bash
python ips_gateway/gateway.py --mode ids
```

## API

### Attack Runner
```bash
python attack_runner.py --attack <type> --duration <secs> --interface <iface>
# Types: injection, dos, fuzzing, replay, diagnostic, masquerade, all
```

### IPS Gateway
```bash
python gateway.py --mode <ips|ids> --unsafe-interface <iface> --safe-interface <iface>
```

### Data Collector
```bash
python collector.py --interfaces <iface1> <iface2> --output <path.csv> --duration <secs>
```

  - 0b934aa — log_parser.py: extracts frame counts + ML anomaly rate from gateway logs                                                                  
  - c78e147 — latency_analyzer.py: computes vcan0→vcan1 forwarding latency, throughput, forward rate                                                    
  - 236c976 — benchmark.py: orchestrates 4 Docker scenarios (no_gateway, ids_no_ml, ips_no_ml, ips_ml)                                                  
  - 02e2f09 — benchmark_report.py: renders markdown comparison table from results                                                                       
  - 416795c — Makefile: adds benchmark, benchmark-quick, benchmark-report, benchmark-test targets                                                       
                                                                                                                                                        
  To run the benchmark (requires testbed running):                                                                                                      
  make setup && make build                                                                                                                              
  docker start can-ecu-simulator   # or: make run                                                                                                       
  make benchmark                   # ~10 min, all 4 scenarios                                                                                           
  make benchmark-report            # prints comparison table 

# ca sa mearga benchmurk
  sudo chown -R vlad:vlad /home/vlad/Documents/Automotive/01_Work/CAN_injection/logs/  
   make benchmark-report
Generating report for logs/benchmark/20260501_204836/ ...
Report saved to logs/benchmark/20260501_204836/report.md
# CAN IPS Benchmark Report

**Run:** `20260501_204836`  
**Collection duration per scenario:** 60s

| Metric                     | No Gateway | IDS (no ML) | IPS (no ML) | IPS + ML |
| -------------------------- | ---------- | ----------- | ----------- | -------- |
| Throughput vcan0 (fps)     | 1776.1     | 1775.9      | 1776.0      | 1747.9   |
| Throughput vcan1 (fps)     | 1687.2     | 1687.1      | 3462.9      | 3321.0   |
| Forward rate (%)           | 95.0       | 95.0        | 195.0       | 190.0    |
| Frames matched for latency | 97695      | 97643       | 103271      | 102499   |
| Latency mean (ms)          | 1.434      | 1.569       | 1.064       | 1.579    |
| Latency median (ms)        | 1.012      | 1.194       | 0.837       | 1.317    |
| Latency p95 (ms)           | 3.626      | 3.726       | 2.633       | 3.705    |
| Latency p99 (ms)           | 5.271      | 5.389       | 3.590       | 4.950    |
| Latency std (ms)           | 1.184      | 1.185       | 0.771       | 1.122    |
| Gateway frames received    | 0          | 124334      | 124326      | 122721   |
| Gateway frames blocked     | 0          | 0           | 0           | 6116     |
| CPU mean (%)               | N/A        | 21.4        | 26.7        | 40.1     |
| CPU max (%)                | N/A        | 22.3        | 29.1        | 45.4     |
| Memory mean (MB)           | N/A        | 37.9        | 37.9        | 42.9     |
| Memory max (MB)            | N/A        | 38.4        | 38.5        | 44.0     |
| ML anomaly alerts          | 0          | 0           | 0           | 6595     |
| ML false positive rate (%) | 0.000      | 0.000       | 0.000       | 5.374    |

## Notes
- **Latency** = forwarding delay vcan0→vcan1; frames matched by (arb_id, payload).
- **Forward rate** = vcan1 frames / vcan0 frames.
- **ML false positive rate** = ML_ANOMALY alerts / total frames received (normal traffic only).
- **N/A** = metric not applicable for this scenario. 
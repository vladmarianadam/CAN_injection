# CAN IPS Testbed - Step-by-Step Instructions

Complete guide to set up, run, test, and monitor the CAN bus Intrusion Prevention System.

---

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Host System Setup](#2-host-system-setup)
3. [Build the Docker Images](#3-build-the-docker-images)
4. [Start the Testbed](#4-start-the-testbed)
5. [Verify Everything is Running](#5-verify-everything-is-running)
6. [Monitor the IPS Gateway](#6-monitor-the-ips-gateway)
7. [Launch Attacks](#7-launch-attacks)
8. [Monitor CAN Bus Traffic](#8-monitor-can-bus-traffic)
9. [Collect and Export Data](#9-collect-and-export-data)
10. [Run Benchmarks](#10-run-benchmarks)
11. [Train ML Models (Optional)](#11-train-ml-models-optional)
12. [Run in IDS Mode (Alert-Only)](#12-run-in-ids-mode-alert-only)
13. [Run Without Docker (Local)](#13-run-without-docker-local)
14. [Stop and Clean Up](#14-stop-and-clean-up)
15. [Troubleshooting](#15-troubleshooting)

---

## 1. Prerequisites

Before starting, make sure your system has the following installed.

### Required Software

| Tool | Purpose | Install Command |
|------|---------|-----------------|
| Linux kernel with SocketCAN | Virtual CAN interfaces | Built into most Linux kernels |
| Docker | Container runtime | `sudo apt install docker.io` |
| Docker Compose | Container orchestration | `sudo apt install docker-compose` |
| can-utils | CAN debugging tools | `sudo apt install can-utils` |
| Python 3.11+ | Local scripts (optional) | `sudo apt install python3 python3-pip` |

### Verify prerequisites

```bash
# Check Docker
docker --version
docker-compose --version

# Check can-utils
cansend --help 2>&1 | head -1

# Check kernel module availability
modprobe --dry-run vcan && echo "vcan module available"
```

> **Note:** All CAN operations require a Linux host. If you are on Windows/macOS, use a Linux VM or WSL2 with a custom kernel that has SocketCAN support.

---

## 2. Host System Setup

The IPS uses a two-segment architecture: `vcan0` (unsafe side) and `vcan1` (safe side). The IPS gateway sits between them, inspecting every frame before forwarding.

```
  Attacker --> [vcan0] --> IPS Gateway --> [vcan1] --> Protected ECUs
```

### Create the virtual CAN interfaces

```bash
# Option A: Use the setup script
bash setup_vcan.sh

# Option B: Use the Makefile
make setup
```

### What the script does

1. Loads the `vcan` kernel module (`sudo modprobe vcan`)
2. Creates `vcan0` - the **unsafe** side where attackers and ECU traffic originate
3. Creates `vcan1` - the **safe** side where only inspected traffic is forwarded
4. Brings both interfaces up

### Verify the interfaces exist

```bash
ip link show vcan0
ip link show vcan1
```

Both should show `state UNKNOWN` (normal for virtual interfaces) and `UP`.

### Quick sanity test (no gateway yet)

```bash
# Terminal 1: listen on safe side
candump vcan1 
# Terminal 2: send on unsafe side
cansend vcan0 123#AABBCCDD
```

**Expected:** Nothing appears on `vcan1` because no gateway is running yet. The two interfaces are independent. Kill the background candump with `kill %1`.

---

## 3. Build the Docker Images

This builds four container images: ECU Simulator, Attack Generator, IPS Gateway, and Data Collector.

```bash
# Option A: Makefile
make build

# Option B: Direct docker-compose
docker-compose build
```

### What gets built

| Image | Dockerfile | Purpose |
|-------|-----------|---------|
| `can-ips/ecu-simulator` | `ecu_simulator/Dockerfile` | Sends realistic CAN traffic for 3 vehicle segments |
| `can-ips/attack-generator` | `attack_generator/Dockerfile` | Contains 6 attack types, waits idle for commands |
| `can-ips/ips-gateway` | `ips_gateway/Dockerfile` | The core IPS: reads vcan0, inspects, forwards to vcan1 |
| `can-ips/data-collector` | `data_collector/Dockerfile` | Logs all CAN traffic from both interfaces to CSV |

### Verify images were built

```bash
docker images | grep can-ips
```

You should see all four images listed.

---

## 4. Start the Testbed

This starts all four containers in the background.

```bash
# Option A: Makefile
make run

# Option B: Direct docker-compose
docker-compose up -d
```

### What happens on startup

1. **ips-gateway** starts first - begins listening on `vcan0` and forwarding clean traffic to `vcan1`
2. **ecu-simulator** starts - generates traffic from Chassis, PowerTrain, and Body ECUs on `vcan0`
3. **attack-generator** starts - remains idle, waiting for attack commands
4. **data-collector** starts - logs all CAN traffic from both interfaces to CSV

### Startup order

The ECU simulator depends on the IPS gateway, so Docker starts the gateway first. This ensures no traffic is lost.

---

## 5. Verify Everything is Running

### Check container status

```bash
# Option A: Makefile
make stats

# Option B: Direct docker command
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Image}}"
```

**Expected output:** All four containers should show status `Up`:

```
NAMES                STATUS          IMAGE
can-ecu-simulator    Up X seconds    can-ips/ecu-simulator:latest
can-attack-generator Up X seconds    can-ips/attack-generator:latest
can-ips-gateway      Up X seconds    can-ips/ips-gateway:latest
can-data-collector   Up X seconds    can-ips/data-collector:latest
```

### Check individual container logs

```bash
# IPS Gateway (should show "Starting IPS Gateway in IPS mode")
docker logs can-ips-gateway 2>&1 | head -20

# ECU Simulator (should show ECU processes starting)
docker logs can-ecu-simulator 2>&1 | head -20

# Data Collector (should show "Started logging from vcan0/vcan1")
docker logs can-data-collector 2>&1 | head -10
```

### Verify CAN traffic is flowing

```bash
# Check unsafe side (vcan0) - should see lots of traffic from ECU simulator
candump vcan0 -n 5

# Check safe side (vcan1) - should see forwarded clean traffic
candump vcan1 -n 5
```

If `vcan1` shows traffic, the IPS gateway is working correctly - it is receiving frames on `vcan0`, inspecting them, and forwarding clean ones to `vcan1`.

---

## 6. Monitor the IPS Gateway

The IPS gateway logs every alert and block decision in real time.

### Live log streaming

```bash
# Option A: Makefile
make logs

# Option B: Direct docker command
docker logs -f can-ips-gateway
```

Press `Ctrl+C` to stop following.

### What to look for in the logs

| Log Entry | Meaning |
|-----------|---------|
| `Starting IPS Gateway in IPS mode` | Gateway started successfully |
| `Stats: recv=X fwd=Y blocked=Z` | Periodic statistics (every 10s) |
| `ALERT: UNKNOWN_ID: 0xNNN` | Unknown CAN ID detected |
| `ALERT: RATE_EXCEEDED: ID 0xNNN` | Frame rate too high for an ID |
| `ALERT: MALICIOUS_PAYLOAD: ID 0xNNN` | Known bad payload signature matched |
| `ALERT: DIAGNOSTIC_BLOCKED: ID 0xNNN` | UDS diagnostic frame blocked |
| `BLOCKED: ID=0xNNN` | Frame was dropped (not forwarded to vcan1) |

### Check resource usage

```bash
# Live resource monitoring for all containers
make stats
# or
docker stats can-ecu-simulator can-attack-generator can-ips-gateway can-data-collector
```

This shows CPU, memory, network I/O per container. Press `Ctrl+C` to exit.

---

## 7. Launch Attacks

The attack generator container sits idle by default. You trigger attacks using `docker exec`.

### Available attack types

| Attack | Command | What it does |
|--------|---------|-------------|
| **Injection** | `make attack-injection` | Injects ID 0x2A4 at 50 Hz with payload `DEADBEEF` |
| **DoS** | `make attack-dos` | Floods bus with ID 0x000 at 3000 Hz |
| **Fuzzing** | `make attack-fuzzing` | Sends random IDs and random payloads at 500 Hz |
| **Replay** | `make attack-replay` | Records 5s of traffic, then replays it rapidly |
| **Diagnostic** | `make attack-diagnostic` | Sends UDS reset/security requests to 0x7DF |
| **Masquerade** | `make attack-masquerade` | Learns ID 0x43 pattern, then spoofs with drift |
| **All** | `make attack-all` | Runs all 6 attacks sequentially (5s each) |

### Run individual attacks

```bash
# Injection attack (5 seconds)
make attack-injection

# DoS flood attack (5 seconds)
make attack-dos

# Fuzzing attack (5 seconds)
make attack-fuzzing

# Replay attack (5 seconds)
make attack-replay

# UDS diagnostic attack (5 seconds)
make attack-diagnostic

# Masquerade / ECU impersonation attack (5 seconds)
make attack-masquerade
```

### Run all attacks sequentially

```bash
make attack-all
```

### Custom attack parameters (without Makefile)

```bash
# Injection with custom target ID, duration, and rate
docker exec can-attack-generator python attack_runner.py \
    --attack injection \
    --duration 10 \
    --interface vcan0 \
    --target-id 0x58 \
    --rate 100

# Masquerade with custom target and drift rate
docker exec can-attack-generator python attack_runner.py \
    --attack masquerade \
    --duration 15 \
    --target-id 0x1A \
    --rate 0.05

# Run all attacks with custom duration
docker exec can-attack-generator python attack_runner.py \
    --attack all \
    --duration 10 \
    --interface vcan0
```

### What to expect during an attack

While an attack is running, switch to the IPS gateway logs:

```bash
docker logs -f can-ips-gateway
```

You should see `ALERT` and `BLOCKED` messages appearing. For example, during an injection attack:

```
ALERT: MALICIOUS_PAYLOAD: ID 0x2A4 pattern=deadbeef | ID=0x2A4 Data=deadbeef00000000
BLOCKED: ID=0x2A4 Data=deadbeef00000000
```

Attack results are saved as JSON to `./logs/`:

```bash
ls -la logs/*.json
cat logs/injection_*.json
```

---

## 8. Monitor CAN Bus Traffic

### Watch the unsafe side (vcan0)

All ECU traffic and attacks appear here:

```bash
# Makefile shortcut
make candump-unsafe

# Or directly
candump vcan0
```

### Watch the safe side (vcan1)

Only clean (non-blocked) traffic appears here:

```bash
# Makefile shortcut
make candump

# Or directly
candump vcan1
```

### Compare both sides during an attack

Open three terminals:

```bash
# Terminal 1: Watch safe side
candump vcan1

# Terminal 2: Watch unsafe side
candump vcan0

# Terminal 3: Launch attack
make attack-injection
```

**What you should see:**
- `vcan0` shows both legitimate ECU traffic AND attack frames (ID 0x2A4 with DEADBEEF)
- `vcan1` shows only legitimate traffic - the attack frames are blocked by the IPS

### Count frames per ID

```bash
# Count frames on vcan0 for 5 seconds
candump vcan0 -T 5000 | awk -F'[# ]' '{print $3}' | sort | uniq -c | sort -rn

# Count frames on vcan1 for 5 seconds
candump vcan1 -T 5000 | awk -F'[# ]' '{print $3}' | sort | uniq -c | sort -rn
```

---

## 9. Collect and Export Data

The data collector automatically logs all traffic to CSV while it runs.

### Check collected data

```bash
# See what logs exist
ls -lh logs/

# Preview the CSV
head -20 logs/can_traffic.csv
```

### CSV format

```
timestamp,interface,arbitration_id,data_hex,dlc,hw_timestamp
1707300000.123456,vcan0,0x043,0043a5a60000,8,1707300000.123456
1707300000.234567,vcan1,0x043,0043a5a60000,8,1707300000.234567
```

### Count total logged frames

```bash
wc -l logs/can_traffic.csv
```

### Export resource metrics (optional)

If you want CPU/memory data during experiments:

```bash
docker exec can-data-collector python metrics_exporter.py \
    --processes python gateway collector \
    --output /app/logs/metrics.csv \
    --duration 60
```

---

## 10. Run Benchmarks

Systematically compares latency, throughput, CPU/memory, and ML false-positive rate across four gateway configurations.

### Scenarios

| Scenario | Gateway mode | Description |
|----------|-------------|-------------|
| `no_gateway` | none | Baseline — raw ECU traffic, no inspection |
| `ids_no_ml` | IDS, no ML | Alert-only, rule+stat detection |
| `ips_no_ml` | IPS, no ML | Block attacks, rule+stat detection |
| `ips_ml` | IPS + ML | Block attacks, full 3-stage detection |

### Run

```bash
# Prerequisites: testbed built and ECU simulator running
make setup && make build
docker start can-ecu-simulator

# Fix log ownership if you previously ran sudo make train
sudo chown -R $USER:$USER logs/

# Full benchmark (~10 min, 60s per scenario)
make benchmark

# Quick benchmark (~5 min, 30s per scenario)
make benchmark-quick

# Single scenario
python3 analysis/scripts/benchmark.py --scenario ids_no_ml --duration 30
```

### View results

```bash
# Generate and print comparison table from latest run
make benchmark-report
```

Results are saved to `logs/benchmark/<run_id>/` with per-scenario traffic CSVs, gateway logs, resource samples (`resources.json`), computed metrics (`results.json`), and a final `report.md`.

### Run unit tests for analysis scripts

```bash
make benchmark-test
```

---

## 11. Train ML Models (Optional)

The IPS starts with rule-based and statistical detection. ML detection (Stage 3) requires a trained LSTM Autoencoder model.

### Train with one command

```bash
sudo make train
```

This runs two steps automatically:
1. **`make generate-data`** — generates 120s of synthetic normal CAN traffic to `logs/normal_traffic.csv` (no hardware needed)
2. **`make train-model`** — trains the LSTM Autoencoder inside a Docker container and exports the model to `ips_gateway/models/trained/lstm_ae.onnx`

Training takes a few minutes on CPU. The model file is mounted into the gateway container at startup.

### After training

Restart the gateway to activate ML detection:

```bash
make stop && make run
```

The gateway will automatically load the ONNX model on startup and enable Stage 3 detection.

### Fix log ownership after sudo

`sudo make train` writes to `logs/` as root. If subsequent commands fail with permission errors:

```bash
sudo chown -R $USER:$USER logs/
```

---

## 12. Run in IDS Mode (Alert-Only)

IDS mode detects and logs threats but does **not** block any traffic. All frames are forwarded to `vcan1`.

### Start in IDS mode

```bash
# Option A: Makefile
make run-ids

# Option B: Override the command
docker-compose run -d ips-gateway \
    python gateway.py --mode ids --unsafe-interface vcan0
```

### Use case

IDS mode is useful for:
- Measuring detection accuracy without affecting traffic flow
- Comparing false positive rates between IPS and IDS modes
- Running alongside traditional IDS tools (Snort/Suricata/Zeek) for comparison

---

## 13. Run Without Docker (Local)

For development and debugging, you can run components directly on the host.

### Install Python dependencies

```bash
pip install python-can numpy pandas
```

### Terminal 1: Start the IPS Gateway

```bash
cd ips_gateway
python gateway.py --mode ips --unsafe-interface vcan0 --safe-interface vcan1 --no-ml
```

### Terminal 2: Start the ECU Simulator

```bash
cd ecu_simulator
python ecu_coordinator.py --interface vcan0 --duration 120
```

### Terminal 3: Launch an Attack

```bash
cd attack_generator
python attack_runner.py --attack injection --duration 5 --interface vcan0
```

### Terminal 4: Monitor safe side

```bash
candump vcan1
```

---

## 14. Stop and Clean Up

### Stop all containers (keep images)

```bash
# Option A: Makefile
make stop

# Option B: docker-compose
docker-compose stop
```

### Stop and remove containers + images

```bash
# Option A: Makefile (also clears log files)
make clean

# Option B: docker-compose only
docker-compose down --rmi local
```

### Remove virtual CAN interfaces

```bash
sudo ip link del vcan0
sudo ip link del vcan1
```

### Clean up log files manually

```bash
rm -rf logs/*.csv logs/*.json logs/*.log logs/benchmark/
```

---

## 15. Troubleshooting

### Problem: `vcan0` or `vcan1` not found

```bash
# Re-run the setup script
bash setup_vcan.sh

# Or manually
sudo modprobe vcan
sudo ip link add dev vcan0 type vcan
sudo ip link set up vcan0
sudo ip link add dev vcan1 type vcan
sudo ip link set up vcan1
```

### Problem: Docker build fails

```bash
# Check if Dockerfiles reference correct paths
docker-compose build --no-cache

# Check individual service
docker-compose build ips-gateway
```

### Problem: Container exits immediately

```bash
# Check the logs for errors
docker logs can-ips-gateway
docker logs can-ecu-simulator

# Common cause: vcan interfaces not created before starting containers
# Solution: run `make setup` first, then `make run`
```

### Problem: No traffic on vcan1

1. Check the gateway is running: `docker ps | grep ips-gateway`
2. Check the gateway logs: `docker logs can-ips-gateway`
3. Check vcan0 has traffic: `candump vcan0 -n 3`
4. If vcan0 has traffic but vcan1 does not, the gateway may be blocking everything (check whitelist in `common/config.py`)

### Problem: Attack frames are not being blocked

1. Verify you are in IPS mode (not IDS): check `docker logs can-ips-gateway | head -5`
2. Check if the attack ID is in the whitelist (whitelisted IDs are forwarded)
3. Check if the statistical detector is still in learning phase (first 10 seconds)

### Problem: "python-can not installed" error

```bash
# Inside a container
docker exec can-ips-gateway pip install python-can

# On the host (for local runs)
pip install python-can
```

---

## Quick Reference - Common Command Sequences

### Full startup (from scratch)

```bash
bash setup_vcan.sh      # 1. Create CAN interfaces
make build               # 2. Build Docker images
make run                 # 3. Start all containers
make logs                # 4. Watch IPS logs (Ctrl+C to stop)
```

### Run a quick test

```bash
make run                 # Start testbed
make attack-injection    # Launch injection attack
make logs                # Check IPS detected and blocked it
```

### Full experiment cycle

```bash
make setup               # Create interfaces
make build               # Build images
make run                 # Start testbed
sleep 15                 # Wait for learning phase
make attack-all          # Run all 6 attacks
make logs                # Review detections
make stop                # Stop containers
```

### Daily development workflow

```bash
make setup               # Once per boot
make build               # After code changes
make run                 # Start
# ... test, modify, repeat ...
make stop                # End of session
```

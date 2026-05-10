# CAN IPS Testbed Makefile
#
# Usage:
#   make setup    - Create virtual CAN interfaces
#   make build    - Build all Docker images
#   make run      - Start the testbed
#   make attack   - Run a quick injection attack
#   make clean    - Stop and remove containers

.PHONY: setup build run stop clean attack-injection attack-dos attack-fuzzing attack-all logs help \
        generate-data build-trainer train-model train capture-data train-synthetic \
        benchmark benchmark-quick benchmark-report benchmark-test \
        benchmark-metrics benchmark-plots benchmark-full

# Default target
help:
	@echo "CAN IPS Testbed - Available targets:"
	@echo "  setup           - Create vcan0 and vcan1 interfaces"
	@echo "  build           - Build all Docker images"
	@echo "  run             - Start all services"
	@echo "  run-ids         - Start in IDS mode (alert only)"
	@echo "  stop            - Stop all services"
	@echo "  clean           - Stop and remove containers/images"
	@echo ""
	@echo "Attack targets:"
	@echo "  attack-injection - Run injection attack (5s)"
	@echo "  attack-dos       - Run DoS attack (5s)"
	@echo "  attack-fuzzing   - Run fuzzing attack (5s)"
	@echo "  attack-all       - Run all attacks sequentially"
	@echo ""
	@echo "Utility targets:"
	@echo "  logs            - View IPS gateway logs"
	@echo "  stats           - Show container stats"
	@echo "  candump         - Monitor vcan1 (safe side)"
	@echo ""
	@echo "Benchmark targets:"
	@echo "  benchmark       - Run all 4 scenarios (~10 min, requires running testbed)"
	@echo "  benchmark-quick - Same but 30s per scenario (~5 min)"
	@echo "  benchmark-report - Print comparison table from latest run"
	@echo "  benchmark-test  - Run unit tests for analysis scripts"

# Host setup
setup:
	@echo "Setting up virtual CAN interfaces..."
	@bash setup_vcan.sh

# Build Docker images
build:
	docker-compose build

# Run services
run:
	@echo "Starting CAN IPS Testbed..."
	docker-compose up -d

run-ids:
	@echo "Starting in IDS mode (alert only)..."
	docker-compose run -d ips-gateway \
		python gateway.py --mode ids --unsafe-interface vcan0

# Stop services
stop:
	docker-compose stop

# Clean up
clean:
	docker-compose down --rmi local
	rm -rf logs/*.csv logs/*.json logs/*.log

# Attack targets
attack-injection:
	@echo "Running injection attack..."
	docker exec can-attack-generator python attack_runner.py \
		--attack injection --duration 5 --interface vcan0

attack-dos:
	@echo "Running DoS attack..."
	docker exec can-attack-generator python attack_runner.py \
		--attack dos --duration 5 --interface vcan0

attack-fuzzing:
	@echo "Running fuzzing attack..."
	docker exec can-attack-generator python attack_runner.py \
		--attack fuzzing --duration 5 --interface vcan0

attack-replay:
	@echo "Running replay attack..."
	docker exec can-attack-generator python attack_runner.py \
		--attack replay --duration 5 --interface vcan0

attack-diagnostic:
	@echo "Running diagnostic attack..."
	docker exec can-attack-generator python attack_runner.py \
		--attack diagnostic --duration 5 --interface vcan0

attack-masquerade:
	@echo "Running masquerade attack..."
	docker exec can-attack-generator python attack_runner.py \
		--attack masquerade --duration 5 --interface vcan0

attack-all:
	@echo "Running all attacks sequentially..."
	docker exec can-attack-generator python attack_runner.py \
		--attack all --duration 5 --interface vcan0

# Utility targets
logs:
	docker logs -f can-ips-gateway

stats:
	docker stats can-ecu-simulator can-attack-generator can-ips-gateway can-data-collector

candump:
	@echo "Monitoring vcan1 (safe side)..."
	candump vcan1

candump-unsafe:
	@echo "Monitoring vcan0 (unsafe side)..."
	candump vcan0

# ML model training
generate-data:
	@echo "Generating synthetic normal CAN traffic for training..."
	venv/bin/python3 analysis/scripts/generate_training_data.py \
		--duration 120 \
		--output logs/normal_traffic.csv

capture-data:
	@echo "Capturing live CAN traffic from vcan0 (5 minutes)..."
	@echo "Make sure the testbed is running: make run"
	venv/bin/python3 analysis/scripts/capture_normal_traffic.py \
		--interface vcan0 \
		--duration 300 \
		--output logs/normal_traffic.csv

build-trainer:
	@echo "Building trainer image..."
	docker build -t can-ips/trainer -f ips_gateway/models/Dockerfile.train ips_gateway/

train-model: build-trainer
	@echo "Training LSTM Autoencoder..."
	docker run --rm \
		-v "$(CURDIR)/logs:/logs" \
		-v "$(CURDIR)/ips_gateway:/app" \
		-v "$(CURDIR)/common:/app/common" \
		can-ips/trainer \
		--input /logs/normal_traffic.csv \
		--output /app/models/trained/lstm_ae.onnx \
		--epochs 50 --window 20
	@echo "Model saved to ips_gateway/models/trained/lstm_ae.onnx"

# Real-traffic training (default)
train: capture-data train-model
	@echo "Training complete. Restart ips-gateway to activate ML detection:"
	@echo "  make stop && make run"

# Synthetic-data training (fast dev/CI fallback)
train-synthetic: generate-data train-model
	@echo "Synthetic training complete (use 'make train' for real-traffic)."

# Benchmarking
benchmark:
	@echo "Running CAN IPS benchmark (4 scenarios, ~10 min)..."
	@echo "Prerequisites: make setup && make build && make run"
	@echo "  ECU simulator + attack-generator containers must be up."
	venv/bin/python3 analysis/scripts/benchmark.py --duration 60 --with-attacks

benchmark-quick:
	@echo "Quick benchmark (30s per scenario, ~5 min)..."
	@echo "Note: 30s may be too short for all 6 attacks; use 'make benchmark' for full run."
	venv/bin/python3 analysis/scripts/benchmark.py --duration 30 --with-attacks

benchmark-report:
	@LATEST=$$(ls -td logs/benchmark/*/  2>/dev/null | head -1); \
	if [ -z "$$LATEST" ]; then \
		echo "No benchmark results found. Run: make benchmark"; exit 1; \
	fi; \
	echo "Generating report for $$LATEST ..."; \
	venv/bin/python3 analysis/scripts/benchmark_report.py "$$LATEST" \
		--output "$${LATEST}report.md" && cat "$${LATEST}report.md"

benchmark-test:
	pytest tests/test_log_parser.py tests/test_latency_analyzer.py \
		tests/test_benchmark_report.py -v

benchmark-metrics:
	@LATEST=$$(ls -td logs/benchmark/*/  2>/dev/null | head -1); \
	if [ -z "$$LATEST" ]; then echo "No benchmark runs found"; exit 1; fi; \
	venv/bin/python3 analysis/scripts/detection_metrics.py \
		--gateway-log "$$LATEST/ips_ml/gateway.log" \
		--attacks-dir "$$LATEST/ips_ml/attacks" \
		--output "$$LATEST/detection_metrics.json"

benchmark-plots:
	@LATEST=$$(ls -td logs/benchmark/*/  2>/dev/null | head -1); \
	if [ -z "$$LATEST" ]; then echo "No benchmark runs found"; exit 1; fi; \
	venv/bin/python3 analysis/scripts/plot_results.py "$$LATEST"

benchmark-full: benchmark benchmark-metrics benchmark-plots benchmark-report
	@echo "Full benchmark + metrics + plots + report complete."

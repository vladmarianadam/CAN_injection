#!/usr/bin/env bash
# tests/smoke_train.sh — capture 30s, train 5 epochs, verify artifacts.
set -euo pipefail

cd "$(dirname "$0")/.."

echo "[smoke_train] capture 30s..."
python3 analysis/scripts/capture_normal_traffic.py \
    --interface vcan0 --duration 30 \
    --output logs/smoke_normal.csv

echo "[smoke_train] train 5 epochs..."
docker run --rm \
    -v "$(pwd)/logs:/logs" \
    -v "$(pwd)/ips_gateway:/app" \
    -v "$(pwd)/common:/app/common" \
    can-ips/trainer \
    --input /logs/smoke_normal.csv \
    --output /app/models/trained/lstm_ae_smoke.onnx \
    --epochs 5 --window 20

test -f ips_gateway/models/trained/lstm_ae_smoke.onnx
test -f ips_gateway/models/trained/lstm_ae_smoke_params.npz
echo "[smoke_train] OK"

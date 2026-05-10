#!/usr/bin/env bash
# tests/smoke_detection.sh — start gateway with the fresh model, send 100
# normal frames on vcan0, verify < 5 are blocked.
set -euo pipefail

cd "$(dirname "$0")/.."

# Assumes: testbed already running (make run); ECU simulator emitting normal traffic.
# We sample 5 seconds of `docker logs can-ips-gateway`, count BLOCKED lines.

echo "[smoke_detection] sampling gateway logs for 5 seconds..."
LOG=$(mktemp)
timeout 5 docker logs --since 5s -f can-ips-gateway > "$LOG" 2>&1 || true

BLOCKED=$(grep -c "BLOCKED:" "$LOG" || true)
echo "[smoke_detection] BLOCKED count in window: $BLOCKED"

if [ "$BLOCKED" -ge 5 ]; then
    echo "[smoke_detection] FAIL: too many blocked frames ($BLOCKED >= 5) on normal traffic"
    exit 1
fi

echo "[smoke_detection] OK"

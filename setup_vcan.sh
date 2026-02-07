#!/bin/bash
# setup_vcan.sh - Set up two-segment virtual CAN bus for IPS testing
# Run on host BEFORE docker-compose up

set -e

echo "[*] Loading kernel modules..."
sudo modprobe vcan
sudo modprobe can-gw 2>/dev/null || echo "    (can-gw not available, continuing without it)"

echo "[*] Creating two-segment virtual CAN bus..."

# Segment 1: "unsafe" side (attackers + raw ECU traffic)
if ! ip link show vcan0 &>/dev/null; then
    sudo ip link add dev vcan0 type vcan
    echo "    Created vcan0"
else
    echo "    vcan0 already exists"
fi
sudo ip link set up vcan0

# Segment 2: "safe" side (protected ECU receivers)
if ! ip link show vcan1 &>/dev/null; then
    sudo ip link add dev vcan1 type vcan
    echo "    Created vcan1"
else
    echo "    vcan1 already exists"
fi
sudo ip link set up vcan1

echo "[*] Verifying interfaces..."
ip link show vcan0 | grep -E "vcan0|state"
ip link show vcan1 | grep -E "vcan1|state"

echo ""
echo "[+] Done. Two-segment CAN bus ready."
echo "    vcan0 = unsafe side (attacker injects here)"
echo "    vcan1 = safe side (protected ECUs read here)"
echo "    IPS gateway bridges vcan0 -> vcan1 with inspection"
echo ""
echo "Test commands:"
echo "  Terminal 1: candump vcan1"
echo "  Terminal 2: cansend vcan0 123#AABBCCDD"
echo "  (Nothing should appear on vcan1 without the gateway running)"

#!/usr/bin/env bash
# Load the vcan kernel module and bring up a virtual SocketCAN interface.
# Idempotent: safe to run repeatedly.
#
# Usage: sudo ./simulator/setup_vcan.sh [interface]   (default: vcan0)
set -euo pipefail

IFACE="${1:-${CAN_CHANNEL:-vcan0}}"

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "error: SocketCAN requires Linux (detected $(uname -s))." >&2
    exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: must run as root (try: sudo $0 ${IFACE})" >&2
    exit 1
fi

for cmd in ip modprobe; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "error: '${cmd}' not found (install iproute2 / kmod)." >&2
        exit 1
    fi
done

# 1. Load the vcan module (no-op if already loaded or built into the kernel).
if [[ -d /sys/module/vcan ]]; then
    echo "vcan module already loaded."
else
    echo "Loading vcan module..."
    modprobe vcan
fi

# 2. Create the interface if it does not exist.
if ip link show dev "${IFACE}" >/dev/null 2>&1; then
    echo "Interface ${IFACE} already exists."
else
    echo "Creating ${IFACE}..."
    ip link add dev "${IFACE}" type vcan
fi

# 3. Bring it up (no-op if already up).
if ip link show dev "${IFACE}" | grep -q "state UP\|<.*UP.*>"; then
    echo "Interface ${IFACE} already up."
else
    echo "Bringing ${IFACE} up..."
    ip link set dev "${IFACE}" up
fi

ip -details link show dev "${IFACE}"
echo "OK: ${IFACE} is ready."

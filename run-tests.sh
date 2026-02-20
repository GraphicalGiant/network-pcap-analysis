#!/bin/bash
# run-tests.sh — Test execution entry point for network-pcap-analysis
# Run from project root inside the Docker container.

set -e

REPORT="/app/network_audit.json"

echo "==================================================================="
echo "Network Packet Capture Analysis — Test Runner"
echo "==================================================================="
echo ""

# Step 1: Check the report file exists
if [ ! -f "$REPORT" ]; then
    echo "[FAIL] $REPORT not found."
    echo "       The agent must create this file before tests can run."
    exit 1
fi
echo "[OK] $REPORT exists"

# Step 2: Validate JSON syntax
if ! jq empty "$REPORT" 2>/dev/null; then
    echo "[FAIL] $REPORT is not valid JSON."
    exit 1
fi
echo "[OK] JSON syntax is valid"
echo ""

# Step 3: Run pytest
echo "Running test suite..."
echo ""
python3 -m pytest tests/test_output.py -v --tb=short

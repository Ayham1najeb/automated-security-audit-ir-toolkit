#!/usr/bin/env bash
# Automated Network & System Security Audit Script
# Author: Ayham Najeb

set -euo pipefail

SUBNET="${1:-10.0.2.0/24}"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
REPORT_DIR="reports"
OUT_FILE="${REPORT_DIR}/audit_${TIMESTAMP}.txt"

mkdir -p "$REPORT_DIR"

echo "========================================" | tee "$OUT_FILE"
echo " Security Audit Report - $(date)" | tee -a "$OUT_FILE"
echo " Hostname: $(hostname)" | tee -a "$OUT_FILE"
echo " Target Subnet: ${SUBNET}" | tee -a "$OUT_FILE"
echo "========================================" | tee -a "$OUT_FILE"

echo -e "\n[1] Active Hosts & Open Ports (Nmap Scan)" | tee -a "$OUT_FILE"
if command -v nmap >/dev/null 2>&1; then
    nmap -sV -T4 --open "$SUBNET" | tee -a "$OUT_FILE"
else
    echo "ERROR: nmap is not installed. Run: sudo apt install nmap" | tee -a "$OUT_FILE"
    exit 1
fi

echo -e "\n[2] Local Listening Services (ss -tuln)" | tee -a "$OUT_FILE"
ss -tuln | tee -a "$OUT_FILE"

echo -e "\n[3] Users with Sudo Privileges" | tee -a "$OUT_FILE"
getent group sudo | tee -a "$OUT_FILE"

echo -e "\n[4] Pending Security Updates" | tee -a "$OUT_FILE"
if command -v apt >/dev/null 2>&1; then
    apt list --upgradable 2>/dev/null | head -n 25 | tee -a "$OUT_FILE"
fi

echo -e "\n[DONE] Audit report saved to: ${OUT_FILE}"

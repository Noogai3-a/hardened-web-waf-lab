#!/usr/bin/env bash
set -euo pipefail

# Run Lynis system audit and store baseline or hardened report cleanly.
# Usage:
#   sudo bash scripts/run-audit.sh --phase baseline --out reports/lynis-baseline.txt
#   sudo bash scripts/run-audit.sh --phase hardened --out reports/lynis-hardened.txt

PHASE="baseline"
OUT_FILE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --phase) PHASE="$2"; shift 2 ;;
        --out) OUT_FILE="$2"; shift 2 ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Please run with sudo or as root." >&2
    exit 1
fi

if [[ -z "$OUT_FILE" ]]; then
    OUT_FILE="reports/lynis-${PHASE}.txt"
fi

if ! command -v lynis >/dev/null 2>&1; then
    echo "[INFO] Installing lynis..."
    apt-get update -qq && apt-get install -y -qq lynis
fi

mkdir -p "$(dirname "$OUT_FILE")"

echo "[INFO] Running Lynis (${PHASE}) audit -> ${OUT_FILE}"
lynis audit system --no-colors --quick | tee "$OUT_FILE" >/dev/null

echo ""
echo "=== Lynis (${PHASE}) Summary ==="
grep -E "Hardening index|Tests performed|Warnings|Suggestions" "$OUT_FILE" || true
echo "Full report saved to: ${OUT_FILE}"

#!/usr/bin/env bash
set -euo pipefail

# Generate a self-signed ECDSA P-256 TLS certificate with SAN for web-edge-01
# and prepare permissions for the rootless owasp/modsecurity-crs:nginx container (UID 101).
# Usage:
#   bash scripts/generate-tls-cert.sh 10.81.68.20

EDGE_IP="${1:-10.81.68.20}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CERT_DIR="${REPO_ROOT}/docker/certs"
LOG_DIR="${REPO_ROOT}/docker/logs"

if ! command -v openssl >/dev/null 2>&1; then
    echo "[ERROR] openssl is required but not installed." >&2
    exit 1
fi

mkdir -p "$CERT_DIR" "$LOG_DIR"

TMP_CFG="$(mktemp)"
trap 'rm -f "$TMP_CFG"' EXIT

cat <<EOF > "$TMP_CFG"
[req]
default_bits       = 256
prompt             = no
default_md         = sha256
req_extensions     = req_ext
x509_extensions    = req_ext
distinguished_name = dn

[dn]
C  = VN
ST = HoChiMinh
L  = HoChiMinh
O  = MoMo-Talent-Security-Lab
OU = Web-Edge-WAF
CN = juice-edge.lab

[req_ext]
subjectAltName = @alt_names
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = juice-edge.lab
DNS.2 = localhost
IP.1  = ${EDGE_IP}
IP.2  = 127.0.0.1
EOF

echo "[1/3] Generating ECDSA P-256 private key and 365-day certificate (SAN IP=${EDGE_IP})..."
openssl ecparam -name prime256v1 -genkey -noout -out "${CERT_DIR}/server.key"
openssl req -new -x509 -sha256 -days 365 \
    -key "${CERT_DIR}/server.key" \
    -out "${CERT_DIR}/server.crt" \
    -config "$TMP_CFG"

echo "[2/3] Setting permissions for rootless nginx container (UID 101)..."
chmod 0644 "${CERT_DIR}/server.crt"
chmod 0640 "${CERT_DIR}/server.key"

if chown 101:101 "${CERT_DIR}/server.key" "${CERT_DIR}/server.crt" "$LOG_DIR" 2>/dev/null; then
    echo "Ownership set to 101:101 for certs and docker/logs."
else
    echo "[WARN] Could not chown to 101:101 (re-run with sudo if container hits permission denied):"
    echo "       sudo chown -R 101:101 ${CERT_DIR} ${LOG_DIR}"
    chmod 0644 "${CERT_DIR}/server.key" || true
fi

echo "[3/3] Certificate summary:"
openssl x509 -in "${CERT_DIR}/server.crt" -noout -subject -dates -ext subjectAltName

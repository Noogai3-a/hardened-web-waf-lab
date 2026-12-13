#!/usr/bin/env bash
set -euo pipefail

# Phase 1 safe bootstrap for Ubuntu 24.04 / 26.04.1 LTS (Bastion or Web-Edge)
# Usage:
#   sudo bash scripts/bootstrap-phase1.sh --role bastion --host-ip 10.81.23.1/32 --user secadmin
#   sudo bash scripts/bootstrap-phase1.sh --role edge --bastion-ip 10.81.68.10 --edge-subnet 10.81.68.0/24 --user secadmin

ROLE=""
HOST_IP=""
BASTION_IP=""
EDGE_SUBNET="10.81.68.0/24"
ADMIN_USER="${SUDO_USER:-secadmin}"

usage() {
    cat <<EOF
Usage: sudo $0 --role <bastion|edge> [OPTIONS]

Options:
  --role <bastion|edge>     Node role (required)
  --host-ip <CIDR|IP>       Windows host IP allowed to SSH into bastion (required for bastion)
  --bastion-ip <CIDR|IP>    Bastion internal IP allowed to SSH into edge (required for edge)
  --edge-subnet <CIDR>      VMnet2 subnet allowed for HTTP/HTTPS on edge (default: 10.81.68.0/24)
  --user <username>         Admin user whose authorized_keys will be verified (default: SUDO_USER or secadmin)
EOF
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --role) ROLE="$2"; shift 2 ;;
        --host-ip) HOST_IP="$2"; shift 2 ;;
        --bastion-ip) BASTION_IP="$2"; shift 2 ;;
        --edge-subnet) EDGE_SUBNET="$2"; shift 2 ;;
        --user) ADMIN_USER="$2"; shift 2 ;;
        -h|--help) usage ;;
        *) echo "Unknown option: $1"; usage ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Please run with sudo or as root." >&2
    exit 1
fi

if [[ "$ROLE" != "bastion" && "$ROLE" != "edge" ]]; then
    echo "[ERROR] --role must be 'bastion' or 'edge'." >&2
    usage
fi

if [[ "$ROLE" == "bastion" && -z "$HOST_IP" ]]; then
    echo "[ERROR] --host-ip is required when --role is 'bastion'." >&2
    usage
fi

if [[ "$ROLE" == "edge" && -z "$BASTION_IP" ]]; then
    echo "[ERROR] --bastion-ip is required when --role is 'edge'." >&2
    usage
fi

AUTH_KEYS="/home/${ADMIN_USER}/.ssh/authorized_keys"
if [[ ! -s "$AUTH_KEYS" ]]; then
    echo "[ABORT] ${AUTH_KEYS} does not exist or is empty." >&2
    echo "Copy your Ed25519 public key before locking down SSH/UFW to prevent lockout." >&2
    exit 1
fi

echo "[1/4] Installing ufw and fail2ban..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ufw fail2ban

echo "[2/4] Configuring UFW baseline policy for role '${ROLE}'..."
ufw default deny incoming
ufw default allow outgoing

if [[ "$ROLE" == "bastion" ]]; then
    ufw allow from "$HOST_IP" to any port 22 proto tcp comment "SSH from Windows Host"
else
    ufw allow from "$BASTION_IP" to any port 22 proto tcp comment "SSH only via Bastion"
    ufw allow from "$EDGE_SUBNET" to any port 80 proto tcp comment "HTTP to Nginx WAF"
    ufw allow from "$EDGE_SUBNET" to any port 443 proto tcp comment "HTTPS to Nginx WAF"
fi

ufw logging medium
ufw --force enable

echo "[3/4] Configuring Fail2Ban (systemd journald backend + ufw banaction)..."
mkdir -p /etc/fail2ban/jail.d
cat <<'EOF' > /etc/fail2ban/jail.d/sshd-hardening.local
[sshd]
enabled = true
port = ssh
backend = systemd
banaction = ufw
maxretry = 3
findtime = 10m
bantime = 1h
EOF

systemctl enable --now fail2ban
systemctl restart fail2ban

echo "[4/4] Bootstrap complete for '${ROLE}'. Current UFW status:"
ufw status verbose

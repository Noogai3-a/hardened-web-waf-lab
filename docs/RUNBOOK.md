# Deployment Runbook: Hardened Web Infrastructure & WAF Defense Lab

Target environment: **Windows Host + VMware Workstation Pro + 2× Ubuntu Server 26.04.1 LTS** (`bastion-01` and `web-edge-01`).

---

## Topology & IP Plan

| Node | VMware NIC 1 | VMware NIC 2 | Role |
| :--- | :--- | :--- | :--- |
| **Windows Host** | VMnet8 NAT (`10.81.23.1`) | VMnet2 Host-Only (`10.81.68.1`) | Admin SSH client + Attacker/WAF tester |
| **bastion-01 (VM1)** | VMnet8 NAT (`10.81.23.10/24`) | VMnet2 Host-Only (`10.81.68.10/24`) | SSH Jump Host + Ansible Control Node |
| **web-edge-01 (VM2)** | *(Temporarily NAT during `apt`/Docker pull, then disabled or Host-Only)* | VMnet2 Host-Only (`10.81.68.20/24`) | Hardened Edge WAF + Isolated Juice Shop |

> **Note on Ubuntu 26.04.1 Netplan:** Check your interface names with `ip -br link` (usually `ens33` and `ens34` on VMware) and set static IPs in `/etc/netplan/50-cloud-init.yaml`, then apply with `sudo netplan apply`.

---

## Phase 1: Infrastructure, Ed25519 SSH ProxyJump & UFW Baseline

### 1.1 Generate Ed25519 Key & Configure Windows SSH
Run on **Windows PowerShell**:

```powershell
ssh-keygen -t ed25519 -a 64 -f "$env:USERPROFILE\.ssh\momo_lab_ed25519" -C "momo-lab-2027"
Copy-Item f:\Momo\ssh\config.example "$env:USERPROFILE\.ssh\config"
# Edit $env:USERPROFILE\.ssh\config if your VM IPs or username differ
```

### 1.2 Deploy Public Key to Both VMs
Before running any firewall/SSH lockdown, copy `~/.ssh/momo_lab_ed25519.pub` into `/home/secadmin/.ssh/authorized_keys` on both `bastion-01` and `web-edge-01`:

```powershell
type "$env:USERPROFILE\.ssh\momo_lab_ed25519.pub" | ssh secadmin@10.81.23.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
```

Copy the same public key onto `web-edge-01` (from `bastion-01` or console before isolating VM2), then verify ProxyJump from Windows:

```powershell
ssh bastion-01
ssh web-edge-01
```

### 1.3 Copy Repository to `bastion-01` & Run Phase 1 Bootstrap
From **Windows PowerShell**:

```powershell
scp -r f:\Momo secadmin@bastion-01:~/hardened-web-waf-lab
```

On `bastion-01` (and via SSH on `web-edge-01`):

```bash
# On bastion-01:
cd ~/hardened-web-waf-lab
sudo bash scripts/bootstrap-phase1.sh --role bastion --host-ip 10.81.23.1/32 --user secadmin

# On web-edge-01 (via ssh web-edge-01):
sudo bash scripts/bootstrap-phase1.sh --role edge --bastion-ip 10.81.68.10 --edge-subnet 10.81.68.0/24 --user secadmin
```

### 1.4 Verify Phase 1 Negative Test
From **Windows PowerShell**, confirm direct SSH to `web-edge-01` is dropped by UFW while ProxyJump succeeds:

```powershell
ssh -o ConnectTimeout=5 secadmin@10.81.68.20   # MUST time out / fail
ssh web-edge-01 hostname                         # MUST return web-edge-01 via bastion-01
```

---

## Phase 2: Baseline Audit & Automated Ansible Hardening

### 2.1 Capture Baseline Lynis Audit (Before Hardening)
On `web-edge-01`:

```bash
sudo bash ~/hardened-web-waf-lab/scripts/run-audit.sh --phase baseline --out ~/lynis-baseline.txt
```

### 2.2 Install Ansible on `bastion-01` & Run Hardening Playbook
On `bastion-01`:

```bash
sudo apt-get update && sudo apt-get install -y ansible-core
cd ~/hardened-web-waf-lab/ansible

# Ensure host keys are known before running with host_key_checking=True
ssh -o StrictHostKeyChecking=accept-new secadmin@10.81.68.20 true

# 1. Dry-run check mode
ansible-playbook hardening.yml --check --diff --ask-become-pass

# 2. Apply hardening
ansible-playbook hardening.yml --ask-become-pass

# 3. Verify Idempotency (must show changed=0)
ansible-playbook hardening.yml --ask-become-pass
```

### 2.3 Capture Hardened Lynis Audit (After Hardening)
On `web-edge-01`:

```bash
sudo bash ~/hardened-web-waf-lab/scripts/run-audit.sh --phase hardened --out ~/lynis-hardened.txt
```

Copy both `~/lynis-baseline.txt` and `~/lynis-hardened.txt` back to `f:\Momo\reports\` via `scp` (`scp web-edge-01:~/lynis-*.txt f:\Momo\reports\`).

---

## Phase 3: Docker Isolation, TLS 1.2/1.3, ModSecurity WAF & Trivy

### 3.1 Install Docker Engine & Trivy on `web-edge-01`
*(Ensure `web-edge-01` temporarily has internet access to install Docker + pull images, then isolate VMnet2 only if desired.)*

```bash
# Docker Engine (official Ubuntu repository)
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update && sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo usermod -aG docker secadmin

# Install Trivy (Aquasecurity official repo)
sudo apt-get install -y wget apt-transport-https
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
sudo chmod a+r /usr/share/keyrings/trivy.gpg
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update && sudo apt-get install -y trivy
```

### 3.2 Generate TLS Certificates & Start Stack in `DetectionOnly` First
On `web-edge-01`:

```bash
cd ~/hardened-web-waf-lab
bash scripts/generate-tls-cert.sh 10.81.68.20
cp docker/.env.example docker/.env
sed -i 's/MODSEC_RULE_ENGINE=On/MODSEC_RULE_ENGINE=DetectionOnly/' docker/.env
sed -i 's/EDGE_BIND_IP=0.0.0.0/EDGE_BIND_IP=10.81.68.20/' docker/.env

docker compose -f docker/docker-compose.yml up -d
```

Send a test SQLi request from Windows (`curl.exe -sk "https://10.81.68.20/rest/products/search?q=' OR 1=1--"`) -> in `DetectionOnly`, it returns `200` while logging the CRS rule hits to `docker/logs/modsec_audit.log`.

### 3.3 Enable Blocking Mode (`On`) & Run Full Verification Suite
On `web-edge-01`:

```bash
sed -i 's/MODSEC_RULE_ENGINE=DetectionOnly/MODSEC_RULE_ENGINE=On/' docker/.env
docker compose -f docker/docker-compose.yml up -d --force-recreate waf-edge
```

From **Windows PowerShell**:

```powershell
powershell -ExecutionPolicy Bypass -File f:\Momo\scripts\test-waf.ps1 -TargetHost 10.81.68.20
```

Verify container isolation on `web-edge-01`:

```bash
# Must show ZERO host port mappings for juice-shop
docker ps --format "table {{.Names}}\t{{.Ports}}"
# Must fail (app_internal has internal: true)
docker exec juice-shop wget -qO- --timeout=3 https://example.com || echo "Egress blocked as expected"
```

### 3.4 Scope B.1: False Positive Tuning Exercise
1. Observe the output of `FP Candidate (apple -- organic)` in `test-waf.ps1` (`403` before tuning).
2. Inspect `docker/logs/modsec_audit.log` on `web-edge-01` to confirm Rule `942440` triggered on `ARGS:q`.
3. Uncomment rule `100100` in `nginx-waf/modsecurity-custom.conf` and restart `waf-edge`:
   ```bash
   docker compose -f docker/docker-compose.yml restart waf-edge
   ```
4. Re-run `test-waf.ps1` -> `apple -- organic` now returns `200 OK` while `' OR 1=1--` remains `403 Forbidden`.

### 3.5 Scope A.4 & B.2: Trivy Scanning & Python Triage
On `web-edge-01`:

```bash
mkdir -p ~/hardened-web-waf-lab/reports
trivy image --format json -o ~/hardened-web-waf-lab/reports/trivy-report.json bkimminich/juice-shop:latest
trivy image --severity CRITICAL,HIGH --format table bkimminich/juice-shop:latest
sudo trivy fs --format json --scanners vuln -o ~/hardened-web-waf-lab/reports/trivy-fs-report.json /

python3 ~/hardened-web-waf-lab/scripts/triage_trivy.py \
  --input ~/hardened-web-waf-lab/reports/trivy-report.json \
  --severities CRITICAL HIGH \
  --md-out ~/hardened-web-waf-lab/reports/trivy-triage.md \
  --csv-out ~/hardened-web-waf-lab/reports/trivy-triage.csv
```

Copy `reports/lynis-*.txt`, `reports/trivy-*`, and a sanitized excerpt from `docker/logs/modsec_audit.log` (`reports/sample-waf-block.log`) back to `f:\Momo\reports\`.

---

## Phase 4: GitHub Push & CV Preparation

1. Run unit tests locally on Windows before committing:
   ```powershell
   python -m unittest discover -s f:\Momo\tests -v
   ```
2. Verify `git status` shows no `.key`, `.crt`, or `.env` files tracked.
3. Update `README.md` Verification Matrix with real Lynis scores and Trivy counts, commit, and push to GitHub.

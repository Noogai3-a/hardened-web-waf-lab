# Automated Hardened Web Infrastructure & WAF Defense Lab

[![Ansible Hardening](https://img.shields.io/badge/IaC-Ansible%20CIS%20Hardening-EE0000?logo=ansible)](ansible/hardening.yml)
[![WAF](https://img.shields.io/badge/WAF-ModSecurity%20v3%20%2B%20OWASP%20CRS%20v4-00599C)](nginx-waf/default.conf)
[![Python](https://img.shields.io/badge/Automation-Python%203%20CVE%20Triage-3776AB?logo=python)](scripts/triage_trivy.py)
[![Target OS](https://img.shields.io/badge/OS-Ubuntu%2026.04.1%20LTS-E95420?logo=ubuntu)](docs/RUNBOOK.md)

A **Defense-in-Depth** security engineering lab simulating a segmented production web environment on VMware Workstation Pro (`bastion-01` + `web-edge-01`), combining **automated CIS-aligned Linux hardening**, **Nginx TLS 1.2/1.3 + ModSecurity v3 WAF**, **network-isolated Docker workloads (OWASP Juice Shop)**, and **automated Trivy CVE triage**.

---

## Architecture & Trust Zones

![Architecture Diagram](diagrams/architecture.png)

### Defense-in-Depth Control Layers

| Layer | Security Controls Implemented | Key Files |
| :--- | :--- | :--- |
| **1. Access & Perimeter** | SSH Ed25519 key-only auth, mandatory `ProxyJump` via `bastion-01`, role-based `UFW` default-deny policies, `Fail2Ban` (`backend = systemd`, `banaction = ufw`) | [ssh/config.example](ssh/config.example), [scripts/bootstrap-phase1.sh](scripts/bootstrap-phase1.sh) |
| **2. Host OS Hardening** | Idempotent Ansible playbook (`00-hardening.conf` SSH precedence, `sysctl` network/kernel protections, `auditd` watch rules, `UMASK 027`, disabled legacy filesystems/protocols, `unattended-upgrades`) | [ansible/hardening.yml](ansible/hardening.yml), [ansible/inventory.ini](ansible/inventory.ini) |
| **3. Edge TLS & WAF** | `owasp/modsecurity-crs:nginx` (rootless `8080`/`8443`), HTTP->HTTPS `301` redirect, TLS 1.2/1.3 ECDSA P-256, security headers (HSTS, CSP, `X-Frame-Options`), rate limiting (`20r/s`), `DetectionOnly` -> `On` enforcement, surgical URI/parameter False Positive tuning | [nginx-waf/default.conf](nginx-waf/default.conf), [nginx-waf/modsecurity-custom.conf](nginx-waf/modsecurity-custom.conf) |
| **4. Container Isolation** | OWASP Juice Shop attached **only** to `app_internal` (`internal: true` — no host ports, no internet egress), `cap_drop: [ALL]`, `no-new-privileges: true`, RAM/PID limits | [docker/docker-compose.yml](docker/docker-compose.yml) |
| **5. Vulnerability Triage** | Trivy container & host filesystem scanning + Python CLI (`triage_trivy.py`) deduplicating CVEs, extracting CVSS v3, assigning SLA buckets (`P0`–`P3`), and exporting Markdown/CSV with CI `--fail-on` gating | [scripts/triage_trivy.py](scripts/triage_trivy.py), [tests/test_triage_trivy.py](tests/test_triage_trivy.py) |

---

## Verification Matrix

> All controls below were executed and verified end-to-end on **2× Ubuntu Server 26.04.1 LTS** VMware VMs (`bastion-01` & `web-edge-01`), with raw reports and screenshots archived in [reports/](reports/README.md).

| Check | Expected Result | Verified Outcome | Evidence Location |
| :--- | :--- | :--- | :--- |
| Direct SSH to `web-edge-01` from Host | Dropped by UFW (`Connection timed out`) | **PASS (`Connection timed out`)** | [phase1-ssh-proxyjump.png](reports/screenshots/phase1-ssh-proxyjump.png) |
| SSH to `web-edge-01` via `ProxyJump` | Succeeds with Ed25519 key only | **PASS (`ssh web-edge-01` -> `web-edge-01`)** | [ssh/config.example](ssh/config.example), [phase1-ssh-proxyjump.png](reports/screenshots/phase1-ssh-proxyjump.png) |
| Ansible Playbook Idempotency | 2nd run reports `changed=0` | **PASS (`changed=0`, `failed=0` on both nodes)** | [ansible/hardening.yml](ansible/hardening.yml), [phase2-ansible-idempotent.png](reports/screenshots/phase2-ansible-idempotent.png) |
| Lynis Hardening Index (Before -> After) | Measurable improvement on `web-edge-01` | **PASS (`65 → 78`, Suggestions `46 → 25`, -45.7%)** | [lynis-baseline.txt](reports/lynis-baseline.txt), [lynis-hardened.txt](reports/lynis-hardened.txt) |
| Container Network Isolation | `juice-shop` unexposed & no internet egress | **PASS (`Internal=true`, `CapDrop=[ALL]`, `EAI_AGAIN`)** | [docker/docker-compose.yml](docker/docker-compose.yml), [phase3-docker-isolation.png](reports/screenshots/phase3-docker-isolation.png) |
| WAF & TLS Enforcement (PL2, CRS 4.31.0) | HTTP->HTTPS `301`, headers, SQLi/XSS/LFI/RCE/`sqlmap` -> `403` | **PASS (All mandatory checks `403` + 4/4 headers)** | [sample-waf-block.log](reports/sample-waf-block.log), [phase3-waf-blocking-before-tuning.png](reports/screenshots/phase3-waf-blocking-before-tuning.png) |
| Scope B.1 False Positive Tuning | Benign `apple -- organic` `403 → 200`; SQLi stays `403` | **PASS (`id:100100` scoped to `ARGS:q`)** | [nginx-waf/modsecurity-custom.conf](nginx-waf/modsecurity-custom.conf), [phase3-waf-fp-tuned.png](reports/screenshots/phase3-waf-fp-tuned.png) |
| Trivy Scan & Python CVE Triage | Deduplicated SLA queue (`P0`–`P3`) + unit tests | **PASS (`59` CRITICAL/HIGH: `8 P0`, `50 P1`, `1 P2` + `6/6` unit tests)** | [trivy-triage.md](reports/trivy-triage.md), [trivy-triage.csv](reports/trivy-triage.csv), [tests/test_triage_trivy.py](tests/test_triage_trivy.py) |

---

## Verified Lab Evidence

<details>
<summary><strong>Click to view lab verification screenshots & audit reports (Phases 1–3)</strong></summary>

1. **Phase 1 — Bastion `ProxyJump` & Direct SSH Blocked (`Connection timed out`):**  
   ![Phase 1 SSH ProxyJump](reports/screenshots/phase1-ssh-proxyjump.png)
2. **Phase 2 — Ansible CIS Hardening Idempotency (`changed=0`, `failed=0`):**  
   ![Phase 2 Ansible Idempotent](reports/screenshots/phase2-ansible-idempotent.png)
3. **Phase 2 — Lynis Hardening Index Improvement (`65 → 78`, Suggestions `46 → 25`):**  
   - Baseline: ![Phase 2 Lynis Baseline](reports/screenshots/phase2-lynis-baseline.png)
   - Hardened: ![Phase 2 Lynis Hardened](reports/screenshots/phase2-lynis-hardened.png)
4. **Phase 3 — Container Isolation (`Internal=true`, `CapDrop=[ALL]`, Egress Blocked):**  
   ![Phase 3 Docker Isolation](reports/screenshots/phase3-docker-isolation.png)
5. **Phase 3 — ModSecurity WAF (PL2) Before vs After Surgical False Positive Tuning (`id:100100`):**  
   - Before tuning (`apple -- organic` -> `403` False Positive): ![Phase 3 WAF Before Tuning](reports/screenshots/phase3-waf-blocking-before-tuning.png)
   - After tuning (`apple -- organic` -> `200`, SQLi `' OR 1=1--` -> `403`): ![Phase 3 WAF After Tuning](reports/screenshots/phase3-waf-fp-tuned.png)

</details>

---

## Repository Structure

```text
hardened-web-waf-lab/
├── README.md                        # Project overview, controls, and verification matrix
├── Plan.md                          # Original 9-day implementation plan
├── .gitignore                       # Excludes keys, TLS certs, runtime logs, .env
├── ansible/
│   ├── ansible.cfg                  # Modern Ansible YAML output & pipelining settings
│   ├── inventory.ini                # Bastion (local) & web-edge-01 (VMnet2) hosts
│   └── hardening.yml                # Idempotent CIS-aligned Ubuntu hardening playbook
├── diagrams/
│   ├── generate_diagram.ps1         # Script to regenerate architecture.png
│   └── architecture.png             # Network trust zones & traffic flow diagram
├── docker/
│   ├── .env.example                 # WAF mode, paranoia level & bind IP template
│   └── docker-compose.yml           # Rootless ModSecurity Nginx + isolated Juice Shop
├── docs/
│   ├── RUNBOOK.md                   # Step-by-step deployment guide (Phases 1-4)
│   └── INTERVIEW_QA.md              # Technical Assessment & design defense Q&A
├── nginx-waf/
│   ├── default.conf                 # TLS 1.2/1.3 termination, headers, rate limit & proxy
│   └── modsecurity-custom.conf      # Pre-CRS anomaly scoring & surgical FP exclusion
├── reports/
│   └── README.md                    # Commands & checklist for real VM audit/scan reports
├── scripts/
│   ├── bootstrap-phase1.sh          # Safe Phase 1 UFW + Fail2Ban + key check script
│   ├── generate-tls-cert.sh         # ECDSA P-256 SAN cert generator + UID 101 perms
│   ├── run-audit.sh                 # Lynis baseline/hardened audit wrapper
│   ├── test-waf.sh                  # Linux/WSL WAF & security header test suite
│   ├── test-waf.ps1                 # Windows Host WAF & security header test suite
│   └── triage_trivy.py              # Python Trivy JSON -> SLA Markdown/CSV triage CLI
├── ssh/
│   └── config.example               # OpenSSH Ed25519 + ProxyJump client template
└── tests/
    ├── sample_trivy_report.json     # Multi-target Trivy JSON fixture for unit tests
    └── test_triage_trivy.py         # Unit tests for CVE parsing, dedup, SLA & CI gating
```

---

## Quick Start (Local Validation & VM Deployment)

1. **Run Python CVE Triage Unit Tests (Windows Host):**
   ```powershell
   python -m unittest discover -s tests -v
   ```
2. **Deploy & Verify on Your 2 Ubuntu 26.04.1 VMs:**
   Follow [docs/RUNBOOK.md](docs/RUNBOOK.md) sequentially from Phase 1 to Phase 4.
3. **Prepare for Technical Interviews:**
   Review [docs/INTERVIEW_QA.md](docs/INTERVIEW_QA.md) to explain OpenSSH precedence, Docker `iptables`/UFW bypass mitigation, OWASP CRS anomaly scoring, and compensating controls for unfixable CVEs.

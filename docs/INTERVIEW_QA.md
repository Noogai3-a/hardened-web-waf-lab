# Technical Assessment & Interview Defense Q&A (MoMo Talent 2027)

Use this guide to explain **why** every control in `hardened-web-waf-lab` was designed the way it was—not just what commands were run.

---

### 1. Why did you place SSH rules in `/etc/ssh/sshd_config.d/00-hardening.conf` instead of editing `/etc/ssh/sshd_config` or `99-hardening.conf`?
OpenSSH evaluates configuration directives using **first-match-wins** semantics. On modern Ubuntu Server (24.04 / 26.04.1), `/etc/ssh/sshd_config` starts with `Include /etc/ssh/sshd_config.d/*.conf`, and `cloud-init` drops `50-cloud-init.conf` (which may enable `PasswordAuthentication yes`). Naming our file `00-hardening.conf` guarantees it is parsed **before** `50-cloud-init.conf`, and keeping it modular makes Ansible management clean and idempotent without risking package-upgrade merge conflicts on `/etc/ssh/sshd_config`. We also run `sshd -t` before restarting `ssh` to prevent syntax-error lockouts.

### 2. Why is `AllowTcpForwarding` `yes` on `bastion-01` and `no` on `web-edge-01`?
SSH `ProxyJump` (`-J bastion-01`) works by opening a `direct-tcpip` TCP forwarding channel through the Bastion to port 22 of `web-edge-01`—your private SSH key never leaves your local workstation. If `AllowTcpForwarding no` were set on the Bastion, `ProxyJump` would fail. On `web-edge-01`, we disable `AllowTcpForwarding`, `AllowAgentForwarding`, `X11Forwarding`, and `PermitTunnel` to minimize lateral-movement / pivoting surface if the edge node is ever compromised.

### 3. Why did you set `backend = systemd` in Fail2Ban?
Modern Ubuntu LTS releases (`24.04` / `26.04.1`) store SSH authentication logs in `systemd-journald` rather than `/var/log/auth.log` by default (unless `rsyslog` is explicitly installed). Without `backend = systemd`, Fail2Ban fails to start or silently misses SSH brute-force attempts. Pairing it with `banaction = ufw` integrates bans cleanly into our UFW rule chain.

### 4. Why does `ansible/hardening.yml` set `net.ipv4.ip_forward = 0` on Bastion, yet `1` on `web-edge-01`?
CIS Benchmarks recommend disabling IP forwarding (`net.ipv4.ip_forward = 0`) on standard hosts so they cannot act as unintended routers. However, `web-edge-01` runs Docker bridge networks (`edge_public` and `app_internal`), where the Linux kernel routes packets between the host/bridge and container namespaces. Setting `ip_forward = 0` on a Docker host breaks container networking. Ansible handles this cleanly per host group (`bastion` vs `web_edge`) while keeping strict anti-spoofing (`rp_filter=1`), `tcp_syncookies=1`, and ICMP redirect protections enabled on both nodes.

### 5. What is the Docker + UFW security nuance interviewers often ask about?
Docker inserts `DOCKER` and `DOCKER-USER` chains directly into `iptables`/`nftables` `FORWARD` and `PREROUTING` (DNAT), which bypasses UFW's standard `INPUT` rules for any container port published with `ports:`. We mitigate this in two ways:
1. `juice-shop` has **zero `ports:`** published and sits on `app_internal` (`internal: true`), so it is unreachable from the host network or internet.
2. `waf-edge` binds explicitly to `${EDGE_BIND_IP}` (`10.81.68.20`, the internal Host-Only interface) rather than exposing unnecessary interfaces, and runs rootless on unprivileged container ports `8080`/`8443`.

### 6. How does ModSecurity + OWASP CRS Anomaly Scoring work, and how did you handle False Positives without weakening security?
OWASP CRS v4 uses **Anomaly Scoring** (`ANOMALY_INBOUND=5` by default). Individual rules do not block immediately; instead, each matched rule adds points (Critical=+5, Error=+4, Warning=+3, Notice=+2) and the request is blocked with `403 Forbidden` at the end of inbound evaluation if the total reaches the threshold.
- First we deploy in `MODSEC_RULE_ENGINE=DetectionOnly` to observe baseline traffic and `modsec_audit.log` without breaking legitimate users.
- Then we switch to `MODSEC_RULE_ENGINE=On`.
- For False Positives (Scope B.1), instead of globally disabling a rule (`SecRuleRemoveById 942440`), we write a pre-CRS (`REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`) **URI- and parameter-scoped** exception (`ctl:ruleRemoveTargetById=942440;ARGS:q` only on `/rest/products/search`). That resolves the benign false positive while keeping SQLi detection active on all other parameters and endpoints.

### 7. What happens when Trivy finds a `CRITICAL` or `HIGH` CVE that has no upstream patch (`FixedVersion` is empty)?
In `scripts/triage_trivy.py`, unfixable `CRITICAL`/`HIGH` vulnerabilities are not discarded—they are classified into **`P2 (Mitigate/Accept)`** separately from **`P0 (24-48h)`** and **`P1 (7 days)`** patchable CVEs. In production security engineering (especially Fintech), an unfixable CVE requires **compensating controls**: virtual patching at the ModSecurity WAF layer, dropping all Linux capabilities (`cap_drop: [ALL]`), `no-new-privileges: true`, and isolating the container on an `internal: true` network so an attacker cannot pivot or exfiltrate data.

### 8. Why did you choose ECDSA P-256 and TLS 1.2/1.3 in Nginx?
TLS 1.0 and 1.1 are deprecated (RFC 8996) and vulnerable to legacy downgrade/padding attacks. Enforcing `TLSv1.2 TLSv1.3` with AEAD ciphers (`AES-GCM` and `ChaCha20-Poly1305`), disabling session tickets (`ssl_session_tickets off`) to preserve Forward Secrecy, and enabling HSTS + `X-Frame-Options: DENY` + `X-Content-Type-Options: nosniff` ensures strong transport security at the reverse-proxy boundary.

---

## Real-World Troubleshooting & Root-Cause Log (Phase 2)

Interviewers love hearing **what actually broke and how you diagnosed it**. Here are the real operational issues encountered and resolved during Phase 2:

| # | Symptom Observed | Root Cause | Resolution & Security Takeaway |
| :--- | :--- | :--- | :--- |
| **1** | `ssh web-edge-01@10.81.23.139` failed with `Connection timed out` on reconnect. | UFW on `web-edge-01` drops all direct port-22 traffic not originating from `bastion-01` (`10.81.68.10`). Direct `@IP` bypasses the `ProxyJump` alias in `~/.ssh/config`. | Connected via `ssh web-edge-01` (`ProxyJump bastion-01`). Proved perimeter isolation works even across reboot/NAT interfaces. |
| **2** | `lynis audit system --no-colors --quiet` hung silently, then produced only 3 `[WARNING]` lines and ANSI cursor sequences (`^[[2C`). | In Lynis, `--quiet` suppresses normal stdout while still pausing for interactive `Enter` prompts (unlike `--quick`), and `--no-colors` still emits terminal cursor positioning codes. | Switched [scripts/run-audit.sh](file:///f:/Momo/scripts/run-audit.sh) from `--quiet` to `--quick` for non-interactive CI-style execution, and stripped ANSI escapes (`sed -E 's/\x1b\[[0-9;]*[a-zA-Z]//g'`) for clean plain-text archiving. |
| **3** | `ansible-playbook` ignored `ansible.cfg` (`world writable directory`) and skipped all hosts (`no hosts matched`). | `scp -r` from Windows set overly permissive directory bits (`o+w`), triggering Ansible's built-in protection against untrusted `ansible.cfg` injection in world-writable directories. | Hardened repo permissions (`chmod -R go-w ~/hardened-web-waf-lab`) and provisioned a dedicated Ed25519 key on `bastion-01` rather than copying the Windows private key onto the Bastion. |
| **4** | Second Ansible run showed `web-edge-01: changed=0`, but `bastion-01: changed=2` (UFW rule + reload handler). | `ufw status verbose` strips `/32` from single-host rules (`10.81.23.1/32` prints as `10.81.23.1`), causing the string check in [ansible/hardening.yml](file:///f:/Momo/ansible/hardening.yml) to always miss and re-apply the rule. | Normalized `/32` in the Ansible guard via `regex_replace('/32$', '')`, achieving true idempotency (`changed=0`, `failed=0`) across both nodes. |

---

## Real-World Troubleshooting & Engineering Log (Phase 3)

| # | Symptom Observed | Root Cause | Resolution & Security Takeaway |
| :--- | :--- | :--- | :--- |
| **5** | `apt-get update` failed for Trivy with `NO_PUBKEY 35B8ACA44FD9CA9F` right after Phase 2 hardening. | CIS `UMASK 027` caused `sudo tee /usr/share/keyrings/trivy.gpg` to create the keyring as `0640 root:root`, preventing APT's unprivileged `_apt` sandbox user from reading it. | Added `sudo chmod a+r /usr/share/keyrings/trivy.gpg` in [docs/RUNBOOK.md](file:///f:/Momo/docs/RUNBOOK.md). Demonstrates privilege separation awareness between CIS defaults and OS package sandboxes. |
| **6** | `waf-edge` crash-looped on startup with `Failed to open /etc/modsecurity.d/include.conf`. | Newer `owasp/modsecurity-crs:nginx` (CRS v4.31.0) already loads `modsecurity_rules_file /etc/modsecurity.d/setup.conf;` at `http {}` via `/etc/nginx/conf.d/modsecurity.conf`. | Inspected image templates directly (`grep -rn modsecurity /etc/nginx/templates/`) and removed the legacy `modsecurity_rules_file` directive from [nginx-waf/default.conf](file:///f:/Momo/nginx-waf/default.conf). |
| **7** | Path traversal test (`/ftp/../../../../etc/passwd`) returned `200`, then `400` instead of `403`. | `curl` normalizes `../` client-side by default (`200` SPA fallback); with `--path-as-is`, Nginx's HTTP parser rejected above-root URI traversal (`400`) before ModSecurity ran. | Tested query-parameter traversal (`?q=../../../../etc/passwd` with `--path-as-is`) to properly verify ModSecurity CRS rules `930100`/`930110`/`930120` (`403`, anomaly score `38`). |
| **8** | `docker exec juice-shop wget/node` failed with `executable file not found in $PATH`. | `bkimminich/juice-shop` uses a hardened **Distroless** Node.js base image without a shell or `/usr/bin/node` in `$PATH`. | Verified egress isolation (`Egress blocked: EAI_AGAIN`) using `/nodejs/bin/node` directly and confirmed `Internal=true` + `CapDrop=[ALL]` via `docker inspect`. |
| **9** | Trivy flagged `59` `CRITICAL`/`HIGH` CVEs on Juice Shop, including 1 unfixable `CRITICAL` (`GHSA-5mrr-rgp6-x4gr` in `marsdb 0.6.11`). | `marsdb` is unmaintained upstream (`FixedVersion` is empty), so `triage_trivy.py` isolated it into `P2 (Mitigate/Accept)` alongside `8 P0` and `50 P1` patchable CVEs. | Documented defense-in-depth compensating controls: ModSecurity WAF inspection in front, `cap_drop: [ALL]`, `no-new-privileges: true`, and `app_internal` (`internal: true`) blocking reverse shells/exfiltration. |


# Evidence & Audit Reports Directory

This directory stores **real verification outputs** collected from your two Ubuntu 26.04.1 LTS VMs (`bastion-01` and `web-edge-01`). Do not commit fabricated logs or un-sanitized secrets.

## Expected Artifacts

| File | Phase | Source Command on VM |
| :--- | :--- | :--- |
| `lynis-baseline.txt` | Phase 2 (Before Hardening) | `sudo bash scripts/run-audit.sh --phase baseline --out reports/lynis-baseline.txt` |
| `lynis-hardened.txt` | Phase 2 (After Hardening) | `sudo bash scripts/run-audit.sh --phase hardened --out reports/lynis-hardened.txt` |
| `sample-waf-block.log` | Phase 3 (WAF Enforcement) | Extracted from `docker/logs/modsec_audit.log` after SQLi/XSS/Traversal tests |
| `trivy-report.json` | Phase 3 (Image & FS Scan) | `trivy image --format json -o reports/trivy-report.json bkimminich/juice-shop:latest` |
| `trivy-fs-report.json` | Phase 3 (Host FS Scan) | `sudo trivy fs --format json --scanners vuln -o reports/trivy-fs-report.json /` |
| `trivy-triage.md` | Scope B.2 (CVE Triage) | `python3 scripts/triage_trivy.py --input reports/trivy-report.json --md-out reports/trivy-triage.md --csv-out reports/trivy-triage.csv` |
| `trivy-triage.csv` | Scope B.2 (CVE Triage) | Generated alongside `trivy-triage.md` |

## Log Sanitization Checklist Before Pushing to GitHub

1. Check `sample-waf-block.log` and `lynis-*.txt` for any personal hostnames, public IPs, or SSH keys.
2. Keep only representative ModSecurity audit transactions (`---<id>-A--` through `---<id>-Z--`) showing SQLi (`942100`), XSS (`941100`), and Path Traversal (`930100`) blocks.
3. Update the **Verification Matrix** in the root `README.md` with your actual measured Lynis Hardening Index (Before -> After) and Trivy CVE counts.

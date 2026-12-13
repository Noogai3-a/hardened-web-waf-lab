# Trivy Vulnerability Triage Report

**Input file(s):** `trivy-report.json`  
**Total triaged findings:** 59 (`58` fixable, `1` unfixable)

## Severity & SLA Summary

| Bucket | Count |
| :--- | ---: |
| Severity: **CRITICAL** | 9 |
| Severity: **HIGH** | 50 |
| Priority: **P0 (24-48h)** | 8 |
| Priority: **P1 (7 days)** | 50 |
| Priority: **P2 (Mitigate/Accept)** | 1 |

## Prioritized Remediation Queue

| Priority | Severity | CVSS v3 | CVE | Package | Installed | Fixed Version | Target | Recommended Action |
| :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| P0 (24-48h) | CRITICAL | 9.8 | [CVE-2015-9235](https://avd.aquasec.com/nvd/cve-2015-9235) | `jsonwebtoken` | `0.1.0` | `4.2.2` | `Node.js` | Upgrade package to 4.2.2 immediately |
| P0 (24-48h) | CRITICAL | 9.8 | [CVE-2026-106446](https://avd.aquasec.com/nvd/cve-2026-106446) | `handlebars` | `4.7.9` | `4.7.10` | `Node.js` | Upgrade package to 4.7.10 immediately |
| P0 (24-48h) | CRITICAL | 9.1 | [CVE-2019-10744](https://avd.aquasec.com/nvd/cve-2019-10744) | `lodash` | `2.4.2` | `4.17.12` | `Node.js` | Upgrade package to 4.17.12 immediately |
| P0 (24-48h) | CRITICAL | 9.1 | [CVE-2023-46233](https://avd.aquasec.com/nvd/cve-2023-46233) | `crypto-js` | `3.3.0` | `4.2.0` | `Node.js` | Upgrade package to 4.2.0 immediately |
| P0 (24-48h) | CRITICAL | 9.1 | [CVE-2026-71851](https://avd.aquasec.com/nvd/cve-2026-71851) | `crypto-js` | `3.3.0` | `4.0.0` | `Node.js` | Upgrade package to 4.0.0 immediately |
| P0 (24-48h) | CRITICAL | 9.1 | [CVE-2026-90711](https://avd.aquasec.com/nvd/cve-2026-90711) | `proxy-addr` | `2.0.7` | `2.0.8` | `Node.js` | Upgrade package to 2.0.8 immediately |
| P0 (24-48h) | CRITICAL | 8.1 | [CVE-2026-106445](https://avd.aquasec.com/nvd/cve-2026-106445) | `handlebars` | `4.7.9` | `4.7.10` | `Node.js` | Upgrade package to 4.7.10 immediately |
| P0 (24-48h) | CRITICAL | 7.5 | [CVE-2026-59873](https://avd.aquasec.com/nvd/cve-2026-59873) | `tar` | `6.2.1` | `7.5.19` | `Node.js` | Upgrade package to 7.5.19 immediately |
| P1 (7 days) | HIGH | 9.1 | [CVE-2020-15084](https://avd.aquasec.com/nvd/cve-2020-15084) | `express-jwt` | `0.1.3` | `6.0.0` | `Node.js` | Patch package to 6.0.0 in next maintenance window |
| P1 (7 days) | HIGH | 9.1 | [CVE-2026-109383](https://avd.aquasec.com/nvd/cve-2026-109383) | `undici` | `5.29.0` | `6.29.1, 7.30.1, 8.12.2` | `Node.js` | Patch package to 6.29.1, 7.30.1, 8.12.2 in next maintenance window |
| P1 (7 days) | HIGH | 8.8 | [CVE-2026-23950](https://avd.aquasec.com/nvd/cve-2026-23950) | `tar` | `6.2.1` | `7.5.4` | `Node.js` | Patch package to 7.5.4 in next maintenance window |
| P1 (7 days) | HIGH | 8.7 | [CVE-2016-1000223](https://avd.aquasec.com/nvd/cve-2016-1000223) | `jws` | `0.2.6` | `>=3.0.0` | `Node.js` | Patch package to >=3.0.0 in next maintenance window |
| P1 (7 days) | HIGH | 8.6 | [CVE-2026-29786](https://avd.aquasec.com/nvd/cve-2026-29786) | `tar` | `6.2.1` | `7.5.10` | `Node.js` | Patch package to 7.5.10 in next maintenance window |
| P1 (7 days) | HIGH | 8.2 | [CVE-2026-140234](https://avd.aquasec.com/nvd/cve-2026-140234) | `tar` | `6.2.1` | `8.0.0` | `Node.js` | Patch package to 8.0.0 in next maintenance window |
| P1 (7 days) | HIGH | 8.2 | [CVE-2026-140239](https://avd.aquasec.com/nvd/cve-2026-140239) | `tar` | `6.2.1` | `8.0.0` | `Node.js` | Patch package to 8.0.0 in next maintenance window |
| P1 (7 days) | HIGH | 8.2 | [CVE-2026-23745](https://avd.aquasec.com/nvd/cve-2026-23745) | `tar` | `6.2.1` | `7.5.3` | `Node.js` | Patch package to 7.5.3 in next maintenance window |
| P1 (7 days) | HIGH | 8.2 | [CVE-2026-24842](https://avd.aquasec.com/nvd/cve-2026-24842) | `tar` | `6.2.1` | `7.5.7` | `Node.js` | Patch package to 7.5.7 in next maintenance window |
| P1 (7 days) | HIGH | 8.1 | [CVE-2022-23539](https://avd.aquasec.com/nvd/cve-2022-23539) | `jsonwebtoken` | `0.1.0` | `9.0.0` | `Node.js` | Patch package to 9.0.0 in next maintenance window |
| P1 (7 days) | HIGH | 7.8 | [CVE-2026-136270](https://avd.aquasec.com/nvd/cve-2026-136270) | `libc6` | `2.41-12+deb13u5` | `2.41-12+deb13u6` | `bkimminich/juice-shop:latest (debian 13.8)` | Patch package to 2.41-12+deb13u6 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2017-18214](https://avd.aquasec.com/nvd/cve-2017-18214) | `moment` | `2.0.0` | `2.19.3` | `Node.js` | Patch package to 2.19.3 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2022-24785](https://avd.aquasec.com/nvd/cve-2022-24785) | `moment` | `2.0.0` | `2.29.2` | `Node.js` | Patch package to 2.29.2 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2022-25887](https://avd.aquasec.com/nvd/cve-2022-25887) | `sanitize-html` | `1.4.2` | `2.7.1` | `Node.js` | Patch package to 2.7.1 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2025-65945](https://avd.aquasec.com/nvd/cve-2025-65945) | `jws` | `0.2.6` | `3.2.3, 4.0.1` | `Node.js` | Patch package to 3.2.3, 4.0.1 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-102276](https://avd.aquasec.com/nvd/cve-2026-102276) | `brace-expansion` | `1.1.18` | `5.0.10, 3.0.7, 2.1.5, 1.1.19` | `Node.js` | Patch package to 5.0.10, 3.0.7, 2.1.5, 1.1.19 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-102278](https://avd.aquasec.com/nvd/cve-2026-102278) | `brace-expansion` | `1.1.18` | `5.0.11, 3.0.8, 2.1.6, 1.1.20` | `Node.js` | Patch package to 5.0.11, 3.0.8, 2.1.6, 1.1.20 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-102990](https://avd.aquasec.com/nvd/cve-2026-102990) | `basic-ftp` | `5.3.1` | `6.2.1` | `Node.js` | Patch package to 6.2.1 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-111181](https://avd.aquasec.com/nvd/cve-2026-111181) | `body-parser` | `1.20.6` | `2.4.0, 1.20.9` | `Node.js` | Patch package to 2.4.0, 1.20.9 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-113872](https://avd.aquasec.com/nvd/cve-2026-113872) | `multer` | `2.4.0` | `2.5.0` | `Node.js` | Patch package to 2.5.0 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-12151](https://avd.aquasec.com/nvd/cve-2026-12151) | `undici` | `5.29.0` | `6.27.0, 7.28.0, 8.5.0` | `Node.js` | Patch package to 6.27.0, 7.28.0, 8.5.0 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-137200](https://avd.aquasec.com/nvd/cve-2026-137200) | `engine.io` | `6.6.11` | `6.6.12` | `Node.js` | Patch package to 6.6.12 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-140009](https://avd.aquasec.com/nvd/cve-2026-140009) | `ws` | `8.21.0` | `5.2.8, 6.2.7, 7.5.14, 8.23.0` | `Node.js` | Patch package to 5.2.8, 6.2.7, 7.5.14, 8.23.0 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-140229](https://avd.aquasec.com/nvd/cve-2026-140229) | `tar` | `6.2.1` | `8.0.0` | `Node.js` | Patch package to 8.0.0 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-140230](https://avd.aquasec.com/nvd/cve-2026-140230) | `tar` | `6.2.1` | `8.0.0` | `Node.js` | Patch package to 8.0.0 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-140240](https://avd.aquasec.com/nvd/cve-2026-140240) | `tar` | `6.2.1` | `8.0.2` | `Node.js` | Patch package to 8.0.2 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-144306](https://avd.aquasec.com/nvd/cve-2026-144306) | `engine.io` | `6.6.11` | `6.6.13` | `Node.js` | Patch package to 6.6.13 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-1526](https://avd.aquasec.com/nvd/cve-2026-1526) | `undici` | `5.29.0` | `6.24.0, 7.24.0` | `Node.js` | Patch package to 6.24.0, 7.24.0 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-19481](https://avd.aquasec.com/nvd/cve-2026-19481) | `@fastify/busboy` | `2.1.1` | `3.2.1` | `Node.js` | Patch package to 3.2.1 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-2229](https://avd.aquasec.com/nvd/cve-2026-2229) | `undici` | `5.29.0` | `6.24.0, 7.24.0` | `Node.js` | Patch package to 6.24.0, 7.24.0 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-59874](https://avd.aquasec.com/nvd/cve-2026-59874) | `tar` | `6.2.1` | `7.5.18` | `Node.js` | Patch package to 7.5.18 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-73566](https://avd.aquasec.com/nvd/cve-2026-73566) | `tar` | `6.2.1` | `7.5.21` | `Node.js` | Patch package to 7.5.21 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-84375](https://avd.aquasec.com/nvd/cve-2026-84375) | `js-yaml` | `3.15.0` | `4.3.2, 3.15.2` | `Node.js` | Patch package to 4.3.2, 3.15.2 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-87018](https://avd.aquasec.com/nvd/cve-2026-87018) | `undici` | `5.29.0` | `6.29.1, 7.30.1, 8.12.2` | `Node.js` | Patch package to 6.29.1, 7.30.1, 8.12.2 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [CVE-2026-87776](https://avd.aquasec.com/nvd/cve-2026-87776) | `compression` | `1.8.1` | `1.8.2` | `Node.js` | Patch package to 1.8.2 in next maintenance window |
| P1 (7 days) | HIGH | 7.5 | [GHSA-5p4m-2wfm-xmqj](https://github.com/advisories/GHSA-5p4m-2wfm-xmqj) | `js-yaml` | `3.15.0` | `4.3.1, 3.15.1` | `Node.js` | Patch package to 4.3.1, 3.15.1 in next maintenance window |
| P1 (7 days) | HIGH | 7.2 | [CVE-2021-23337](https://avd.aquasec.com/nvd/cve-2021-23337) | `lodash` | `2.4.2` | `4.17.21` | `Node.js` | Patch package to 4.17.21 in next maintenance window |
| P1 (7 days) | HIGH | 7.1 | [CVE-2026-26960](https://avd.aquasec.com/nvd/cve-2026-26960) | `tar` | `6.2.1` | `7.5.8` | `Node.js` | Patch package to 7.5.8 in next maintenance window |
| P1 (7 days) | HIGH | 6.2 | [CVE-2026-31802](https://avd.aquasec.com/nvd/cve-2026-31802) | `tar` | `6.2.1` | `7.5.11` | `Node.js` | Patch package to 7.5.11 in next maintenance window |
| P1 (7 days) | HIGH | 5.6 | [CVE-2018-16487](https://avd.aquasec.com/nvd/cve-2018-16487) | `lodash` | `2.4.2` | `>=4.17.11` | `Node.js` | Patch package to >=4.17.11 in next maintenance window |
| P1 (7 days) | HIGH | N/A | [CVE-2026-140118](https://avd.aquasec.com/nvd/cve-2026-140118) | `tar` | `6.2.1` | `8.0.0` | `Node.js` | Patch package to 8.0.0 in next maintenance window |
| P1 (7 days) | HIGH | N/A | [CVE-2026-140119](https://avd.aquasec.com/nvd/cve-2026-140119) | `tar` | `6.2.1` | `8.0.0` | `Node.js` | Patch package to 8.0.0 in next maintenance window |
| P1 (7 days) | HIGH | N/A | [CVE-2026-140231](https://avd.aquasec.com/nvd/cve-2026-140231) | `tar` | `6.2.1` | `8.0.0` | `Node.js` | Patch package to 8.0.0 in next maintenance window |
| P1 (7 days) | HIGH | N/A | [CVE-2026-140236](https://avd.aquasec.com/nvd/cve-2026-140236) | `tar` | `6.2.1` | `8.0.0` | `Node.js` | Patch package to 8.0.0 in next maintenance window |
| P1 (7 days) | HIGH | N/A | [CVE-2026-140238](https://avd.aquasec.com/nvd/cve-2026-140238) | `tar` | `6.2.1` | `8.0.0` | `Node.js` | Patch package to 8.0.0 in next maintenance window |
| P1 (7 days) | HIGH | N/A | [CVE-2026-140244](https://avd.aquasec.com/nvd/cve-2026-140244) | `tar` | `6.2.1` | `8.0.0` | `Node.js` | Patch package to 8.0.0 in next maintenance window |
| P1 (7 days) | HIGH | N/A | [CVE-2026-140246](https://avd.aquasec.com/nvd/cve-2026-140246) | `tar` | `6.2.1` | `8.0.0` | `Node.js` | Patch package to 8.0.0 in next maintenance window |
| P1 (7 days) | HIGH | N/A | [CVE-2026-140247](https://avd.aquasec.com/nvd/cve-2026-140247) | `tar` | `6.2.1` | `8.0.0` | `Node.js` | Patch package to 8.0.0 in next maintenance window |
| P1 (7 days) | HIGH | N/A | NSWG-ECO-17 | `jsonwebtoken` | `0.1.0` | `>=4.2.2` | `Node.js` | Patch package to >=4.2.2 in next maintenance window |
| P1 (7 days) | HIGH | N/A | [NSWG-ECO-428](https://hackerone.com/reports/321687) | `base64url` | `0.0.6` | `>=3.0.0` | `Node.js` | Patch package to >=3.0.0 in next maintenance window |
| P2 (Mitigate/Accept) | CRITICAL | N/A | [GHSA-5mrr-rgp6-x4gr](https://github.com/advisories/GHSA-5mrr-rgp6-x4gr) | `marsdb` | `0.6.11` | *None* | `Node.js` | No upstream fix; enforce WAF virtual patch / network isolation / monitor |

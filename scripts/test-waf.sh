#!/usr/bin/env bash
set -euo pipefail

# WAF & Edge Security Verification Suite (Linux / WSL)
# Usage:
#   bash scripts/test-waf.sh 10.81.68.20

TARGET_HOST="${1:-10.81.68.20}"
HTTP_URL="http://${TARGET_HOST}"
HTTPS_URL="https://${TARGET_HOST}"

FAILURES=0

check_status() {
    local name="$1"
    local expected="$2"
    local url="$3"
    shift 3
    local code
    code="$(curl --path-as-is -sk -o /dev/null -w "%{http_code}" "$@" "$url" || echo "000")"
    if [[ "$code" == "$expected" ]]; then
        printf "  [PASS] %-38s expected=%-3s got=%s\n" "$name" "$expected" "$code"
    else
        printf "  [FAIL] %-38s expected=%-3s got=%s\n" "$name" "$expected" "$code"
        FAILURES=$((FAILURES + 1))
    fi
}

echo "=== WAF & TLS Edge Verification against ${TARGET_HOST} ==="

# 1. HTTP -> HTTPS redirect
check_status "HTTP -> HTTPS Redirect" "301" "${HTTP_URL}/"

# 2. Benign Juice Shop search
check_status "Benign Search Request" "200" "${HTTPS_URL}/rest/products/search?q=apple"

# 3. Security Headers verification
echo "  [INFO] Checking TLS security headers..."
HEADERS="$(curl -skI "${HTTPS_URL}/")"
for hdr in "strict-transport-security" "x-content-type-options" "x-frame-options" "referrer-policy"; do
    if echo "$HEADERS" | grep -iq "^${hdr}:"; then
        printf "  [PASS] Header present: %s\n" "$hdr"
    else
        printf "  [FAIL] Missing header: %s\n" "$hdr"
        FAILURES=$((FAILURES + 1))
    fi
done

# 4-8. Attack payloads (must return 403 Forbidden when MODSEC_RULE_ENGINE=On)
check_status "SQL Injection (OR 1=1--)" "403" "${HTTPS_URL}/rest/products/search?q=%27%20OR%201%3D1--"
check_status "Reflected XSS (<script>)" "403" "${HTTPS_URL}/rest/products/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
check_status "Path Traversal (/etc/passwd)" "403" "${HTTPS_URL}/rest/products/search?q=../../../../etc/passwd"
check_status "OS Command Injection (;cat)" "403" "${HTTPS_URL}/rest/products/search?q=%3Bcat%20%2Fetc%2Fpasswd"
check_status "Scanner User-Agent (sqlmap)" "403" "${HTTPS_URL}/" -A "sqlmap/1.8"

# 9. Scope B.1 False Positive Tuning Candidate (informational before tuning, 200 after tuning)
FP_CODE="$(curl -sk -o /dev/null -w "%{http_code}" "${HTTPS_URL}/rest/products/search?q=apple%20--%20organic" || echo "000")"
printf "  [INFO] %-38s status=%s (403 before FP tuning, 200 after)\n" "FP Candidate (apple -- organic)" "$FP_CODE"

echo ""
if [[ $FAILURES -eq 0 ]]; then
    echo "All mandatory WAF/TLS checks PASSED."
    exit 0
else
    echo "${FAILURES} check(s) FAILED. If testing DetectionOnly mode, switch MODSEC_RULE_ENGINE=On." >&2
    exit 1
fi

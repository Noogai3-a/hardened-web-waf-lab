<#
.SYNOPSIS
    WAF & Edge TLS Verification Suite for Windows Host -> web-edge-01.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\test-waf.ps1 -TargetHost 10.81.68.20
#>
param(
    [string]$TargetHost = "10.81.68.20"
)

$ErrorActionPreference = "Stop"
$HttpUrl = "http://$TargetHost"
$HttpsUrl = "https://$TargetHost"
$Failures = 0

function Test-WafEndpoint {
    param(
        [string]$Name,
        [string]$ExpectedCode,
        [string]$Url,
        [string]$UserAgent = "MoMo-Security-Lab-Tester/1.0"
    )
    $code = & curl.exe --path-as-is -sk -o NUL -w "%{http_code}" -A $UserAgent $Url
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($code)) {
        $code = "000"
    }
    if ($code -eq $ExpectedCode) {
        Write-Host ("  [PASS] {0,-38} expected={1,-3} got={2}" -f $Name, $ExpectedCode, $code) -ForegroundColor Green
    }
    else {
        Write-Host ("  [FAIL] {0,-38} expected={1,-3} got={2}" -f $Name, $ExpectedCode, $code) -ForegroundColor Red
        $script:Failures++
    }
}

Write-Host "=== WAF & TLS Edge Verification against $TargetHost ===" -ForegroundColor Cyan

# 1. HTTP -> HTTPS redirect
Test-WafEndpoint -Name "HTTP -> HTTPS Redirect" -ExpectedCode "301" -Url "$HttpUrl/"

# 2. Benign Juice Shop search
Test-WafEndpoint -Name "Benign Search Request" -ExpectedCode "200" -Url "$HttpsUrl/rest/products/search?q=apple"

# 3. Security Headers check
Write-Host "  [INFO] Checking TLS security headers..." -ForegroundColor Gray
$headers = (& curl.exe -skI "$HttpsUrl/") -join "`n"
foreach ($hdr in @("strict-transport-security", "x-content-type-options", "x-frame-options", "referrer-policy")) {
    if ($headers -match "(?im)^$hdr\s*:") {
        Write-Host "  [PASS] Header present: $hdr" -ForegroundColor Green
    }
    else {
        Write-Host "  [FAIL] Missing header: $hdr" -ForegroundColor Red
        $Failures++
    }
}

# 4-8. Attack payloads (must return 403 Forbidden when MODSEC_RULE_ENGINE=On)
Test-WafEndpoint -Name "SQL Injection (OR 1=1--)" -ExpectedCode "403" -Url "$HttpsUrl/rest/products/search?q=%27%20OR%201%3D1--"
Test-WafEndpoint -Name "Reflected XSS (<script>)" -ExpectedCode "403" -Url "$HttpsUrl/rest/products/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
Test-WafEndpoint -Name "Path Traversal (/etc/passwd)" -ExpectedCode "403" -Url "$HttpsUrl/rest/products/search?q=../../../../etc/passwd"
Test-WafEndpoint -Name "OS Command Injection (;cat)" -ExpectedCode "403" -Url "$HttpsUrl/rest/products/search?q=%3Bcat%20%2Fetc%2Fpasswd"
Test-WafEndpoint -Name "Scanner User-Agent (sqlmap)" -ExpectedCode "403" -Url "$HttpsUrl/" -UserAgent "sqlmap/1.8"

# 9. Scope B.1 False Positive Tuning Candidate
$fpCode = & curl.exe -sk -o NUL -w "%{http_code}" "$HttpsUrl/rest/products/search?q=apple%20--%20organic"
Write-Host ("  [INFO] {0,-38} status={1} (403 before FP tuning, 200 after)" -f "FP Candidate (apple -- organic)", $fpCode) -ForegroundColor Yellow

Write-Host ""
if ($Failures -eq 0) {
    Write-Host "All mandatory WAF/TLS checks PASSED." -ForegroundColor Green
    exit 0
}
else {
    Write-Host "$Failures check(s) FAILED. If testing DetectionOnly mode, switch MODSEC_RULE_ENGINE=On." -ForegroundColor Red
    exit 1
}

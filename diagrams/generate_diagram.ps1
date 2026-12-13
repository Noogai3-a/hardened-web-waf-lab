<#
.SYNOPSIS
    Generates diagrams/architecture.png using .NET System.Drawing (no external dependencies).
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\diagrams\generate_diagram.ps1
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Drawing

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$OutPath = Join-Path $ScriptDir "architecture.png"

$Width = 1600
$Height = 960

$bmp = New-Object System.Drawing.Bitmap($Width, $Height)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit

function New-RoundedRectPath {
    param([float]$X, [float]$Y, [float]$W, [float]$H, [float]$R)
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $R * 2
    $path.AddArc($X, $Y, $d, $d, 180, 90)
    $path.AddArc($X + $W - $d, $Y, $d, $d, 270, 90)
    $path.AddArc($X + $W - $d, $Y + $H - $d, $d, $d, 0, 90)
    $path.AddArc($X, $Y + $H - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

function Draw-Card {
    param(
        [float]$X, [float]$Y, [float]$W, [float]$H,
        [string]$FillHex, [string]$BorderHex,
        [float]$BorderWidth = 2.0, [float]$Radius = 14,
        [bool]$Dashed = $false
    )
    $path = New-RoundedRectPath -X $X -Y $Y -W $W -H $H -R $Radius
    $fillBrush = New-Object System.Drawing.SolidBrush([System.Drawing.ColorTranslator]::FromHtml($FillHex))
    $pen = New-Object System.Drawing.Pen([System.Drawing.ColorTranslator]::FromHtml($BorderHex), $BorderWidth)
    if ($Dashed) { $pen.DashStyle = [System.Drawing.Drawing2D.DashStyle]::Dash }
    $g.FillPath($fillBrush, $path)
    $g.DrawPath($pen, $path)
    $fillBrush.Dispose()
    $pen.Dispose()
    $path.Dispose()
}

function Draw-Text {
    param(
        [string]$Text, [float]$X, [float]$Y, [float]$W, [float]$H,
        [float]$Size, [string]$HexColor,
        [System.Drawing.FontStyle]$Style = [System.Drawing.FontStyle]::Regular,
        [System.Drawing.StringAlignment]$HAlign = [System.Drawing.StringAlignment]::Near,
        [System.Drawing.StringAlignment]$VAlign = [System.Drawing.StringAlignment]::Near
    )
    $font = New-Object System.Drawing.Font("Segoe UI", $Size, $Style, [System.Drawing.GraphicsUnit]::Point)
    $brush = New-Object System.Drawing.SolidBrush([System.Drawing.ColorTranslator]::FromHtml($HexColor))
    $fmt = New-Object System.Drawing.StringFormat
    $fmt.Alignment = $HAlign
    $fmt.LineAlignment = $VAlign
    $rect = New-Object System.Drawing.RectangleF($X, $Y, $W, $H)
    $g.DrawString($Text, $font, $brush, $rect, $fmt)
    $font.Dispose()
    $brush.Dispose()
    $fmt.Dispose()
}

function Draw-Arrow {
    param(
        [float]$X1, [float]$Y1, [float]$X2, [float]$Y2,
        [string]$HexColor, [float]$Width = 2.8, [bool]$Dashed = $false
    )
    $pen = New-Object System.Drawing.Pen([System.Drawing.ColorTranslator]::FromHtml($HexColor), $Width)
    $cap = New-Object System.Drawing.Drawing2D.AdjustableArrowCap(6, 7)
    $pen.CustomEndCap = $cap
    if ($Dashed) { $pen.DashStyle = [System.Drawing.Drawing2D.DashStyle]::Dash }
    $g.DrawLine($pen, $X1, $Y1, $X2, $Y2)
    $pen.Dispose()
    $cap.Dispose()
}

function Draw-LabelPill {
    param([string]$Text, [float]$X, [float]$Y, [float]$W, [float]$H, [string]$BgHex, [string]$BorderHex, [string]$TextHex)
    Draw-Card -X $X -Y $Y -W $W -H $H -FillHex $BgHex -BorderHex $BorderHex -BorderWidth 1.5 -Radius 8
    Draw-Text -Text $Text -X $X -Y $Y -W $W -H $H -Size 9.5 -HexColor $TextHex -Style ([System.Drawing.FontStyle]::Bold) -HAlign ([System.Drawing.StringAlignment]::Center) -VAlign ([System.Drawing.StringAlignment]::Center)
}

# Background canvas
$g.Clear([System.Drawing.ColorTranslator]::FromHtml("#0B1120"))

# Subtle grid dots
$dotBrush = New-Object System.Drawing.SolidBrush([System.Drawing.ColorTranslator]::FromHtml("#162033"))
for ($gx = 30; $gx -lt $Width; $gx += 40) {
    for ($gy = 30; $gy -lt $Height; $gy += 40) {
        $g.FillEllipse($dotBrush, $gx, $gy, 2, 2)
    }
}
$dotBrush.Dispose()

# Title & Subtitle Header
Draw-Text -Text "Automated Hardened Web Infrastructure & WAF Defense Lab" -X 48 -Y 24 -W 1200 -H 42 -Size 22 -HexColor "#F8FAFC" -Style ([System.Drawing.FontStyle]::Bold)
Draw-Text -Text "Defense-in-Depth Architecture  |  VMware Workstation Pro  |  Ubuntu 26.04.1 LTS  |  MoMo Talent 2027 Security Engineering" -X 48 -Y 66 -W 1250 -H 28 -Size 11.5 -HexColor "#94A3B8"
Draw-LabelPill -Text "TLS 1.2/1.3 + OWASP CRS v4" -X 1320 -Y 34 -W 230 -H 34 -BgHex "#172554" -BorderHex "#3B82F6" -TextHex "#93C5FD"

# ==============================================================================
# ZONE 1: Windows Host / Attacker Test (Left Column)
# ==============================================================================
Draw-Card -X 48 -Y 120 -W 320 -H 740 -FillHex "#0F172A" -BorderHex "#334155" -BorderWidth 2 -Radius 16
Draw-LabelPill -Text "TRUST ZONE 1: HOST / TESTER" -X 68 -Y 138 -W 280 -H 28 -BgHex "#1E293B" -BorderHex "#475569" -TextHex "#CBD5E1"

Draw-Card -X 68 -Y 186 -W 280 -H 215 -FillHex "#1E293B" -BorderHex "#38BDF8" -BorderWidth 2 -Radius 12
Draw-Text -Text "Windows Host Workstation" -X 84 -Y 200 -W 248 -H 26 -Size 12 -HexColor "#E0F2FE" -Style ([System.Drawing.FontStyle]::Bold)
Draw-Text -Text "• OpenSSH Client (Ed25519 Key)`n• ProxyJump Config (~/.ssh/config)`n• WAF Attack & Regression Suite`n  (scripts/test-waf.ps1)`n• Browser / curl HTTPS Verification" -X 84 -Y 236 -W 248 -H 150 -Size 10 -HexColor "#CBD5E1"

Draw-Card -X 68 -Y 430 -W 280 -H 185 -FillHex "#1E293B" -BorderHex "#A855F7" -BorderWidth 2 -Radius 12
Draw-Text -Text "Security Automation & Triage" -X 84 -Y 444 -W 248 -H 26 -Size 12 -HexColor "#F3E8FF" -Style ([System.Drawing.FontStyle]::Bold)
Draw-Text -Text "• GitHub IaC Repository (f:\Momo)`n• Python CVE Triage CLI:`n  scripts/triage_trivy.py`n• SLA Buckets: P0 (24-48h), P1 (7d)`n• Markdown & CSV Trackers" -X 84 -Y 480 -W 248 -H 120 -Size 10 -HexColor "#CBD5E1"

Draw-Card -X 68 -Y 645 -W 280 -H 190 -FillHex "#1F1215" -BorderHex "#EF4444" -BorderWidth 1.8 -Radius 12 -Dashed $true
Draw-Text -Text "Blocked Direct Access Paths" -X 84 -Y 659 -W 248 -H 26 -Size 11.5 -HexColor "#FCA5A5" -Style ([System.Drawing.FontStyle]::Bold)
Draw-Text -Text "✖ Direct SSH to VM2 (Port 22)`n   Dropped by UFW on web-edge-01`n✖ Direct App Access (Port 3000)`n   No host port exposed on container`n✖ Password & Root SSH Logins`n   Blocked by 00-hardening.conf" -X 84 -Y 694 -W 248 -H 130 -Size 9.8 -HexColor "#FECACA"

# ==============================================================================
# ZONE 2: VM1 - Bastion Host (Top Center)
# ==============================================================================
Draw-Card -X 530 -Y 120 -W 460 -H 320 -FillHex "#0F172A" -BorderHex "#10B981" -BorderWidth 2 -Radius 16
Draw-LabelPill -Text "TRUST ZONE 2: ADMIN BASTION (VMnet8 + VMnet2)" -X 552 -Y 138 -W 416 -H 28 -BgHex "#064E3B" -BorderHex "#10B981" -TextHex "#A7F3D0"

Draw-Text -Text "VM1: bastion-01 (Ubuntu 26.04.1 LTS)" -X 552 -Y 178 -W 416 -H 28 -Size 13 -HexColor "#ECFDF5" -Style ([System.Drawing.FontStyle]::Bold)
Draw-Text -Text "VMnet8 NAT: 10.81.23.10  |  VMnet2 Host-Only: 10.81.68.10" -X 552 -Y 207 -W 430 -H 22 -Size 9.2 -HexColor "#6EE7B7"

Draw-Card -X 552 -Y 238 -W 416 -H 184 -FillHex "#132238" -BorderHex "#34D399" -BorderWidth 1.5 -Radius 10
Draw-Text -Text "Hardening & Control Plane Controls" -X 568 -Y 248 -W 384 -H 24 -Size 10.5 -HexColor "#D1FAE5" -Style ([System.Drawing.FontStyle]::Bold)
Draw-Text -Text "• UFW: Allow TCP/22 ONLY from Windows Host CIDR`n• SSH: Key-Only, PermitRootLogin no, AllowTcpForwarding yes`n• Fail2Ban: systemd backend + ufw banaction (maxretry=3)`n• Ansible Control Node: ansible/hardening.yml (CIS + sysctl)`n• Audit: auditd + Lynis baseline/hardened comparison" -X 568 -Y 276 -W 384 -H 136 -Size 9.5 -HexColor "#CBD5E1"

# ==============================================================================
# ZONE 3: VM2 - Web & Edge Server (Right + Bottom)
# ==============================================================================
Draw-Card -X 530 -Y 485 -W 1022 -H 375 -FillHex "#0F172A" -BorderHex "#3B82F6" -BorderWidth 2 -Radius 16
Draw-LabelPill -Text "TRUST ZONE 3: EDGE & APP SERVER (VMnet2 Host-Only: 10.81.68.20)" -X 552 -Y 503 -W 540 -H 28 -BgHex "#1E3A8A" -BorderHex "#3B82F6" -TextHex "#BFDBFE"
Draw-LabelPill -Text "CIS Hardened + Lynis + Trivy" -X 1292 -Y 503 -W 238 -H 28 -BgHex "#1E293B" -BorderHex "#60A5FA" -TextHex "#93C5FD"

Draw-Text -Text "VM2: web-edge-01 (Ubuntu 26.04.1 LTS) — UFW: SSH 22 ONLY from 10.81.68.10 | HTTP/HTTPS 80,443 from VMnet2" -X 552 -Y 540 -W 980 -H 24 -Size 10.5 -HexColor "#E2E8F0" -Style ([System.Drawing.FontStyle]::Bold)

# Sub-box A: Host OS Hardening & Trivy
Draw-Card -X 552 -Y 576 -W 276 -H 264 -FillHex "#162032" -BorderHex "#64748B" -BorderWidth 1.5 -Radius 12
Draw-Text -Text "Host OS & Security Tooling" -X 568 -Y 590 -W 244 -H 24 -Size 11 -HexColor "#F1F5F9" -Style ([System.Drawing.FontStyle]::Bold)
Draw-Text -Text "• SSH: AllowTcpForwarding no`n• sysctl: rp_filter=1, syncookies=1`n  kptr_restrict=2, yama=1`n• auditd: passwd, shadow, sshd`n• Fail2Ban + UFW default deny`n• Trivy Image & FS Scanner:`n  trivy-report.json -> Triage" -X 568 -Y 624 -W 244 -H 198 -Size 9.5 -HexColor "#CBD5E1"

# Sub-box B: Edge WAF Container
Draw-Card -X 854 -Y 576 -W 346 -H 264 -FillHex "#172554" -BorderHex "#38BDF8" -BorderWidth 2 -Radius 12
Draw-LabelPill -Text "DOCKER: edge_public + app_internal" -X 870 -Y 590 -W 314 -H 24 -BgHex "#0C4A6E" -BorderHex "#38BDF8" -TextHex "#E0F2FE"
Draw-Text -Text "waf-edge (owasp/modsecurity-crs:nginx)" -X 870 -Y 622 -W 314 -H 24 -Size 10.5 -HexColor "#F8FAFC" -Style ([System.Drawing.FontStyle]::Bold)
Draw-Text -Text "• Port 80 -> 8080 (301 HTTPS Redirect)`n• Port 443 -> 8443 (TLS 1.2/1.3 ECDSA)`n• ModSecurity v3 + OWASP CRS v4`n• Anomaly Scoring Inbound >= 5 -> 403`n• Security Headers + Rate Limit (20r/s)`n• Scope B.1 FP Tuning (Rule 100100)`n• Audit Log: docker/logs/modsec_audit.log" -X 870 -Y 652 -W 314 -H 176 -Size 9.3 -HexColor "#DBEAFE"

# Sub-box C: Isolated App Container
Draw-Card -X 1252 -Y 576 -W 278 -H 264 -FillHex "#1E1B4B" -BorderHex "#F59E0B" -BorderWidth 2 -Radius 12 -Dashed $true
Draw-LabelPill -Text "DOCKER: app_internal (internal: true)" -X 1266 -Y 590 -W 250 -H 24 -BgHex "#451A03" -BorderHex "#F59E0B" -TextHex "#FDE68A"
Draw-Text -Text "juice-shop (bkimminich/juice-shop)" -X 1266 -Y 622 -W 250 -H 24 -Size 10.5 -HexColor "#FEF3C7" -Style ([System.Drawing.FontStyle]::Bold)
Draw-Text -Text "• Expose 3000 ONLY internally`n• Zero host ports published`n• No outbound internet egress`n• cap_drop: [ALL]`n• no-new-privileges: true`n• Resource caps: 512m RAM / 256 PIDs" -X 1266 -Y 652 -W 250 -H 170 -Size 9.5 -HexColor "#FDE68A"

# ==============================================================================
# ARROWS & FLOW LABELS
# ==============================================================================
# (1) Host -> Bastion SSH (Port 22)
Draw-Arrow -X1 348 -Y1 255 -X2 528 -Y2 255 -HexColor "#10B981" -Width 3.0
Draw-LabelPill -Text "(1) SSH Key-Only (22)" -X 362 -Y 216 -W 154 -H 28 -BgHex "#064E3B" -BorderHex "#10B981" -TextHex "#A7F3D0"

# (2) Bastion -> Web-Edge SSH ProxyJump + Ansible (routed via clean elbow into Host OS card)
$penJumpLine = New-Object System.Drawing.Pen([System.Drawing.ColorTranslator]::FromHtml("#34D399"), 3.0)
$penJumpArrow = New-Object System.Drawing.Pen([System.Drawing.ColorTranslator]::FromHtml("#34D399"), 3.0)
$capJump = New-Object System.Drawing.Drawing2D.AdjustableArrowCap(6, 7)
$penJumpArrow.CustomEndCap = $capJump
$g.DrawLine($penJumpLine, 760, 440, 760, 464)
$g.DrawLine($penJumpLine, 760, 464, 488, 464)
$g.DrawLine($penJumpLine, 488, 464, 488, 690)
$g.DrawLine($penJumpArrow, 488, 690, 550, 690)
$penJumpLine.Dispose()
$penJumpArrow.Dispose()
$capJump.Dispose()
Draw-LabelPill -Text "(2) SSH ProxyJump + Ansible (Port 22)" -X 520 -Y 449 -W 276 -H 28 -BgHex "#064E3B" -BorderHex "#34D399" -TextHex "#D1FAE5"

# (3) Host -> Web-Edge WAF HTTPS 443 (routed cleanly below all cards)
$penWaf = New-Object System.Drawing.Pen([System.Drawing.ColorTranslator]::FromHtml("#38BDF8"), 3.0)
$capWaf = New-Object System.Drawing.Drawing2D.AdjustableArrowCap(6, 7)
$penWaf.CustomEndCap = $capWaf
$penLine = New-Object System.Drawing.Pen([System.Drawing.ColorTranslator]::FromHtml("#38BDF8"), 3.0)
$g.DrawLine($penLine, 348, 345, 440, 345)
$g.DrawLine($penLine, 440, 345, 440, 895)
$g.DrawLine($penLine, 440, 895, 1027, 895)
$g.DrawLine($penWaf, 1027, 895, 1027, 842)
$penLine.Dispose()
$penWaf.Dispose()
$capWaf.Dispose()

Draw-LabelPill -Text "(3) HTTPS 443 (TLS 1.2/1.3) / HTTP 80->301 Redirect" -X 530 -Y 880 -W 380 -H 30 -BgHex "#0C4A6E" -BorderHex "#38BDF8" -TextHex "#E0F2FE"

# (4) WAF -> Juice Shop Internal Proxy :3000
Draw-Arrow -X1 1200 -Y1 707 -X2 1250 -Y2 707 -HexColor "#F59E0B" -Width 3.0
Draw-LabelPill -Text ":3000" -X 1202 -Y 674 -W 48 -H 24 -BgHex "#451A03" -BorderHex "#F59E0B" -TextHex "#FDE68A"

# Footer legend
Draw-Text -Text "Repository: f:\Momo (hardened-web-waf-lab)  |  Scope A: Bastion + CIS Hardening + Lynis + ModSecurity WAF + Trivy  |  Scope B: TLS 1.2/1.3 + FP Tuning + Python CVE Triage" -X 48 -Y 922 -W 1500 -H 24 -Size 9.5 -HexColor "#64748B"

$bmp.Save($OutPath, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose()
$bmp.Dispose()

Write-Host "[OK] Architecture diagram generated: $OutPath" -ForegroundColor Green

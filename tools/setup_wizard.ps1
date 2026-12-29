# DOCARA-Lite - Interactive Configuration Wizard (PowerShell)
# Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..")
$ExampleCfg = Join-Path $Root "configs\config.example.json"
$OutDir = Join-Path $Root "generated_configs"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Write-Host "====================================================" -ForegroundColor Cyan
Write-Host "   DOCARA-Lite v7.5.0-public - Setup Wizard (Config Builder) " -ForegroundColor Cyan
Write-Host "====================================================" -ForegroundColor Cyan

$RouterIP = Read-Host "1) Primary Router IP (Portal) [Default: 10.0.0.1]"
if ([string]::IsNullOrWhiteSpace($RouterIP)) { $RouterIP = "10.0.0.1" }

$BrandSub = Read-Host "2) Network Name / Brand Subtitle [Default: HOME WI-FI]"
if ([string]::IsNullOrWhiteSpace($BrandSub)) { $BrandSub = "HOME WI-FI" }

$AdminUser = Read-Host "3) Admin Panel Username [Default: admin]"
if ([string]::IsNullOrWhiteSpace($AdminUser)) { $AdminUser = "admin" }

$AdminPass = Read-Host "4) Admin Panel Password [Default: admin123]"
if ([string]::IsNullOrWhiteSpace($AdminPass)) { $AdminPass = "admin123" }
if ($AdminPass -eq "admin123") {
    Write-Host "   [WARNING] Using weak default admin password 'admin123'! Change it in Admin Panel or config.json." -ForegroundColor Yellow
}

$Mode = Read-Host "5) Deployment Mode: (1) Single-Router USB  OR  (2) Dual-Router Portal+Vault [Default: 2]"
if ([string]::IsNullOrWhiteSpace($Mode)) { $Mode = "2" }

$VaultIP = ""
$VFUser = "admin"
$VFPass = ""
if ($Mode -eq "2") {
    $VaultIP = Read-Host "   -> Secondary Root Router IP (Vault) [Default: 10.0.0.2]"
    if ([string]::IsNullOrWhiteSpace($VaultIP)) { $VaultIP = "10.0.0.2" }
    $VFUser = Read-Host "   -> Primary Router Telnet Username (for watchdog.sh) [Default: admin]"
    if ([string]::IsNullOrWhiteSpace($VFUser)) { $VFUser = "admin" }
    $VFPass = Read-Host "   -> Primary Router Telnet Password (saved ONLY locally in docara.env)"
    while ($VFPass -match '["\\`$\r\n]') {
        Write-Host "   [ERROR] Password contains unsafe shell characters (quote, backslash, backtick, dollar, or newline)." -ForegroundColor Red
        Write-Host "           Please enter a password without these characters (recommended for ZTE Telnet + docara.env)." -ForegroundColor Yellow
        $VFPass = Read-Host "   -> Primary Router Telnet Password (saved ONLY locally in docara.env)"
    }
}

$TgToken = Read-Host "6) Telegram Bot Token (optional - press Enter to skip)"
$TgChat  = Read-Host "7) Telegram Chat ID (optional - press Enter to skip)"
$TgChatNum = 0
if (-not [string]::IsNullOrWhiteSpace($TgChat)) {
    if (-not [int64]::TryParse($TgChat.Trim(), [ref]$TgChatNum)) {
        Write-Host "   [WARNING] Invalid Telegram Chat ID '$TgChat' (must be a number, e.g. -1001234567890). Defaulting to 0 (disabled)." -ForegroundColor Yellow
        $TgChatNum = 0
    }
}

$cfg = Get-Content $ExampleCfg -Raw -Encoding UTF8 | ConvertFrom-Json
$cfg.router_ip        = $RouterIP
$cfg.brand_subtitle   = $BrandSub
$cfg.admin_user       = $AdminUser
$cfg.admin_pass       = $AdminPass
$cfg.telegram_token   = $TgToken.Trim()
$cfg.telegram_chat_id = $TgChatNum
if ($Mode -eq "2") {
    $cfg | Add-Member -MemberType NoteProperty -Name "vault_url" -Value ("http://" + $VaultIP + ":9090") -Force
}

$utf8NoBom = New-Object System.Text.UTF8Encoding $false
$OutCfgPath = Join-Path $OutDir "config.json"
$jsonText = ($cfg | ConvertTo-Json -Depth 10) + "`n"
[System.IO.File]::WriteAllText($OutCfgPath, $jsonText, $utf8NoBom)
Write-Host "`n[OK] Generated: $OutCfgPath" -ForegroundColor Green

if ($Mode -eq "2") {
    $OutEnvPath = Join-Path $OutDir "docara.env"
    $envLines = @(
        "# DOCARA-Lite Dual-Router Environment (Copy to /userconfig/docara.env on Vault Router)",
        "VF_IP=`"$RouterIP`"",
        "VF_PORT=`"8080`"",
        "VF_USER=`"$VFUser`"",
        "VF_PASS=`"$VFPass`"",
        "VAULT_IP=`"$VaultIP`"",
        "VAULT_PORT=`"9090`"",
        "# Optional: set only if your primary router changes br0 MAC on boot",
        "OPTIONAL_BR0_MAC=`"`""
    )
    $envText = ($envLines -join "`n") + "`n"
    [System.IO.File]::WriteAllText($OutEnvPath, $envText, $utf8NoBom)
    Write-Host "[OK] Generated: $OutEnvPath" -ForegroundColor Green
}

Write-Host "`nReminder: NEVER upload generated_configs/ or config.json to public GitHub!" -ForegroundColor Yellow
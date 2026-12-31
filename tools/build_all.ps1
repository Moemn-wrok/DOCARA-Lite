# DOCARA-Lite - Multi-Architecture Cross-Compiler (Windows PowerShell)
# Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
# Requires: Go 1.22+ (Zero external Go dependencies)

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..")
$Dist = Join-Path $Root "dist"
New-Item -ItemType Directory -Force -Path $Dist | Out-Null

$Targets = @(
    @{ Name="armv5";  GOOS="linux"; GOARCH="arm";    GOARM="5"; GOMIPS="" },
    @{ Name="armv7";  GOOS="linux"; GOARCH="arm";    GOARM="7"; GOMIPS="" },
    @{ Name="arm64";  GOOS="linux"; GOARCH="arm64";  GOARM="";  GOMIPS="" },
    @{ Name="mips";   GOOS="linux"; GOARCH="mips";   GOARM="";  GOMIPS="softfloat" },
    @{ Name="mipsle"; GOOS="linux"; GOARCH="mipsle"; GOARM="";  GOMIPS="softfloat" }
)

Write-Host "=== Building DOCARA-Lite v7.9.0-public (Zero-Dependency Go Binaries) ===" -ForegroundColor Cyan

$SavedEnv = @{}
foreach ($k in @("CGO_ENABLED", "GOOS", "GOARCH", "GOARM", "GOMIPS")) {
    $SavedEnv[$k] = [System.Environment]::GetEnvironmentVariable($k, "Process")
}
try {
    foreach ($t in $Targets) {
        $env:CGO_ENABLED = "0"
        $env:GOOS   = $t.GOOS
        $env:GOARCH = $t.GOARCH
        if ($t.GOARM)  { $env:GOARM  = $t.GOARM }  else { Remove-Item Env:GOARM  -ErrorAction SilentlyContinue }
        if ($t.GOMIPS) { $env:GOMIPS = $t.GOMIPS } else { Remove-Item Env:GOMIPS -ErrorAction SilentlyContinue }

        Write-Host (" -> Building target: {0} ({1}/{2})..." -f $t.Name, $t.GOOS, $t.GOARCH) -ForegroundColor Yellow

        Push-Location (Join-Path $Root "portal")
        try {
            go build -trimpath -ldflags="-s -w" -o (Join-Path $Dist ("docara_portal_" + $t.Name)) .
            if ($LASTEXITCODE -ne 0) {
                throw "go build failed for docara_portal_$($t.Name) (exit code $LASTEXITCODE)"
            }
        } finally {
            Pop-Location
        }

        Push-Location (Join-Path $Root "vault")
        try {
            go build -trimpath -ldflags="-s -w" -o (Join-Path $Dist ("docara_vault_" + $t.Name)) .
            if ($LASTEXITCODE -ne 0) {
                throw "go build failed for docara_vault_$($t.Name) (exit code $LASTEXITCODE)"
            }
        } finally {
            Pop-Location
        }
    }
} finally {
    foreach ($k in $SavedEnv.Keys) {
        if ($null -eq $SavedEnv[$k]) {
            Remove-Item ("Env:" + $k) -ErrorAction SilentlyContinue
        } else {
            Set-Item ("Env:" + $k) $SavedEnv[$k]
        }
    }
}

# Generate SHA256SUMS.txt (UTF-8 without BOM, LF line endings for Linux sha256sum -c)
$SumFile = Join-Path $Dist "SHA256SUMS.txt"
$Lines = @()
Get-ChildItem -Path $Dist -File | Where-Object { $_.Name -like "docara_*" } | Sort-Object Name | ForEach-Object {
    $h = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLower()
    $Lines += "$h  $($_.Name)"
}
$Utf8NoBom = New-Object System.Text.UTF8Encoding $false
$SumContent = ($Lines -join "`n") + "`n"
[System.IO.File]::WriteAllText($SumFile, $SumContent, $Utf8NoBom)

Write-Host "`n=== Build Complete! Output files in: $Dist ===" -ForegroundColor Green
Get-ChildItem $Dist | Format-Table Name, Length, LastWriteTime

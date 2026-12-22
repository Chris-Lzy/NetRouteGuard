# NetRouteGuard v4.0 Windows Installer Build Script
# Run this script manually AFTER reviewing code changes and installing Inno Setup 6.
# Note: To bundle Mihomo core + Geo files inside the installer, place them in ..\bundle\core\

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

Write-Host "[1/3] Running unit tests..." -ForegroundColor Cyan
cargo test
if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }

Write-Host "[2/3] Building release binary..." -ForegroundColor Cyan
cargo build --release
if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }

Write-Host "[3/3] Locating Inno Setup 6 (ISCC.exe)..." -ForegroundColor Cyan
$Iscc = @(
    (Get-Command ISCC.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe"
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1

if (-not $Iscc) {
    Write-Warning "ISCC.exe not found. Install Inno Setup 6 via: winget install JRSoftware.InnoSetup"
    exit 1
}

$IssPath = Join-Path $PSScriptRoot "NetRouteGuard.iss"
& $Iscc $IssPath
if ($LASTEXITCODE -ne 0) { throw "ISCC compilation failed" }

$AppVer = (Select-String -Path $IssPath -Pattern '^#define\s+MyAppVersion\s+"([^"]+)"').Matches.Groups[1].Value
Write-Host "Done! Installer generated in dist\NetRouteGuard_Setup_v$AppVer.exe" -ForegroundColor Green

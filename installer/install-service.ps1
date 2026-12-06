# Requires Administrator privileges
param(
    [ValidateSet("Install", "Uninstall")]
    [string]$Action = "Install",
    [string]$BinDir = "$PSScriptRoot\..\target\release"
)

$ErrorActionPreference = "Stop"
$svcExe = Join-Path $BinDir "rustguard-service.exe"
$cliExe = Join-Path $BinDir "rustguardctl.exe"

if ($Action -eq "Install") {
    if (-not (Test-Path $svcExe)) {
        throw "Missing $svcExe. Run 'cargo build --release --workspace' first."
    }
    & $svcExe --install
    sc.exe failure RustGuardSvc reset= 86400 actions= restart/1000/restart/2000/restart/5000 | Out-Null
    Start-Service RustGuardSvc
    if (Test-Path $cliExe) {
        & $cliExe cert install
    }
    Write-Host "WFS-RustGuard service installed and started."
} else {
    if (Get-Service RustGuardSvc -ErrorAction SilentlyContinue) {
        Stop-Service RustGuardSvc -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $cliExe) {
        & $cliExe wfp-reset
    }
    if (Test-Path $svcExe) {
        & $svcExe --uninstall
    }
    Write-Host "WFS-RustGuard service uninstalled and WFP filters cleaned."
}

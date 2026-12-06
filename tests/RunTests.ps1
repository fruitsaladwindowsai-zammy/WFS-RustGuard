param(
    [string]$TargetDir = "target/agent"
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $scriptDir
Push-Location $root

try {
    if (Test-Path "C:\msys64\ucrt64\bin") {
        $env:Path = "C:\msys64\ucrt64\bin;" + $env:Path
    }
    $msvcLink = Get-ChildItem "C:\Program Files*\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*\bin\Hostx64\x64\link.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    $hasMsvc = ($null -ne (Get-Command cl.exe -ErrorAction SilentlyContinue)) -or ($null -ne $msvcLink)
    $prevToolchain = $env:RUSTUP_TOOLCHAIN
    if (-not $hasMsvc) {
        $toolchains = rustup toolchain list 2>$null
        if ($toolchains -match "stable-x86_64-pc-windows-gnu") {
            $env:RUSTUP_TOOLCHAIN = "stable-x86_64-pc-windows-gnu"
        }
    }

    Write-Host "=== 1. Formatting check (cargo fmt) ===" -ForegroundColor Cyan
    cargo fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { throw "cargo fmt check failed" }

    Write-Host "=== 2. Strict Clippy check (-D warnings) ===" -ForegroundColor Cyan
    cargo clippy --workspace --all-targets --target-dir $TargetDir -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }

    Write-Host "=== 3. Workspace unit & loopback tests ===" -ForegroundColor Cyan
    cargo test --workspace --target-dir $TargetDir
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }

    Write-Host "=== 4. UI crate boundary isolation ===" -ForegroundColor Cyan
    $tree = cargo tree -p rustguard-ui --edges normal
    $forbidden = @('rustguard-wfp', 'windivert', 'rustguard-proxy', 'rusqlite', 'rustguard-storage')
    foreach ($c in $forbidden) {
        if ($tree -match "\b$c\b") {
            throw "Boundary violation: rustguard-ui must not depend on $c"
        }
    }
    Write-Host "    UI isolation OK" -ForegroundColor Green

    $setupExe = Join-Path $root "release\WFS-RustGuard-Setup.exe"
    if (Test-Path $setupExe) {
        Write-Host "=== 5. Setup.exe silent install/uninstall round-trip ===" -ForegroundColor Cyan
        $sandboxDir = Join-Path $env:TEMP ("wfs_rg_install_test_" + [Guid]::NewGuid().ToString("N"))
        try {
            $pInstall = Start-Process -FilePath $setupExe -ArgumentList @(
                "--silent", "--no-service", "--no-desktop", "--no-startup", "--no-launch", "--no-registry",
                "--install-dir=$sandboxDir"
            ) -Wait -PassThru
            if ($pInstall.ExitCode -ne 0) { throw "Silent install exited with $($pInstall.ExitCode)" }

            foreach ($req in @("rustguard-service.exe", "rustguard-ui.exe", "rustguardctl.exe", "WFS-RustGuard-Uninstall.exe")) {
                $full = Join-Path $sandboxDir $req
                if (-not (Test-Path $full)) { throw "Missing installed file: $full" }
            }

            $ver = & (Join-Path $sandboxDir "rustguardctl.exe") --version
            if ($LASTEXITCODE -ne 0) { throw "rustguardctl --version failed" }
            Write-Host "    Verified CLI binary: $ver" -ForegroundColor Green

            $pUninstall = Start-Process -FilePath $setupExe -ArgumentList @(
                "--uninstall", "--silent", "--no-registry", "--no-stop",
                "--install-dir=$sandboxDir"
            ) -Wait -PassThru
            if ($pUninstall.ExitCode -ne 0) { throw "Silent uninstall exited with $($pUninstall.ExitCode)" }
            if (Test-Path $sandboxDir) { throw "Sandbox folder not cleaned after silent uninstall" }
            Write-Host "    Setup.exe round-trip PASSED" -ForegroundColor Green
        } finally {
            if (Test-Path $sandboxDir) { Remove-Item $sandboxDir -Recurse -Force -ErrorAction SilentlyContinue }
        }
    } else {
        Write-Host "=== 5. Setup.exe not built yet; run .\build.ps1 first to include installer smoke test ===" -ForegroundColor Yellow
    }

    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Host "=== 6. WinGet manifest validation ===" -ForegroundColor Cyan
        winget validate --manifest (Join-Path $root "manifests\wfs-rustguard.yaml")
        if ($LASTEXITCODE -ne 0) { throw "WinGet manifest validation failed" }
    }

    Write-Host "=== ALL CHECKS PASSED ===" -ForegroundColor Green
} finally {
    $env:RUSTUP_TOOLCHAIN = $prevToolchain
    Pop-Location
}

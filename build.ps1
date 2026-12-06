param(
    [switch]$SkipRust,
    [switch]$Clippy,
    [switch]$Test,
    [switch]$SkipInstaller,
    [switch]$Offline,
    [string]$TargetDir = "target/agent"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$dist = Join-Path $root "dist"
$releaseDir = Join-Path $root "release"
$stage = Join-Path $env:TEMP ("wfs_rustguard_stage_" + [Guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Force -Path $dist | Out-Null
New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null
New-Item -ItemType Directory -Force -Path $stage | Out-Null

try {
    $csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    if (-not $SkipInstaller -and -not (Test-Path $csc)) {
        throw "csc.exe not found at $csc"
    }

    $brandIco = Join-Path $root "assets\wfs-rustguard.ico"
    $iconSwitch = @()
    if (Test-Path $brandIco) { $iconSwitch = @("-win32icon:$brandIco") }

    $bins = @("rustguard-service.exe", "rustguard-ui.exe", "rustguardctl.exe")
    $binReleaseDir = Join-Path $root "$TargetDir\release"

    if (-not $SkipRust) {
        $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"
        $rustupBin = Join-Path $env:USERPROFILE ".cargo\bin\rustup.exe"
        $cargoCmd = Get-Command cargo -ErrorAction SilentlyContinue
        if (-not (Test-Path $cargoBin) -and $null -ne $cargoCmd) { $cargoBin = $cargoCmd.Source }
        if (-not (Test-Path $cargoBin)) {
            throw "Rust/Cargo is not installed on this machine."
        }

        $env:Path = (Split-Path -Parent $cargoBin) + ";" + $env:Path
        if (Test-Path "C:\msys64\ucrt64\bin") {
            $env:Path = "C:\msys64\ucrt64\bin;" + $env:Path
        }

        $msvcLink = Get-ChildItem "C:\Program Files*\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*\bin\Hostx64\x64\link.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
        $hasMsvc = ($null -ne (Get-Command cl.exe -ErrorAction SilentlyContinue)) -or ($null -ne $msvcLink)
        $prevToolchain = $env:RUSTUP_TOOLCHAIN
        if (-not $hasMsvc -and (Test-Path $rustupBin)) {
            $toolchains = & $rustupBin toolchain list 2>$null
            if ($toolchains -match "stable-x86_64-pc-windows-gnu") {
                $env:RUSTUP_TOOLCHAIN = "stable-x86_64-pc-windows-gnu"
                Write-Host "==> Using stable-x86_64-pc-windows-gnu toolchain (MSVC Build Tools not detected)..." -ForegroundColor DarkCyan
            }
        }

        Push-Location $root
        try {
            $cargoFlags = @("--target-dir", $TargetDir)
            if ($Offline) { $cargoFlags += "--offline" }

            if ($Clippy) {
                Write-Host "==> Running strict cargo clippy -- -D warnings..." -ForegroundColor Cyan
                & $cargoBin clippy --workspace --all-targets @cargoFlags -- -D warnings
                if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed." }
            }

            if ($Test) {
                Write-Host "==> Running cargo test --workspace..." -ForegroundColor Cyan
                & $cargoBin test --workspace @cargoFlags
                if ($LASTEXITCODE -ne 0) { throw "cargo test failed." }
            }

            Write-Host "==> Building release Rust binaries (service, UI, CLI)..." -ForegroundColor Cyan
            & $cargoBin build --release --workspace @cargoFlags
            if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed." }
        } finally {
            $env:RUSTUP_TOOLCHAIN = $prevToolchain
            Pop-Location
        }
    }

    foreach ($bin in $bins) {
        $srcBin = Join-Path $binReleaseDir $bin
        if (-not (Test-Path $srcBin)) {
            $fallbackBin = Join-Path $root ("target\release\" + $bin)
            if (Test-Path $fallbackBin) {
                $srcBin = $fallbackBin
            } else {
                throw "Missing compiled binary: $srcBin"
            }
        }
        Copy-Item -Force $srcBin (Join-Path $stage $bin)
    }

    if (Test-Path $brandIco) {
        try {
            Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;

public static class PeIconStamper {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr BeginUpdateResourceW(string pFileName, bool bDeleteExistingResources);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool UpdateResourceW(IntPtr hUpdate, IntPtr lpType, IntPtr lpName, ushort wLanguage, byte[] lpData, uint cbData);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool EndUpdateResourceW(IntPtr hUpdate, bool fDiscard);

    public static void ApplyIco(string exePath, string icoPath) {
        byte[] ico = File.ReadAllBytes(icoPath);
        ushort count = BitConverter.ToUInt16(ico, 4);
        IntPtr hUpd = BeginUpdateResourceW(exePath, false);
        if (hUpd == IntPtr.Zero) return;
        bool ok = false;
        try {
            using (var ms = new MemoryStream())
            using (var bw = new BinaryWriter(ms)) {
                bw.Write((ushort)0);
                bw.Write((ushort)1);
                bw.Write(count);
                for (int i = 0; i < count; i++) {
                    int off = 6 + i * 16;
                    bw.Write(ico, off, 12);
                    bw.Write((ushort)(i + 1));
                    uint imgSize = BitConverter.ToUInt32(ico, off + 8);
                    uint imgOff = BitConverter.ToUInt32(ico, off + 12);
                    byte[] imgData = new byte[imgSize];
                    Buffer.BlockCopy(ico, (int)imgOff, imgData, 0, (int)imgSize);
                    if (!UpdateResourceW(hUpd, (IntPtr)3, (IntPtr)(i + 1), 0, imgData, imgSize)) return;
                }
                byte[] grp = ms.ToArray();
                if (!UpdateResourceW(hUpd, (IntPtr)14, (IntPtr)1, 0, grp, (uint)grp.Length)) return;
            }
            ok = true;
        } finally {
            EndUpdateResourceW(hUpd, !ok);
        }
    }
}
'@ -ErrorAction SilentlyContinue
            foreach ($bin in $bins) {
                [PeIconStamper]::ApplyIco((Join-Path $stage $bin), $brandIco)
            }
            Write-Host "==> Stamped WFS-RustGuard icon into all EXEs" -ForegroundColor Green
        } catch {
            Write-Warning "PE icon stamp skipped: $($_.Exception.Message)"
        }
    }

    # Bundle assets, baseline filter list, and licenses
    $stageAssets = Join-Path $stage "assets"
    Copy-Item -Recurse -Force (Join-Path $root "assets") $stageAssets
    Copy-Item -Force (Join-Path $root "LICENSE-MIT") $stage
    Copy-Item -Force (Join-Path $root "LICENSE-APACHE") $stage

    # Sync staged files into dist\
    foreach ($item in Get-ChildItem $stage) {
        $destPath = Join-Path $dist $item.Name
        try {
            if ($item.PSIsContainer) {
                if (Test-Path $destPath) { Remove-Item $destPath -Recurse -Force -ErrorAction Stop }
                Copy-Item -Recurse -Force $item.FullName $destPath -ErrorAction Stop
            } else {
                Copy-Item -Force $item.FullName $destPath -ErrorAction Stop
            }
        } catch {
            Write-Warning "Could not update '$destPath' because it is locked; release artifacts are still staged."
        }
    }

    if (-not $SkipInstaller) {
        Write-Host "==> Packaging Portable ZIP & standalone Setup EXE..." -ForegroundColor Cyan
        $portableZip = Join-Path $releaseDir "WFS-RustGuard-Portable.zip"
        if (Test-Path $portableZip) { Remove-Item $portableZip -Force }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::CreateFromDirectory(
            $stage,
            $portableZip,
            [System.IO.Compression.CompressionLevel]::Optimal,
            $false)

        $setupExe = Join-Path $releaseDir "WFS-RustGuard-Setup.exe"
        if (Test-Path $setupExe) { Remove-Item $setupExe -Force }
        $resArg = "-resource:$portableZip,RustGuardPayload.zip"
        & $csc -nologo -platform:x64 -target:winexe -optimize+ `
            @iconSwitch `
            -out:$setupExe `
            -reference:System.dll `
            -reference:System.Drawing.dll `
            -reference:System.Windows.Forms.dll `
            -reference:System.IO.Compression.dll `
            -reference:System.IO.Compression.FileSystem.dll `
            $resArg `
            (Join-Path $root "installer\RustGuardSetup.cs")
        if ($LASTEXITCODE -ne 0) {
            throw "WFS-RustGuard-Setup.exe compilation failed."
        }

        $sumsFile = Join-Path $releaseDir "SHA256SUMS.txt"
        Get-FileHash $setupExe, $portableZip -Algorithm SHA256 |
            ForEach-Object { "$($_.Hash.ToLower()) *$(Split-Path -Leaf $_.Path)" } |
            Set-Content -Path $sumsFile -Encoding ASCII

        $wingetYaml = Join-Path $root "manifests\wfs-rustguard.yaml"
        if (Test-Path $wingetYaml) {
            $setupHash = (Get-FileHash $setupExe -Algorithm SHA256).Hash.ToLower()
            $yamlText = Get-Content $wingetYaml -Raw
            $yamlUpdated = $yamlText -replace '(?m)^(\s*InstallerSha256:\s*)[0-9a-fA-F]+', "`${1}$setupHash"
            Set-Content -Path $wingetYaml -Value $yamlUpdated -NoNewline
            Write-Host ("    Synced WinGet InstallerSha256 -> {0}" -f $setupHash) -ForegroundColor DarkCyan
        }

        Write-Host ("    Built {0} ({1:N0} KB)" -f $portableZip, ((Get-Item $portableZip).Length / 1KB)) -ForegroundColor Green
        Write-Host ("    Built {0} ({1:N0} KB)" -f $setupExe, ((Get-Item $setupExe).Length / 1KB)) -ForegroundColor Green
        Write-Host ("    Generated {0}" -f $sumsFile) -ForegroundColor Green
    }

    Write-Host "==> Build finished. Dist: $dist | Release: $releaseDir" -ForegroundColor Cyan
} finally {
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue }
}

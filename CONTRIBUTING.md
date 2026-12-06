# Contributing to WFS-RustGuard

Thank you for contributing to **WFS-RustGuard**!

## Prerequisites (Windows 10 / 11)
1. **Rust toolchain** (`stable-x86_64-pc-windows-msvc` or `stable-x86_64-pc-windows-gnu` with MSYS2 UCRT64) via [rustup](https://rustup.rs/).
2. **Visual Studio Build Tools** (or UCRT64 GCC for the GNU target).
3. **.NET Framework 4.x (`csc.exe`)** *(built into Windows)* if building `WFS-RustGuard-Setup.exe`.
4. Optional (for live `rustguard-wfp` packet tests): Elevated Administrator PowerShell terminal.

## Architecture & Guidelines
Read [ARCHITECTURE.md](ARCHITECTURE.md), [CONFIGURATION.md](CONFIGURATION.md), and [docs/](docs/01-ARCHITECTURE-OVERVIEW.md) before making architectural changes:
- **Zero WebView/JS UI**: UI work uses pure Rust (`iced` + `wgpu` + `windows`).
- **Strict Crate Boundaries**: `rustguard-ui` and `rustguard-cli` must never depend on `rustguard-wfp`, `windivert`, `rustguard-proxy`, `rusqlite`, or `rustguard-storage`.
- **Zero-Panic Hot Paths**: Production code denies `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic` via `#![cfg_attr(not(test), deny(...))]`.

## Local Build & Verification Checklist
Before opening a Pull Request, run:

```powershell
# Format, Clippy, workspace tests, UI isolation & installer round-trip check
powershell -ExecutionPolicy Bypass -File .\tests\RunTests.ps1
```

Or build full release binaries, stamped icons, `WFS-RustGuard-Portable.zip`, `WFS-RustGuard-Setup.exe`, and `SHA256SUMS.txt`:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Clippy -Test
```

### Validating WinGet & NuGet Packages Locally

```powershell
# WinGet manifest syntax validation
winget validate --manifest .\manifests\wfs-rustguard.yaml

# Pack local .nupkg archive
nuget pack manifests\WFS-RustGuard.nuspec -OutputDirectory .\release -NoPackageAnalysis
```

## Licensing
By contributing, you agree that your contributions will be dual-licensed under **MIT OR Apache-2.0** (see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE)).

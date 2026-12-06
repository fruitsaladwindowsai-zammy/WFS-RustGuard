<p align="center">
  <img src="docs/assets/brand-banner.jpg" alt="WFS-RustGuard — System-Wide Ad Shield • Pure Rust • Zero Bloat" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/brand-logo-animated.gif" alt="WFS-RustGuard Neon Emblem & Live Telemetry Ticker" width="760" />
</p>

<h1 align="center">WFS-RustGuard</h1>

<p align="center">
  <strong>Because blocking every ad, tracker, and telemetry ping on Windows shouldn't require donating 450 MB of RAM to an Electron app pretending to be a firewall.</strong>
</p>

<p align="center">
  <a href="https://github.com/fruitsaladwindowsai-zammy/WFS-RustGuard/releases/latest/download/WFS-RustGuard-Setup.exe">
    <img src="https://img.shields.io/badge/Download-WFS--RustGuard--Setup.exe-00f5d4?style=for-the-badge&logo=windows&logoColor=0b0e17" alt="Download Windows Installer" />
  </a>
  <a href="#-method-2-windows-package-manager-winget">
    <img src="https://img.shields.io/badge/WinGet-HAZK.WFS--RustGuard-38bdf8?style=for-the-badge&logo=windowsterminal&logoColor=white" alt="WinGet Install" />
  </a>
  <a href="#-method-3-nuget--net-cli">
    <img src="https://img.shields.io/badge/NuGet-WFS--RustGuard-a855f7?style=for-the-badge&logo=nuget&logoColor=white" alt="NuGet Package" />
  </a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%2F%2011%20(x64)-0f172a?style=flat-square&logo=windows&logoColor=00f5d4" alt="Platform: Windows 10 / 11" />
  <img src="https://img.shields.io/badge/stack-100%25%20Pure%20Rust%20%2B%20WFP%20%2B%20Iced%20GPU-f74c00?style=flat-square&logo=rust&logoColor=white" alt="Pure Rust + WFP + Iced GPU" />
  <img src="https://img.shields.io/badge/service%20budget-%E2%89%A4%2025%20MB%20Idle%20RSS-10b981?style=flat-square" alt="Low RAM Service Budget" />
  <img src="https://img.shields.io/badge/closed%20UI%20tax-%3C%205%20MB%20%2F%200%25%20GPU-00a8e8?style=flat-square" alt="Low Closed UI Footprint" />
  <img src="https://img.shields.io/badge/lists-24h%20Open--Source%20Auto--Sync-a855f7?style=flat-square" alt="Daily Open-Source List Auto-Sync" />
  <a href="https://github.com/fruitsaladwindowsai-zammy/WFS-RustGuard/graphs/contributors">
    <img src="https://img.shields.io/github/contributors/fruitsaladwindowsai-zammy/WFS-RustGuard?style=flat-square&color=00f5d4" alt="Contributors" />
  </a>
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-22c55e?style=flat-square" alt="License: MIT OR Apache-2.0" />
</p>

---

## Pick Your Vibe: 3 Ridiculously Easy Ways to Install

<p align="center">
  <img src="docs/assets/install-methods-demo.gif" alt="Three Ways to Install WFS-RustGuard: Setup.exe, WinGet, and NuGet" width="840" />
</p>

Whether you want a 1-click GUI wizard, live permanently inside PowerShell with `winget`, or bundle Windows utilities via `nuget`, getting armored takes seconds.

---

### Method 1: 1-Click Windows Installer (`WFS-RustGuard-Setup.exe`) — *Zero Coding Needed!*

Best for everyday Windows 10/11 humans who want system-wide ad blocking & DNS encryption right now:

1. **Download [`WFS-RustGuard-Setup.exe`](https://github.com/fruitsaladwindowsai-zammy/WFS-RustGuard/releases/latest/download/WFS-RustGuard-Setup.exe)** *(or grab the Portable ZIP from [GitHub Releases](https://github.com/fruitsaladwindowsai-zammy/WFS-RustGuard/releases))*.
2. **Double-click `WFS-RustGuard-Setup.exe`**.
   > *SmartScreen heads-up:* If Windows says **"Windows protected your PC"**, click **More info → Run anyway** (standard for fresh open-source releases before EV code-signing).
   > *Tip:* Right-click → **Run as Administrator** if you want the wizard to register and start the `RustGuardSvc` system-wide Windows Service automatically! Standard non-admin runs cleanly install the Tray Control Center + `rustguardctl` CLI per-user.
3. **Hit `Install WFS-RustGuard`** inside our dark obsidian neon setup wizard:
   - Unpacks `rustguard-service.exe`, native GPU `rustguard-ui.exe`, `rustguardctl.exe`, and offline baseline rules.
   - Bakes the custom **WFS-RustGuard Neon Shield Icon** across EXEs, System Tray, Start Menu, Desktop shortcut, and Windows **Installed Apps**.
   - Optional auto-start at Windows login + clean 1-click uninstaller (`WFS-RustGuard-Uninstall.exe`) that preserves your Root CA & configs unless `--purge-data` is requested.
4. **Hit `Hide to Tray` anytime.** The privileged Rust daemon keeps scrubbing trackers across browsers, games, and background Windows apps while the UI hibernates cleanly!

<details>
<summary><strong>Zero-Install Portable ZIP & Silent CLI Installer Flags</strong></summary>

- **Portable ZIP:** Grab **`WFS-RustGuard-Portable.zip`** from [GitHub Releases](https://github.com/fruitsaladwindowsai-zammy/WFS-RustGuard/releases/latest), extract anywhere, and run `rustguard-service.exe --console` (or `--install` as Admin) + `rustguard-ui.exe`.
- **Power-User Silent Setup Flags:**
  ```powershell
  # Silent per-user install without shortcuts, service registration, or auto-launch
  .\WFS-RustGuard-Setup.exe --silent --no-service --no-desktop --no-launch

  # Silent elevated install into a custom folder (registers + starts RustGuardSvc)
  .\WFS-RustGuard-Setup.exe --silent "--install-dir=D:\Apps\WFS-RustGuard"

  # Silent uninstall (keeps your custom rules, Root CA & SQLite logs safe!)
  .\WFS-RustGuard-Setup.exe --uninstall --silent

  # Silent uninstall + wipe %ProgramData%\RustGuard caches & configs
  .\WFS-RustGuard-Setup.exe --uninstall --silent --purge-data
  ```

</details>

---

### Method 2: Windows Package Manager (`winget`)

Prefer installing, upgrading, and uninstalling cleanly from **Windows Terminal** or **PowerShell**?

```powershell
# Install directly via WinGet (once merged into winget-pkgs)
winget install --id HAZK.WFS-RustGuard -e

# Silent unattended install
winget install --id HAZK.WFS-RustGuard -e --silent

# Upgrade to the newest release later
winget upgrade --id HAZK.WFS-RustGuard

# Clean uninstall anytime
winget uninstall --id HAZK.WFS-RustGuard
```

<details>
<summary><strong>Testing / Installing Locally Using the Repository WinGet Manifest</strong></summary>

This repo ships a WinGet v1.6 manifest at [`manifests/wfs-rustguard.yaml`](manifests/wfs-rustguard.yaml):

```powershell
# 1. Validate manifest schema
winget validate --manifest .\manifests\wfs-rustguard.yaml

# 2. Allow local manifest installs once (elevated terminal if needed)
winget settings --enable LocalManifestFiles

# 3. Install directly from the local YAML manifest
winget install --manifest .\manifests\wfs-rustguard.yaml
```

</details>

---

### Method 3: NuGet / `.NET` CLI

Deploying `rustguardctl.exe`, `rustguard-ui.exe`, and `rustguard-service.exe` across developer workstations, build agents, or enterprise toolchains? Published automatically to [GitHub Packages](https://github.com/fruitsaladwindowsai-zammy/WFS-RustGuard/packages) via [`manifests/WFS-RustGuard.nuspec`](manifests/WFS-RustGuard.nuspec):

```powershell
# 1. Register the GitHub Packages NuGet feed once (requires a GitHub PAT with read:packages)
dotnet nuget add source https://nuget.pkg.github.com/fruitsaladwindowsai-zammy/index.json `
  --name wfs-github --username YOUR_GITHUB_USER --password YOUR_GITHUB_PAT

# 2. Add package via .NET CLI
dotnet add package WFS-RustGuard --version 0.1.0 --source wfs-github

# Or install directly using nuget.exe CLI
nuget install WFS-RustGuard -Version 0.1.0 -Source wfs-github -OutputDirectory C:\Tools\RustGuard
```

<details>
<summary><strong>Pack & Test a Local `.nupkg` Bundle From Source</strong></summary>

```powershell
# 1. Build release binaries, stamp custom icons, pack Portable ZIP & Setup EXE
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Clippy -Test

# 2. Pack manifests\WFS-RustGuard.nuspec into .\release
nuget pack manifests\WFS-RustGuard.nuspec -OutputDirectory .\release -NoPackageAnalysis

# 3. Restore cleanly into a scratch folder
nuget install WFS-RustGuard -Source .\release -OutputDirectory "$env:TEMP\wfs-rg-nuget-test"
```

</details>

---

## Rebranded Everywhere: One Obsidian Shield Across Every Surface

<table>
  <tr>
    <td width="160" align="center">
      <img src="docs/assets/wfs-rustguard-icon.png" alt="WFS-RustGuard Obsidian Neon Shield App Icon" width="128" />
    </td>
    <td>
      <h3>Zero Generic White Squares Left Behind</h3>
      Our custom obsidian-glass squircle shield (<code>assets/wfs-rustguard.ico</code> + <code>docs/assets/wfs-rustguard-logo.svg</code>) is stamped across <strong>every layer</strong> of the application:
      <ul>
        <li><strong>Rust Background Daemon (<code>rustguard-service.exe</code>):</strong> Multi-res Vista ICO stamped cleanly into PE resources via Win32 <code>UpdateResourceW</code> inside <a href="build.ps1"><code>build.ps1</code></a>.</li>
        <li><strong>Native Iced + wgpu Control Center (<code>rustguard-ui.exe</code>):</strong> Embedded 64x64 RGBA brand emblem in the Alt-Tab/Taskbar window icon, Windows System Tray menu, and PE executable icon.</li>
        <li><strong>Companion CLI &amp; Setup Wizard (<code>rustguardctl.exe</code> &amp; <code>WFS-RustGuard-Setup.exe</code>):</strong> Branded with <code>-win32icon</code>, custom GDI+ header art, Start Menu shortcuts, and Windows Apps &amp; Features entry.</li>
      </ul>
    </td>
  </tr>
</table>

---

## How the System Actually Works (Under the Hood, Without the Jargon Headache)

<p align="center">
  <img src="docs/assets/architecture-flow.svg" alt="WFS-RustGuard Split-Brain Architecture Flowchart" width="100%" />
</p>

Most desktop privacy suites either ship a single browser extension (leaving Spotify, Electron apps, games, and Windows telemetry wide open) **or** haul around an entire Chromium browser in the background (`300–550 MB` RAM forever). **WFS-RustGuard refuses to pick between power and efficiency:**

### 1. The Split-Brain Security & Efficiency Architecture
- **Process A — `rustguard-service.exe` *(Privileged LocalSystem Daemon, <= 25 MB idle RSS design budget)*:** Owns Windows Filtering Platform (`WFP`), WinDivert NAT packet redirection, Encrypted DNS, Local HTTPS MITM Proxy, Stealth, Userscripts, Firewall, SQLite WAL, and zstd filter snapshots. No GUI toolkit or GPU driver touches this process.
- **Process B — `rustguard-ui.exe` *(Unprivileged Desktop Control Center, < 5 MB when hidden to tray)*:** Pure Rust `iced` + `wgpu` with native Windows 11 **Mica / Acrylic DWM backdrops**, spring-physics animations (`0 FPS` wake-on-idle!), and `Ctrl+K` Command Palette. Communicating purely over **SDDL-secured Named Pipe IPC (`\\.\pipe\rustguard_ipc`)** framed with `COBS + postcard`, it is strictly forbidden at compile time from linking `windivert`, `rustguard-wfp`, `rustguard-proxy`, or `rusqlite`.
- **Process C — `rustguardctl.exe` *(Headless CLI & Native Messaging Host, ~2.3 MB)*:** Instant JSON/table telemetry (`rustguardctl status`), `rustguardctl wfp-reset` emergency recovery, cert management, live log streaming, and browser Native Messaging (`chrome`/`edge`/`firefox`).

### 2. Four-Layer Windows Kernel-to-DOM Defense

<p align="center">
  <img src="docs/assets/network-layers-3d.jpg" alt="4-Layer Windows WFP, Encrypted DNS, Rust MITM & Native Iced GPU Stack" width="760" />
</p>

1. **Windows Filtering Platform + WinDivert (`rustguard-wfp`):** Registers dynamic crash-safe WFP sublayers (`SelfAllow`, `KillSwitch`, `Firewall`, `DnsLock`), sweeps orphaned filters on startup, excludes `rustguard-service.exe` via `GetExtendedTcpTable`/`UdpTable` self-PID anti-loop caching, and downgrades outbound UDP/443 QUIC so browsers cleanly negotiate inspectable HTTP/2 over TCP/443.
2. **Encrypted DNS Proxy (`rustguard-dns`):** Intercepts local DNS over UDP/TCP and forwards via **DoH**, **DoT**, or **DoQ (`quinn`)**, evaluates AdGuard DNS rules + `$dnsrewrite`, handles corporate **Split-DNS** suffix routing, enforces **SafeSearch**, caches in bounded `moka`, and feeds CNAME chains straight into our CNAME uncloaking detector.
3. **Zero-Lock Adblock + Streaming HTML MITM (`rustguard-proxy` + `rustguard-filter`):** Uses a `Send + Sync` FlatBuffer `adblock-rust` (`0.13`) engine behind lock-free `ArcSwap`, paired with extended rules (`$removeparam`, `$replace`, `$$` streaming element removal via `lol_html`, `#?#` extended CSS, scriptlets, and `GM_*` userscripts) and **automatic zero-restart certificate pinning bypass learning**.
4. **Stealth, Firewall & GeoIP (`rustguard-stealth` + `rustguard-firewall`):** Strips tracking query parameters (`utm_*`, `fbclid`, `gclid`), scrubs fingerprinting headers, caps third-party cookie TTLs, injects `Sec-GPC: 1`, and enforces per-app `Allow / Ask / Block` + DB-IP GeoIP/ASN firewall rules.

### 3. Stops All Ads *With* OR *Without* Browser Extensions

<p align="center">
  <img src="docs/assets/protection-pipeline-demo.gif" alt="Extensionless Full Filtering vs Browser Extension Coexistence Fast-Path" width="840" />
</p>

- **Zero Extensions Needed (Default):** Out of the box, Chrome, Edge, Firefox, Brave, standalone Electron apps, and Windows apps get full network blocking, DNS filtering, Stealth parameter stripping, CSS cosmetic hiding, scriptlet injection, and userscripts directly over the local MITM pipeline.
- **Browser Extension Coexistence (uBlock Origin / AdGuard Extension Friendly):** Toggle per-browser coexistence (or pair via `rustguardctl native-messaging`) and WFS-RustGuard switches those browsers onto a skip-HTML fast-path—letting your browser extension own in-page DOM work while RustGuard still guards DNS, Stealth, QUIC, and every non-browser app!

### 4. Daily Automatic 24h Open-Source Intelligence Sync
60 seconds after boot and every **24 hours** thereafter (automatically deferred during fullscreen gaming via `SHQueryUserNotificationState`), `rustguard-service.exe` pulls upstream delta updates with `ETag` / `Last-Modified` validation, compiles compressed `*.bin.zst` bundles with `.prev.bin.zst` rollback safety, and hot-swaps live engines via `ArcSwap` with **zero dropped connections**:
- **Ad & Cosmetic Rules:** `AdguardTeam/FiltersRegistry`, `uBlockOrigin/uAssets`, `AdguardTeam/Scriptlets`
- **DNS Blocklists:** `AdguardTeam/HostlistsRegistry`, `HaGeZi/dns-blocklists` (Multi PRO)
- **Threat & Tracker Intel:** `AdguardTeam/cname-trackers`, `whotracks.me` / `TrackerDB`, `safing/intel-data`, `DB-IP Lite`

---

## RAM Footprint, UI Showcase & Feature Matrix

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/ui-showcase.jpg" alt="WFS-RustGuard Native Windows 11 Mica UI Showcase" width="100%" />
      <br />
      <strong>Native Apple-Inspired Windows 11 Mica Control Center</strong>
      <br />
      <sub>9 Bento screens rendered natively in Rust (<code>iced</code> + <code>wgpu</code>): Overview Hero Shield, Filtering Log + Inspector Drawer, Stealth &amp; Rule Tester, Encrypted DNS, App Firewall, GeoIP Map, Userscripts, Parental Lock, and Diagnostics.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/memory-vs-bloat.gif" alt="RAM Footprint Race: Native Rust + Iced vs Electron Bloat" width="100%" />
      <br />
      <strong>Engineered Against Memory Bloat</strong>
      <br />
      <sub>No Chromium runtime, no Node.js daemon, and zero idle frame polling when springs settle or the window hides to tray.</sub>
    </td>
  </tr>
</table>

### Measured Artifact Footprints & Design Targets

| Component / Binary | Status | Measured / Target Footprint |
| :--- | :---: | :--- |
| `rustguard-service.exe` | **Compiled (`release` + LTO)** | **16.3 MB** static binary (service RSS design budget: **<= 25 MB idle / <= 45 MB active**) |
| `rustguard-ui.exe` | **Compiled (`release` + LTO)** | **12.7 MB** GPU binary (`iced`+`wgpu` embedded; hibernates at **0 FPS / < 5 MB** design budget when closed to tray) |
| `rustguardctl.exe` | **Compiled (`release` + LTO)** | **2.39 MB** static CLI + Native Messaging host |

### How WFS-RustGuard Stacks Up

| Feature / Architecture | **WFS-RustGuard** | **AdGuard for Windows** ($Paid) | **Safing Portmaster** | **Browser Extension Only** |
| :--- | :--- | :--- | :--- | :--- |
| **License & Cost** | **100% Open Source (`MIT OR Apache-2.0`)** | Proprietary / Paid | AGPLv3 (SPN Paid) | Open Source |
| **Implementation Stack** | **Pure Rust + WFP + WinDivert + Iced/wgpu** | C++ / .NET + WPF | Go + Electron/Web UI | JavaScript / Browser API |
| **System-Wide App Coverage** | **All Windows Apps + All Browsers** | All Windows Apps | All Windows Apps | Current Browser Only |
| **Works Without Extensions** | **Full DNS + HTTPS MITM + `lol_html` + Scriptlets** | Yes | DNS/IP Only (No HTML/CSS) | No |
| **Extension Coexistence Mode** | **Per-Browser Skip-HTML Fast-Path + Native Messaging** | Manual | N/A | N/A |
| **Encrypted DNS** | **DoH / DoT / DoQ + Split-DNS + SafeSearch** | DoH / DoT / DoQ / DNSCrypt | DoH / DoT | Browser DoH Only |
| **Stealth & CNAME Uncloak** | **`$removeparam`, Headers, Cookie TTL, GPC, CNAME** | Yes | Partial | Extension-Scoped |
| **App Firewall & GeoIP** | **WFP Allow/Ask/Block + DB-IP GeoIP** | Basic App Filtering | SPN / Network Firewall | None |
| **UI Technology** | **Native Windows 11 Mica/Acrylic GPU (`iced`)** | Desktop .NET UI | Bundled Web/Electron UI | HTML Popup |

---

## Quick Start: Build, Test & Package From Source

### Prerequisites
- **Windows 10 or Windows 11 (x64)**
- **Rust toolchain** (`stable-x86_64-pc-windows-msvc` OR `stable-x86_64-pc-windows-gnu` with `C:\msys64\ucrt64\bin` — [`build.ps1`](build.ps1) detects both automatically!)
- **.NET Framework 4.x (`csc.exe`)** *(built into Windows)* to compile the standalone `WFS-RustGuard-Setup.exe` wizard

```powershell
# 1. Build release EXEs, run Clippy + Tests, stamp custom icons, pack Portable ZIP & Setup.exe
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Clippy -Test

# 2. Run the automated verification suite (fmt, clippy, workspace tests, UI isolation, Setup.exe round-trip)
powershell -ExecutionPolicy Bypass -File .\tests\RunTests.ps1

# 3. Launch locally in foreground dev mode (in separate terminals)
.\dist\rustguard-service.exe --console
.\dist\rustguard-ui.exe
```

> **Automated GitHub Releases & Packages:** Every push to `main` / `master` (or any `v*` tag like `v0.1.0`) triggers [`.github/workflows/release.yml`](.github/workflows/release.yml) to compile, lint, test, stamp icons, build `WFS-RustGuard-Setup.exe`, `WFS-RustGuard-Portable.zip`, `WFS-RustGuard.<version>.nupkg`, and `SHA256SUMS.txt`, publish to **GitHub Releases**, and push the NuGet package to **GitHub Packages**.

---

## Documentation & Workspace Crate Map

| Document / Path | What's Inside |
| :--- | :--- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Split-brain 3-binary architecture, WFP/WinDivert anti-loop NAT, `Send + Sync` `adblock-rust` pipeline & branding |
| [CONFIGURATION.md](CONFIGURATION.md) | `config.toml` schema, Named Pipe SDDL IPC, 24h auto-sync sources, `rustguardctl` commands & Setup CLI flags |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Dev workflow, strict crate boundaries, test gates, WinGet & NuGet packaging steps |
| [`docs/01`–`07`](docs/01-ARCHITECTURE-OVERVIEW.md) | Detailed 7-part architecture, Windows network stack, UI & open-source list specifications |
| [`manifests/`](manifests/wfs-rustguard.yaml) | Official WinGet v1.6 manifest (`wfs-rustguard.yaml`) and NuGet spec (`WFS-RustGuard.nuspec`) |
| [`installer/RustGuardSetup.cs`](installer/RustGuardSetup.cs) | Standalone dark-obsidian GUI Setup `.exe` & silent uninstaller with Start Menu/Desktop shortcuts + `RustGuardSvc` option |
| [`build.ps1`](build.ps1) & [`tests/RunTests.ps1`](tests/RunTests.ps1) | End-to-end release packager (with `PeIconStamper`) and automated test + installer round-trip verifier |
| [`assets/wfs-rustguard.ico`](assets/wfs-rustguard.ico) | Multi-res custom Neon Shield icon stamped across all EXEs, tray, windows, shortcuts & installer |
| [`crates/rustguard-core`](crates/rustguard-core/src/lib.rs) | Core config schema, flow models, profiles, Dynamic Matrix & telemetry events |
| [`crates/rustguard-ipc`](crates/rustguard-ipc/src/lib.rs) | SDDL Named Pipe server/client with COBS + `postcard` binary framing |
| [`crates/rustguard-storage`](crates/rustguard-storage/src/lib.rs) | SQLite WAL pool, schema migrations, DPAPI protection, Argon2id PIN lock & zstd snapshot cache |
| [`crates/rustguard-wfp`](crates/rustguard-wfp/src/lib.rs) | Dynamic WFP sessions, orphan sweep, self-PID anti-loop, WinDivert NAT & QUIC downgrade |
| [`crates/rustguard-dns`](crates/rustguard-dns/src/lib.rs) | Encrypted DoH/DoT/DoQ proxy, AdGuard DNS rules, Split-DNS, SafeSearch & bounded `moka` cache |
| [`crates/rustguard-filter`](crates/rustguard-filter/src/lib.rs) | `adblock-rust` (`0.13`) + extended rules, scriptlets, `lol_html` rules & 24h open-source diff updater |
| [`crates/rustguard-stealth`](crates/rustguard-stealth/src/lib.rs) | Parameter stripping, header scrubbing, cookie TTL capping, CNAME uncloak & GPC |
| [`crates/rustguard-userscript`](crates/rustguard-userscript/src/lib.rs) | Userscript/userstyle parser, `GM_*` polyfills & CSP nonce injection |
| [`crates/rustguard-proxy`](crates/rustguard-proxy/src/lib.rs) | DPAPI Root CA, non-destructive SNI peek, HTTPS MITM proxy, streaming HTML filter & pin bypass learner |
| [`crates/rustguard-firewall`](crates/rustguard-firewall/src/lib.rs) | Windows app discovery, DB-IP GeoIP/ASN resolver & per-app `Allow / Ask / Block` compiler |
| [`crates/rustguard-service`](crates/rustguard-service/src/lib.rs) | Privileged Windows Service (`LocalSystem`) & `--console` runner orchestrating all subsystems |
| [`crates/rustguard-ui`](crates/rustguard-ui/src/lib.rs) | Native `iced` + `wgpu` Mica/Acrylic GUI, spring animations, `Ctrl+K` palette & branded tray |
| [`crates/rustguard-cli`](crates/rustguard-cli/src/lib.rs) | `rustguardctl.exe` headless CLI, shell completions & Browser Native Messaging host |

---

## Author & Contributors

- **HAZK** ([@fruitsaladwindowsai-zammy](https://github.com/fruitsaladwindowsai-zammy)) — Creator & Maintainer (`fruitsaladzammywindowsai@gmail.com`)

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and the live [GitHub Contributors graph](https://github.com/fruitsaladwindowsai-zammy/WFS-RustGuard/graphs/contributors).

<p align="center">
  Built for Windows humans who refuse to trade half a gigabyte of RAM just to browse without tracker clutter. 🚀<br />
  <sub>Dual-licensed MIT OR Apache-2.0 © 2026 HAZK (<a href="https://github.com/fruitsaladwindowsai-zammy">@fruitsaladwindowsai-zammy</a>) — see <a href="LICENSE-MIT">LICENSE-MIT</a> &amp; <a href="LICENSE-APACHE">LICENSE-APACHE</a>.</sub>
</p>

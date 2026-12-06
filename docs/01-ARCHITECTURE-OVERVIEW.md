# 01 — System Architecture Overview

## 1. Design Philosophy

**WFS-RustGuard** (`RustGuard`) combines four traditionally separate desktop security products into one cohesive, memory-safe Rust system:

1. **System-Wide Ad & Content Filter** (AdGuard for Windows + uBlock Origin parity): HTTPS MITM inspection, network/cosmetic/HTML/scriptlet/header filtering, userscripts, and userstyles across every browser and desktop app.
2. **Encrypted DNS & Privacy Router** (AdGuard DNS + NextDNS + Control D parity): Local high-throughput DNS proxy with DoH/DoT/DoQ/DNSCrypt, split-horizon DNS, custom rewrites, CNAME uncloaking, and anti-bypass enforcement.
3. **Application Firewall & Telemetry Blocker** (Safing Portmaster + Simplewall parity): WFP-backed per-app outbound/inbound rules, interactive "Ask" connection prompts, GeoIP/ASN filtering, and curated OS/app telemetry blocking.
4. **Live Network Telemetry & Visual Control** (Little Snitch + GlassWire + Apple-grade UI): Real-time flow inspection, interactive analytics, network profile auto-switching (Public Wi-Fi / Home / Work), and a GPU-accelerated Windows 11 Mica/Acrylic native UI.

---

## 2. Two-Process Security Architecture

Running a packet filter and HTTPS Root CA inside a GUI process expands the attack surface and fails under Windows UAC isolation. RustGuard enforces a strict privilege boundary:

```text
+-----------------------------------------------------------------------------+
|  Interactive User Session (Unprivileged Standard User)                      |
|                                                                             |
|  +----------------------------------+    +-------------------------------+  |
|  |  rustguard-ui (Iced + wgpu)      |    |  rustguard-cli (rustguardctl) |  |
|  |  - Mica/Acrylic DWM Window       |    |  - Headless scriptable CLI    |  |
|  |  - 60-144Hz Spring Animations    |    |  - Diagnostics & cert export  |  |
|  |  - System Tray + Windows Toasts  |    +---------------+---------------+  |
|  +----------------+-----------------+                    |                  |
|                   |                                      |                  |
|                   +------------------+-------------------+                  |
|                                      |                                      |
|                     Named Pipe: \\.\pipe\rustguard-ipc                      |
|                     (SDDL: SYSTEM + Administrators + Interactive User)      |
+--------------------------------------|--------------------------------------+
                                       |
+--------------------------------------|--------------------------------------+
|  Windows Service Session 0 (NT AUTHORITY\SYSTEM / NT SERVICE\RustGuardSvc)  |
|                                                                             |
|  +-----------------------------------------------------------------------+  |
|  |                        rustguard-service                              |  |
|  |                                                                       |  |
|  |  +-------------------+   +-------------------+   +-----------------+  |  |
|  |  |  rustguard-wfp    |   |  rustguard-dns    |   | rustguard-proxy |  |  |
|  |  |  - WFP Sublayers  |   |  - Local :53      |   | - TLS MITM      |  |  |
|  |  |  - App Firewall   |   |  - DoH/DoT/DoQ    |   | - lol_html      |  |  |
|  |  |  - WinDivert Flow |   |  - Split-DNS      |   | - DPI Bypass    |  |  |
|  |  +---------+---------+   +---------+---------+   +--------+--------+  |  |
|  |            |                       |                      |           |  |
|  |            +-----------+-----------+----------------------+           |  |
|  |                        |                                              |  |
|  |  +---------------------v-------------------------------------------+  |  |
|  |  |              Decision & Policy Core                             |  |  |
|  |  |  rustguard-filter | rustguard-stealth | rustguard-userscript    |  |  |
|  |  |  rustguard-firewall (GeoIP/ASN, App Profiles, Ask-Queue)        |  |  |
|  |  +---------------------+-------------------------------------------+  |  |
|  |                        |                                              |  |
|  |  +---------------------v-------------------------------------------+  |  |
|  |  |              rustguard-storage                                  |  |  |
|  |  |  SQLite (WAL) Telemetry | Atomic TOML Config | DPAPI Root CA    |  |  |
|  |  |  zstd + rkyv Precompiled Filter Snapshots                       |  |  |
|  |  +-----------------------------------------------------------------+  |  |
|  +-----------------------------------------------------------------------+  |
+-----------------------------------------------------------------------------+
```

### Why This Split Matters
- **Always-On Protection at Minimal RAM**: Closing `rustguard-ui` tears down the `wgpu` swapchain and window state, leaving only a tiny **< 5 MB** tray stub (or zero UI process) while `rustguard-service` protects the entire system at **≤ 25 MB idle RSS** and **< 0.3% idle CPU**.
- **Zero-UAC Day-to-Day UX**: After initial service installation, standard users can view live stats, pause protection, or toggle rules (unless Parental/Admin Lock is enabled, in which case `rustguard-service` verifies an Argon2id PIN or Windows Hello token before mutating protected state).
- **Fault Isolation**: If `rustguard-ui` crashes or GPU drivers reset, network filtering continues uninterrupted.

---

## 2.1 Ultra-Low RAM & CPU Engineering Architecture

To outperform commercial C++/C#/Electron suites (often 150–400 MB RAM), every subsystem follows strict memory and CPU discipline:

| Optimization Technique | Where Applied | Impact |
| :--- | :--- | :--- |
| **Packed Binary Filter Snapshots (`rkyv` + `zstd` / `adblock` serialized engine)** | `rustguard-filter` | Eliminates 100k+ heap-allocated `String`/`Vec` AST nodes; cold load `< 100ms`, saves 60–120 MB RAM |
| **String Interning (`lasso`) & Compact `u32` Handles** | `rustguard-filter`, `rustguard-firewall`, `rustguard-dns` | Deduplicates repeated domains, filter list IDs, and app paths across telemetry and rule tables |
| **Aho-Corasick / Bloom Fast-Reject Pre-Filter** | `rustguard-filter`, `rustguard-stealth` | Rejects ~90% of clean URLs/headers in nanoseconds before evaluating regexes or full rules |
| **Pooled Packet & Rewrite Buffers (`BytesMut` / `bytes` pool)** | `rustguard-wfp`, `rustguard-proxy` | Zero heap allocation per WinDivert packet or HTTP header parse on steady-state traffic |
| **Bounded Tokio Worker Pool (`min(cores, 4)`) + Single Packet Thread** | `rustguard-service` | Avoids 16+ idle thread stacks (~32 MB saved on high-core CPUs) and minimizes context-switch cache thrashing |
| **Zero-Copy Binary Splice** | `rustguard-proxy` | Skips decompression & `lol_html` completely for video, audio, images, fonts, archives, and WebSocket payloads |
| **Read-Only `memmap2` GeoIP & Safe Browsing DB** | `rustguard-firewall`, `rustguard-filter` | OS pages paged on demand with near-zero private RSS |
| **SQLite Bounded Cache (`cache_size = -2000`) & 1s Batch Flush** | `rustguard-storage` | Caps DB RAM at 2 MB and turns thousands of flow events into 1 sequential WAL transaction/sec |
| **Tray-Only UI Hibernate** | `rustguard-ui` | Closing window destroys `wgpu` surface/textures (`< 5 MB` tray RSS, 0% GPU/CPU); tray click recreates window in `< 80ms` |

---

## 2.2 Browser Blocking Modes (Without Extensions & With Extensions)

RustGuard works seamlessly whether the user installs **zero browser extensions** or prefers pairing with **uBlock Origin / AdGuard Browser Assistant**:

1. **Extensionless Mode (Default — Zero Extensions Required)**:
   - Blocks all network ads, trackers, video/YouTube pre-roll & mid-roll ads, popups, and telemetry across **every** browser and desktop app via DNS + HTTPS MITM + `lol_html` streaming injection of cosmetic CSS (`##`), Extended CSS (`#?#`), AdGuard/uBO scriptlets (`##+js`), HTML stripping (`$$`), and built-in privacy userscripts.
   - Downgrades browser QUIC/HTTP3 (UDP/443) cleanly to HTTP/2 over TLS/TCP so zero browser ads bypass MITM inspection.
   - Optional CSP-safe **In-Page Floating Assistant** gives right-click/overlay element blocking without installing any browser extension.
2. **With-Extension Companion & Coexistence Mode**:
   - **Coexistence Mode (Per-Browser Toggle)**: When a user already runs an extension like uBlock Origin in a specific browser, RustGuard can automatically skip redundant HTML cosmetic/scriptlet `lol_html` rewriting for that browser process (`Network + DNS + Stealth + Firewall Only`), cutting proxy CPU/RAM usage by >60% while still protecting all other browsers, Electron apps, and OS traffic.
   - **Native Messaging Companion (`rustguardctl --native-messaging`)**: Optional lightweight WebExtension bridge for Chromium/Firefox allowing in-browser right-click "Block Element with RustGuard", instant per-tab whitelist, and live block counter badge backed by `rustguard-service`.

---

## 3. End-to-End Packet & Request Lifecycle

```mermaid
flowchart TD
    App["Windows Application (Browser / Desktop App)"] -->|"1. DNS Query (UDP/TCP 53, DoT 853)"| WFP["WFP + WinDivert Interceptor"]
    App -->|"2. Outbound Connect (TCP 80/443, UDP 443)"| WFP

    WFP -->|"App Auth Check (ALE_AUTH_CONNECT)"| FW{"Firewall Engine"}
    FW -->|"Block (App/GeoIP/Telemetry)"| Drop["DROP + Log Event"]
    FW -->|"Ask Mode (First Seen)"| Ask["Hold / Queue Toast Prompt -> User Decision"]
    FW -->|"Allow"| FlowType{"Traffic Type?"}

    FlowType -->|"DNS (Port 53 / Anti-Bypass 853)"| DNS["rustguard-dns (:53 Proxy)"]
    DNS -->|"Match DNS Blocklist / Parental"| NullIP["Return 0.0.0.0 / NXDOMAIN / REFUSED"]
    DNS -->|"Match Split-DNS / Rewrite"| LocalRes["Rewrite / Forward LAN DNS"]
    DNS -->|"Clean Query"| UpDNS["Encrypted Upstream (DoH / DoT / DoQ / DNSCrypt)"]
    UpDNS -->|"Record CNAME Chain"| CNAME["CNAME Uncloak Cache"]

    FlowType -->|"HTTPS Port 443 (QUIC/UDP)"| QUIC{"Browser App?"}
    QUIC -->|"Yes (Downgrade HTTP/3 -> HTTP/2)"| DropQ["Reject QUIC so Browser uses TLS/TCP"]
    QUIC -->|"No (Non-Browser)"| PassUDP["Bypass or SNI-Check"]

    FlowType -->|"TCP 80 / 443"| Bypass{"App/Domain/Pinned Bypass?"}
    Bypass -->|"Yes (Direct Tunnel)"| Direct["Direct TCP + Optional ClientHello DPI Split"]
    Bypass -->|"No (Inspect)"| Proxy["rustguard-proxy (Local Transparent MITM)"]

    Proxy -->|"TLS Handshake (SNI + Leaf Cert)"| FilterReq{"Filter + Stealth Request Check"}
    FilterReq -->|"Blocked URL / Tracker"| BlockResp["Return 204 / 403 / Empty Stub / Redirect Resource"]
    FilterReq -->|"Allowed"| ScrubReq["Strip Tracking Params, Referer, X-Client-Data, Cookie Rules"]
    ScrubReq -->|"Upstream TLS"| Origin["Origin Server"]

    Origin -->|"Response Stream"| RespType{"Content-Type Filterable?"}
    RespType -->|"Binary / Video / Download"| ZeroCopy["Zero-Copy Stream Pass-Through"]
    RespType -->|"HTML / JS / CSS / JSON"| Decomp["Stream Decompress (gzip/br/zstd)"]
    Decomp -->|"lol_html Streaming Rewriter"| Rewrite["Inject Cosmetic CSS, Scriptlets, Userscripts, $$ HTML Strip"]
    Rewrite -->|"Re-compress & Update CSP Nonce"| App
```

---

## 4. IPC Protocol Design (`rustguard-ipc`)

Communication between `rustguard-service` and `rustguard-ui` / `rustguard-cli` uses a bidirectional Windows Named Pipe (`\\.\pipe\rustguard-ipc`):

- **Framing**: 4-byte little-endian `u32` payload length + `postcard` (or `bincode`) binary serialized `IpcEnvelope` (max frame 16 MiB).
- **Channels over one connection (multiplexed by `correlation_id: u64`)**:
  1. **RPC Request/Response**: `GetStatus`, `SetProtectionMode`, `SwitchProfile`, `UpsertFirewallRule`, `ResolveAskPrompt`, `TestFilterRule`, `InstallRootCa`, `BenchmarkDns`, `UpdateFiltersNow`, `AuthenticateLock`.
  2. **High-Throughput Telemetry Event Stream (`correlation_id = 0`)**: Push notifications pushed into a bounded lock-free ring buffer inside the service (coalesced every 100ms or 64 events so the UI never stalls during torrenting/heavy page loads).
- **Security (SDDL)**:
  - Named pipe DACL grants `GENERIC_READ | GENERIC_WRITE` to `SY` (LocalSystem), `BA` (Built-in Administrators), and `IU` (Interactive Users) — optionally restricted to `BA` only when Admin-Lock mode is active.
  - Sensitive RPC mutations (`UpdateSettings`, `DisableProtection`, `ExportCa`, `ModifyParental`) require an active unlocked session token when Lock Mode is enabled.

---

## 5. Crash Recovery & Network Fail-Safety

A system-wide filter must **never** leave a user without internet if the service crashes, updates, or is killed via Task Manager:

1. **Dynamic WFP Sessions (`FWPM_SESSION_FLAG_DYNAMIC`)**:
   - All temporary redirect and inspection WFP filters live inside a dynamic WFP session handle owned by `rustguard-service`.
   - If `rustguard-service.exe` crashes or is terminated, the Windows kernel **automatically purges** dynamic WFP filters immediately, restoring direct connectivity.
2. **Optional Boot-Time / Persistent Lockdown**:
   - Only if the user explicitly enables **"Strict Boot Firewall / Kill-Switch"** do we register persistent (`!DYNAMIC`) WFP rules, paired with a Windows Service failure recovery action (`Restart the Service` after 1s) and a standalone emergency reset command `rustguardctl wfp-reset`.
3. **WinDivert Safe Teardown**:
   - On `SERVICE_CONTROL_STOP` / `SERVICE_CONTROL_SHUTDOWN`, the service closes the WinDivert handle first (immediately halting packet diversion), drains active proxy connections gracefully up to a 1500ms deadline, flushes SQLite WAL checkpoint, and exits cleanly.
4. **Startup Orphan Sweeper**:
   - On service startup, before registering new rules, `rustguard-wfp` scans our deterministic Provider GUID (`RUSTGUARD_PROVIDER_GUID`) and cleans up any stale sublayers/filters from an unclean previous run.

---

## 6. Storage & Caching Architecture (`rustguard-storage`)

| Data Category | Engine / Format | Location (`%ProgramData%\RustGuard\`) | Notes |
| :--- | :--- | :--- | :--- |
| **Core Configuration** | Atomic TOML (`config.toml`) | `config\config.toml` | Written via `tempfile` + `FlushFileBuffers` + atomic rename; versioned schema migrations |
| **Firewall & App Rules** | SQLite (WAL) | `data\rustguard.db` | Indexed by `app_path_hash`, `domain`, `profile_id` |
| **Telemetry & Query Log** | SQLite (WAL) + Ring Buffer | `data\telemetry.db` | Batched async inserts every 500ms; rolling retention (24h / 7d / 30d / Off) |
| **Compiled Filter Cache** | `rkyv` + `zstd` binary | `cache\filters_<profile>.bin.zst` | Sub-100ms startup load without re-parsing 500k+ EasyList/AdGuard rules |
| **Root CA Private Key** | Windows DPAPI (`CryptProtectData`) | `certs\ca.key.dpapi` | Bound to `LocalMachine` scope; never exported unencrypted to UI |
| **GeoIP / ASN DB** | Embedded / Updated MMDB | `data\GeoLite2-City-ASN.mmdb` | Memory-mapped (`memmap2`) for O(1) ~1µs IP lookups |
| **Userscripts & Styles** | Plain `.user.js` / `.user.css` + manifest | `scripts\` | SHA-256 verified metadata + sandboxed `@require` cache |

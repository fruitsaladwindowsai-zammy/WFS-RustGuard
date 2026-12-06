# 05 — Crate Specifications, Dependency DAG & Core Contracts

## 1. Workspace Dependency Graph (Acyclic)

```text
rustguard-ui ─────────┐
rustguard-cli ────────┼──▶ rustguard-ipc ──▶ rustguard-core
                      │
rustguard-service ────┼──▶ rustguard-wfp ──────┐
                      ├──▶ rustguard-dns ──────┼──▶ rustguard-core
                      ├──▶ rustguard-proxy ────┤
                      │     ├──▶ rustguard-filter
                      │     ├──▶ rustguard-stealth
                      │     └──▶ rustguard-userscript
                      ├──▶ rustguard-firewall ─┼──▶ rustguard-storage
                      └──▶ rustguard-storage ──┘
```

**Strict Rule**: `rustguard-ui` and `rustguard-cli` **only** depend on `rustguard-core`, `rustguard-ipc`, and UI/CLI crates. They never link `windivert`, `rustguard-wfp`, `rustguard-proxy`, or `rusqlite`.

---

## 2. Crate-by-Crate Specifications & Key Crates

### 2.1 `rustguard-core`
- **Role**: Zero-IO domain models, configuration schema, telemetry event definitions, rule AST, profile definitions, and error types.
- **Dependencies**: `serde`, `thiserror`, `uuid`, `ipnet`, `chrono`, `url`.
- **Key Types**:
  - `ProtectionState` (`Active`, `Paused { until: Option<DateTime<Utc>> }`, `KillSwitchArmed`, `SilentGaming`).
  - `ProfileConfig` (`id`, `name`, `dns_upstream`, `enabled_filters`, `stealth`, `service_blocks`, `firewall_default`).
  - `FlowDecision` (`Allow`, `Block(BlockReason)`, `Redirect(RedirectTarget)`, `Modify(Vec<StealthAction>)`, `Bypass(BypassReason)`).
  - `TelemetryEvent` (`timestamp`, `flow_id`, `pid`, `app_id`, `protocol`, `host`, `url`, `action`, `matched_rule`, `filter_list_id`, `bytes_in`, `bytes_out`, `country_code`, `asn`, `cname_chain`, `latency_us`).
  - `RuleEvalContext` (`url`, `source_url`, `resource_type`, `app_exe`, `is_third_party`, `headers`).

### 2.2 `rustguard-ipc`
- **Role**: Framed Named Pipe transport (`\\.\pipe\rustguard-ipc`), SDDL security descriptor builder, RPC request/response enums, streaming telemetry subscription.
- **Dependencies**: `rustguard-core`, `tokio` (with `net` named pipes), `windows` (SDDL/Security), `postcard`, `serde`, `bytes`.
- **Contract**:
  - `IpcServer::bind(pipe_name, sddl)` -> accepts multiple concurrent GUI/CLI clients.
  - `IpcClient::connect_with_retry(pipe_name)` -> reconnects seamlessly if service restarts.
  - `IpcRequest` / `IpcResponse` enums + `TelemetryBatch(Vec<TelemetryEvent>)` server-push stream.

### 2.3 `rustguard-storage`
- **Role**: Persistence layer for config, rules, telemetry logs, DPAPI-encrypted Root CA private key, and precompiled filter snapshots.
- **Dependencies**: `rustguard-core`, `rusqlite` (`bundled`), `toml`, `zstd`, `rkyv` (or `bincode`), `argon2`, `rand`, `windows` (`CryptProtectData` / `CryptUnprotectData`), `tempfile`, `blake3`.
- **Key Guarantees**:
  - SQLite runs in `PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;`.
  - Telemetry writer batches events via `tokio::sync::mpsc` channel, flushing every 500ms or 256 events.
  - `ConfigStore::save_atomic` writes to temp file in same directory, calls `sync_all()`, and atomically replaces `config.toml`.

### 2.4 `rustguard-wfp`
- **Role**: Hybrid Windows Filtering Platform manager + WinDivert packet/flow redirector + Process attribution cache.
- **Dependencies**: `rustguard-core`, `windows` (`Win32_NetworkManagement_WindowsFilteringPlatform`, `Win32_NetworkManagement_IpHelper`, `Win32_System_Threading`), `windivert`, `dashmap`, `tokio`, `tracing`.
- **Traits & Modules**:
  - `WfpManager`: Creates dynamic WFP session, registers Provider + Sublayers, manages App Firewall rules (`ALE_AUTH_CONNECT_V4/V6`, `ALE_AUTH_RECV_ACCEPT_V4/V6`), DNS anti-bypass filters, and NetEvent listener.
  - `DivertRedirector`: Intercepts outbound DNS (port 53) & HTTP/HTTPS (ports 80/443), maintains `NatTable` (`DashMap<SocketAddr, OriginalDstMeta>`), performs checksum recalculation, handles QUIC UDP/443 downgrade, and supports DPI ClientHello splitting.
  - `ProcessCache`: Maps `(proto, local_addr, local_port)` -> `(pid, exe_path, app_hash)` via `GetExtendedTcpTable` / `GetExtendedUdpTable` with TTL cache + `QueryFullProcessImageNameW`.

### 2.5 `rustguard-dns`
- **Role**: High-performance local DNS server (`127.0.0.1:53`, `[::1]:53`) & encrypted upstream client.
- **Dependencies**: `rustguard-core`, `hickory-proto`, `hickory-server`, `hickory-resolver`, `rustls`, `quinn` (DoQ), `reqwest` (DoH), `moka`, `tokio`.
- **Capabilities**:
  - Upstreams: Plain UDP/TCP, **DoH (HTTP/2 & HTTP/3)**, **DoT**, **DoQ**, **DNSCrypt** (or dedicated `dnscrypt` wire implementation), Bootstrap resolver.
  - Rule engine: AdGuard DNS rule syntax (`||domain^`, `@@||domain^`, `$dnstype`, `$dnsrewrite=`, `$client`, `$important`, `/etc/hosts` format).
  - Features: Split-horizon DNS (suffix -> custom LAN DNS), Parental SafeSearch CNAME/A rewrite, CNAME chain extractor (feeds `rustguard-stealth` CNAME uncloaking cache), DNS latency benchmarker, LRU + negative cache + stale-while-revalidate.

### 2.6 `rustguard-filter`
- **Role**: Core content & ad-blocking engine + differential filter updater.
- **Dependencies**: `rustguard-core`, `adblock` (`adblock-rust` with `embedded-domain-resolver`/`object-pooling`), `aho-corasick`, `regex`, `reqwest`, `zstd`, `sha2`, `tokio`.
- **Capabilities**:
  - Wraps `adblock::Engine` + custom AdGuard extensions not covered natively by `adblock-rust`:
    - `$removeparam`, `$header`, `$replace`, `$csp`, `$$` HTML element removal rules, Extended CSS (`#?#` / `#$#` runtime payload injected cleanly).
    - Dynamic uBO-style Matrix (`DynamicMatrix`) evaluated prior to static engine.
    - `ScriptletLibrary`: Bundles open-source AdGuard Scriptlets / uBO scriptlets JSON/JS map.
    - `FilterUpdater`: Supports `ETag`, `If-Modified-Since`, and `Diff-Path` differential patches; compiles snapshot to `rkyv`+`zstd`.

### 2.7 `rustguard-stealth`
- **Role**: AdGuard Stealth Mode + CNAME uncloaking + Privacy request/response mutator.
- **Dependencies**: `rustguard-core`, `url`, `moka`, `regex`, `dashmap`.
- **Capabilities**:
  - URL query tracking parameter stripper (built-in comprehensive list + `$removeparam` integration).
  - `Referer` trimming/hiding on cross-origin requests.
  - `X-Client-Data` and tracking header removal; User-Agent / `Sec-CH-UA` masking.
  - `Cookie` / `Set-Cookie` 3rd-party blocking & 1st-party TTL capping.
  - CNAME uncloaking lookup: checks if request host resolves via CNAME to a known 3rd-party tracker domain!
  - Anti-fingerprinting JS shim generator (WebRTC IP leak guard, Canvas/WebGL/Audio noise, `sendBeacon` / `<a ping>` blocking, Push/Geolocation block).

### 2.8 `rustguard-userscript`
- **Role**: Built-in Userscript & Userstyle manager + runtime injector.
- **Dependencies**: `rustguard-core`, `regex`, `url`, `reqwest`, `sha2`, `tokio`.
- **Capabilities**:
  - Parses `==UserScript==` (`@name`, `@namespace`, `@version`, `@match`, `@include`, `@exclude`, `@run-at`, `@grant`, `@require`, `@resource`, `@updateURL`).
  - Parses `==UserStyle==` (`@-moz-document` domain/url-prefix/regexp matching).
  - Compiles matching scripts/styles per URL into CSP-nonce-compatible `<script>` / `<style>` payloads + `GM_*` bridge (using a per-session random local loopback endpoint `/__rg_gm__/<token>` for `GM_xmlhttpRequest` & `GM_getValue`/`GM_setValue`).

### 2.9 `rustguard-proxy`
- **Role**: Local transparent HTTP/1.1, HTTP/2, WebSocket & HTTPS MITM engine.
- **Dependencies**: `rustguard-core`, `rustguard-filter`, `rustguard-stealth`, `rustguard-userscript`, `hyper` (`1.x`), `hyper-util`, `http-body-util`, `tokio-rustls`, `rustls`, `rustls-platform-verifier`, `rcgen`, `lol_html`, `async-compression` (`gzip`, `deflate`, `brotli`, `zstd`), `tokio-socks`, `moka`, `tokio`.
- **Capabilities**:
  - `LazyConfigAcceptor` SNI + ALPN peeking before handshake.
  - Auto-bypass pinned-cert failure learning.
  - Streaming `lol_html` HTML rewriter + CSP nonce injection.
  - Split-tunnel SOCKS5/HTTP upstream proxy routing per app/domain.
  - Strict-blocking interstitial HTML page with HMAC-signed "Proceed once" token.

### 2.10 `rustguard-firewall`
- **Role**: Application discovery, PE icon & Authenticode metadata extraction, GeoIP/ASN resolver, telemetry blocker profiles, network context detector.
- **Dependencies**: `rustguard-core`, `rustguard-storage`, `maxminddb`, `memmap2`, `windows` (`Win32_UI_Shell`, `Win32_Security_WinTrust`, `Win32_Networking_NetworkListManager`), `image`, `dashmap`.
- **Capabilities**:
  - Extracts app icons (`SHGetFileInfoW` / `ExtractIconExW` -> RGBA PNG bytes cached on disk) and PE `FileDescription` / `CompanyName` + Authenticode signer verification (`WinVerifyTrust`).
  - `GeoResolver`: Maps remote IP -> `(CountryISO, CountryName, ASN, OrgName, ParentCompany)`.
  - `NetworkMonitor`: Watches Windows `INetworkListManager` events for Wi-Fi SSID / Gateway changes -> triggers automatic Profile switch (Home / Work / Public Wi-Fi).
  - `AskQueue`: Holds pending `Ask`-mode flows up to configurable timeout, sends interactive Toast event to UI, resumes or drops immediately upon user answer.

### 2.11 `rustguard-service`
- **Role**: Windows Service executable (`rustguard-service.exe`) orchestrating all subsystems.
- **Dependencies**: `windows-service`, `tokio`, `tracing`, `tracing-appender`, plus all backend crates above.
- **Responsibilities**:
  - Builds a bounded Tokio runtime (`worker_threads = min(available_parallelism, 4)`) so idle thread stacks stay minimal while keeping WinDivert on a dedicated pinned thread.
  - Registers SCM handler (`Start`, `Stop`, `Shutdown`, `ParamChange`, `NetBindAdd/Remove`).
  - Runs startup orphan WFP cleanup, initializes Storage/Certs, starts DNS, Proxy, WFP/WinDivert, IPC Server, and background Filter/GeoIP scheduler.
  - Monitors Fullscreen/Gaming state (`SHQueryUserNotificationState`) to toggle Silent Mode cleanly.

### 2.12 `rustguard-ui`
- **Role**: Pure-Rust native Windows 11 desktop application (`rustguard-ui.exe`).
- **Dependencies**: `rustguard-core`, `rustguard-ipc`, `iced` (`wgpu`, `canvas`, `svg`, `tokio`, `advanced`), `windows` (`DwmSetWindowAttribute`, `SetWindowSubclass`, `ToastNotificationManager`, `UserConsentVerifier`), `raw-window-handle`, `tray-icon`, `muda`, `tokio`, `tracing`.
- **Modules**:
  - `window_win32.rs`: Mica/Acrylic DWM setup, `WM_NCHITTEST` snap-layout support, theme listener.
  - `animation.rs`: Critically-damped spring physics + `AnimationCoordinator`.
  - `theme.rs`: Apple-inspired Fluent 2 Dark/Light design tokens.
  - `components/`: Custom rounded cards, animated toggle switch, segmented pill, protection orb, sparkline/donut/map `Canvas` widgets, virtualized log table, `Ctrl+K` command palette, slide-over drawer.
  - `views/`: All 9 views specified in `docs/04-UI-UX-DESIGN-SYSTEM.md`.
  - `tray.rs` & `notifications.rs`: System tray menu + interactive Windows Toasts.

### 2.13 `rustguard-cli`
- **Role**: Fast CLI binary (`rustguardctl.exe`) for headless control, scripting, Browser Native Messaging host, CI smoke testing, and emergency recovery.
- **Dependencies**: `rustguard-core`, `rustguard-ipc`, `clap` (`derive`), `tokio`, `comfy-table` (or clean tabular output), `serde_json`.
- **Subcommands**: `status`, `pause`, `resume`, `profile <name>`, `dns benchmark`, `filter update`, `filter test <url>`, `firewall list|allow|block`, `cert install|status|export`, `wfp-reset`, `logs --follow --json`, `--native-messaging` (Chromium/Firefox Native Messaging stdio bridge for optional browser extension).

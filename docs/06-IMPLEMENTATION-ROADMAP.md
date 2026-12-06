# 06 — Phased Implementation Roadmap (For Claude Code Execution)

Execute phases **strictly in order**. Each phase must pass its **Verification Gate** (`cargo check`, `cargo clippy -- -D warnings`, `cargo test`, plus phase-specific tests) before starting the next phase.

---

## Phase 0 — Workspace Scaffolding & Engineering Foundation
- **Goal**: Initialize the Cargo virtual workspace, lint rules, CI/dev scripts, and shared error/config foundations.
- **Deliverables**:
  - Root `Cargo.toml` with `[workspace]`, `resolver = "2"`, shared `[workspace.dependencies]`, and release LTO profile (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`).
  - Stub crates for all 13 workspace members with strict acyclic dependency graph matching `docs/05-CRATE-SPECIFICATIONS.md`.
  - `rustguard-core` complete domain models (`ProtectionState`, `ProfileConfig`, `FlowDecision`, `TelemetryEvent`, `AppRule`, `DnsUpstreamConfig`).
  - `rustguard-storage` atomic TOML config store, SQLite WAL migrations (`rusqlite`), DPAPI helper (`CryptProtectData`/`CryptUnprotectData`), and Argon2id PIN hasher.
- **Verification Gate**:
  - `cargo check --workspace --all-targets` passes.
  - `cargo clippy --workspace --all-targets -- -D warnings` passes.
  - Unit tests for atomic config save/load, SQLite schema migration, and DPAPI round-trip pass on Windows.

---

## Phase 1 — IPC Protocol & Windows Service Skeleton
- **Goal**: Establish the two-process boundary between `rustguard-service` and `rustguard-ui`/`rustguard-cli`.
- **Deliverables**:
  - `rustguard-ipc`: Framed Named Pipe server/client (`\\.\pipe\rustguard-ipc`), SDDL security descriptor builder, `IpcRequest`/`IpcResponse` RPC, multiplexed `TelemetryBatch` push stream.
  - `rustguard-service`: Windows Service (`windows-service`) registration (`install`/`uninstall`/`--console` dev mode for easy debugging without SCM!), graceful shutdown signal handling, structured `tracing` rolling file logs.
  - `rustguard-cli`: Initial `rustguardctl status`, `rustguardctl pause`, `rustguardctl resume`, `rustguardctl logs --follow`.
- **Verification Gate**:
  - Integration test spinning up in-process Named Pipe server + client verifying concurrent RPCs, telemetry broadcast, and disconnect/reconnect recovery.
  - `--console` mode starts cleanly and responds to `rustguardctl status`.

---

## Phase 2 — Encrypted DNS Proxy (`rustguard-dns`)
- **Goal**: Build a fast local DNS server supporting encrypted upstreams, AdGuard DNS rules, split-DNS, and SafeSearch.
- **Deliverables**:
  - `hickory-server` UDP/TCP listener on configurable local bind (`127.0.0.1:53` / fallback port in unprivileged test mode).
  - Upstream clients: Plain UDP/TCP, **DoH**, **DoT**, **DoQ** (`quinn`), **DNSCrypt**, plus bootstrap DNS & latency benchmarker.
  - AdGuard DNS syntax parser (`||domain^`, `@@`, `$dnstype`, `$dnsrewrite`, `$client`, hosts file).
  - Split-horizon DNS suffix routing + Parental SafeSearch CNAME/IP rewrites.
  - LRU + negative cache + CNAME chain extraction callback.
- **Verification Gate**:
  - Unit tests for AdGuard DNS rule evaluation, `$dnsrewrite`, SafeSearch rewrites, and split-DNS routing.
  - Local loopback integration test querying DoH/DoT mock/live upstream and verifying cache hit latency < 0.5ms.

---

## Phase 3 — AdGuard Filter Engine, Stealth Mode & Userscripts
- **Goal**: Implement content filtering, extended CSS, scriptlets, Stealth Mode privacy mutators, and Userscript/Userstyle engines.
- **Deliverables**:
  - `rustguard-filter`: `adblock-rust` integration, custom AdGuard modifiers (`$removeparam`, `$header`, `$replace`, `$csp`, `$$`), uBO-style `DynamicMatrix`, differential filter updater (`Diff-Path` + `zstd` + `rkyv` precompiled snapshot cache), and daily **24h automatic `UpdateScheduler`** syncing `FiltersRegistry`, `HostlistsRegistry`, `uAssets`, `Scriptlets`, `HaGeZi`, `safing/intel-data`, `cname-trackers`, `TrackerDB`, and `DB-IP Lite` `.mmdb` (see `docs/07-OPENSOURCE-LISTS-AND-DATABASES.md`).
  - `rustguard-stealth`: Tracking param stripper, Referer sanitizer, Cookie 3rd-party/TTL rules, `X-Client-Data` & UA masking, CNAME uncloaking lookup, anti-fingerprinting JS stub library.
  - `rustguard-userscript`: `==UserScript==` / `==UserStyle==` parser, `@match`/`@include`/`@exclude` matcher, `GM_*` polyfills, update checker, bundled privacy userscripts.
- **Verification Gate**:
  - Comprehensive rule-matching test suite covering EasyList, AdGuard syntax (`$important`, `$badfilter`, `$removeparam`, `$replace`, `$$`, `##+js`), dynamic matrix precedence, and CNAME uncloaking.
  - Benchmark test proving filter engine cold-load from `rkyv+zstd` snapshot < 150ms and per-URL match < 50µs.

---

## Phase 4 — HTTPS MITM Proxy & Streaming HTML Rewriter (`rustguard-proxy`)
- **Goal**: Build the local transparent HTTP/1.1, HTTP/2, WebSocket, and TLS MITM proxy with `lol_html` rewriting and auto-bypass.
- **Deliverables**:
  - `rcgen` Root CA generator + DPAPI key persistence + Windows `ROOT` Store & Firefox Policy Registry installer/uninstaller.
  - `LazyConfigAcceptor` SNI/ALPN peek + `moka` leaf cert LRU cache + zero-copy bypass splice for excluded/banking domains.
  - Automatic certificate-pinning failure detector & learned bypass cache.
  - `hyper` 1.x + `lol_html` streaming HTML rewriter: injects cosmetic CSS, scriptlets, stealth JS, userscripts, strips `$$` elements, updates `Content-Security-Policy` nonces cleanly, and skips binary media streams zero-copy.
  - Strict-blocking interstitial HTML page with signed "Proceed once" token + split-tunnel SOCKS5/HTTP upstream proxy + ClientHello DPI splitting.
- **Verification Gate**:
  - Integration test with local mock HTTPS origin server + MITM proxy + client trusting ephemeral Root CA:
    - Verifies **Extensionless Mode** blocks ad URLs (`204`/redirect stub), injects cosmetic `<style>` + scriptlet (`##+js`) into HTML, strips tracking param `?utm_source=x`, updates CSP nonce, leaves binary streams zero-copy untouched, and splices pinned/excluded domains without MITM.
    - Verifies **Extension Coexistence Mode** skips HTML decompression/`lol_html` rewriting for a flagged browser while still enforcing network URL blocking and Stealth header/param rules.

---

## Phase 5 — Windows WFP Firewall, WinDivert Redirect & GeoIP (`rustguard-wfp`, `rustguard-firewall`)
- **Goal**: Connect Windows network traffic into RustGuard safely with full app attribution, firewall control, and anti-bypass DNS.
- **Deliverables**:
  - `rustguard-wfp`: Dynamic WFP session, Provider/Sublayer registration, atomic `FwpmTransaction*` updates, App Firewall filters (`ALE_AUTH_CONNECT/RECV_ACCEPT`), DNS anti-bypass sublayer, startup orphan sweeper, and `rustguardctl wfp-reset`.
  - `rustguard-wfp::divert`: WinDivert NAT redirector for DNS (port 53) & HTTP/HTTPS (80/443), PID attribution via `GetExtendedTcpTable`/`UdpTable`, self-traffic anti-loop guard, IPv4+IPv6 dual-stack, QUIC UDP/443 downgrade for filtered browsers.
  - `rustguard-firewall`: Windows installed/UWP app discovery, PE icon + Authenticode extraction, GeoLite2 MMDB lookup, curated OS/app telemetry profiles, Interactive `Ask`-mode hold queue, Windows `INetworkListManager` profile auto-switcher.
- **Verification Gate**:
  - Non-privileged unit tests for NAT table, GeoIP MMDB lookup, PE metadata parser, and WFP filter builder.
  - Privileged (`--ignored`) Windows smoke test: verify dynamic WFP session cleans up 100% of filters on process exit, `curl` HTTPS flows route through MITM proxy without loop, and DNS anti-bypass blocks direct UDP/53 outside service.

---

## Phase 6 — Native Windows 11 Iced UI & Spring Animation System (`rustguard-ui`)
- **Goal**: Build the Apple-inspired, Mica/Acrylic, 60–144 FPS animated native desktop app.
- **Deliverables**:
  - `window_win32.rs`: `DwmSetWindowAttribute` (Mica / Mica Alt / Acrylic / Dark mode / Rounded corners) + `WM_NCHITTEST` custom titlebar & Windows 11 Snap Layouts.
  - `animation.rs`: Critically-damped spring physics (`SPRING_SNAPPY`, `SPRING_SMOOTH`, `SPRING_GENTLE`) with zero-idle `AnimationCoordinator`.
  - `components/`: Protection Orb, animated sidebar capsule, Apple toggle switches, segmented controls, `wgpu` Canvas sparklines & donut chart, virtualized log table, slide-over inspector drawer, `Ctrl+K` Command Palette.
  - All 9 views (`Dashboard`, `Filtering Log`, `Ad & Privacy Filters`, `DNS & Profiles`, `App Firewall & Split Tunnel`, `Network Map & Analytics`, `Userscripts & Userstyles`, `Parental Control & Security`, `Settings & Diagnostics`).
  - `tray-icon` menu + native Windows Toast notifications (including interactive Firewall `[Allow] / [Block]` toast buttons) + Windows Hello (`UserConsentVerifier`) lock dialog.
- **Verification Gate**:
  - UI launches cleanly with Mica backdrop, snaps natively on Windows 11, renders 60+ FPS during transitions, drops to 0% idle CPU/GPU when settled, drops to `< 5 MB` RSS when closed to tray, and drives all controls against live `rustguard-service` over Named Pipes.

---

## Phase 7 — Full Feature Integration & Edge-Case Hardening
- **Goal**: Wire all cross-cutting features (Service Quick Toggles, Gaming/Fullscreen Silent Mode, Encrypted Backup/Export, Dynamic Filtering Matrix, Rule Debugger, Diagnostics ZIP).
- **Deliverables**:
  - End-to-end verification of every item in `docs/02-FEATURE-MATRIX.md`.
  - Memory & throughput profiling (strict targets: **≤ 25 MB** idle `rustguard-service` RSS with default lists, **≤ 45 MB** active RSS, **< 5 MB** tray-hibernated UI RSS, **< 0.3%** idle CPU, **< 1.5 ms** added median HTTPS proxy latency, 0 memory leaks over 1h soak test).
  - Browser matrix verification: verify full ad blocking in **Extensionless Mode** (clean Chrome/Edge/Firefox with zero extensions) AND **Coexistence Mode** (with uBlock Origin installed), plus optional `rustguardctl --native-messaging` companion flow.
  - Stress tests: 500 concurrent HTTPS streams, rapid network adapter switches (Wi-Fi <-> Ethernet <-> VPN), IPv6-only & dual-stack environments.

---

## Phase 8 — Packaging, Installer & Open-Source Release Readiness
- **Goal**: Produce clean Windows distribution & developer experience.
- **Deliverables**:
  - WiX Toolset v4 (`.wxs`) / Inno Setup installer script: installs `rustguard-service.exe`, `rustguard-ui.exe`, `rustguardctl.exe`, `WinDivert64.sys`, registers Windows Service with failure recovery, creates Start Menu shortcut, and cleanly removes WFP filters & Root CA on uninstall.
  - `LICENSE-MIT`, `LICENSE-APACHE`, `README.md`, `CONTRIBUTING.md`, GitHub Actions Windows CI workflow (`.github/workflows/windows-ci.yml`).
- **Verification Gate**:
  - Clean install -> protect -> browse -> uninstall cycle on fresh Windows 11 VM leaves zero orphaned WFP filters, zero orphaned service entries, and clean network connectivity.

# WFS-RustGuard Architecture Guide

> **Deep dive into how WFS-RustGuard achieves full-stack Windows ad blocking, encrypted DNS, and per-app firewalling inside a ~22 MB Rust daemon — with zero Electron, zero Chromium, and zero UI RAM tax when tucked into the tray.**

For the multi-part specification series, also browse [`docs/01-ARCHITECTURE-OVERVIEW.md`](docs/01-ARCHITECTURE-OVERVIEW.md) through [`docs/07-OPENSOURCE-LISTS-AND-DATABASES.md`](docs/07-OPENSOURCE-LISTS-AND-DATABASES.md).

---

## 1. The Split-Brain Three-Binary Design

Running a privileged network packet interceptor and a rich GPU UI in the same process is both a security liability and a RAM sink. WFS-RustGuard splits responsibility across three tightly scoped executables communicating over an **SDDL-hardened Windows Named Pipe (`\\.\pipe\rustguard_ipc`)** using compact **COBS-framed `postcard` binary serialization**:

| Binary | Privilege | Role | Design Target / Footprint |
| :--- | :--- | :--- | :--- |
| **`rustguard-service.exe`** | `LocalSystem` SCM Service | WFP firewall, WinDivert NAT, Encrypted DNS, MITM proxy, Stealth, Filter compiler, SQLite/zstd storage | **<= 25 MB idle RSS** / **<= 45 MB active** |
| **`rustguard-ui.exe`** | Standard User Desktop | Native `iced` + `wgpu` Mica/Acrylic GUI, spring animations, `Ctrl+K` Command Palette, System Tray | **< 5 MB / 0% GPU** when hidden to tray |
| **`rustguardctl.exe`** | Standard User CLI | Headless control (`status`, `pause`, `dns`, `filter`, `cert`, `logs`, `wfp-reset`), Browser Native Messaging host, shell completions | **~2.3 MB binary**, sub-10ms RPC |

### Hard Crate Boundary Isolation
`rustguard-ui` and `rustguard-cli` are strictly isolated from kernel/network/database internals (`cargo tree -p rustguard-ui` forbids `rustguard-wfp`, `windivert`, `rustguard-proxy`, `rusqlite`, and `rustguard-storage`, enforced automatically in CI and `tests/RunTests.ps1`). Every mutation flows cleanly over validated IPC requests.

---

## 2. The 13 Workspace Crates

| Crate | Layer | Responsibility |
| :--- | :--- | :--- |
| `rustguard-core` | Foundation | Shared domain models (`RootConfig`, `ProfileConfig`, `FlowEvent`, `DynamicMatrix`, `TelemetryEvent`) |
| `rustguard-ipc` | Foundation | Windows Named Pipe server/client, SDDL ACLs (`LocalSystem` + interactive user SID), COBS + `postcard` framing |
| `rustguard-storage` | Foundation | SQLite WAL pool (bounded cache, zero mmap), schema migrations, DPAPI secret encryption, Argon2id PIN lock, atomic zstd filter cache with `.prev` rollback |
| `rustguard-wfp` | Network Kernel | Dynamic WFP sublayers (`SelfAllow`, `KillSwitch`, `Firewall`, `DnsLock`), crash-safe orphan sweep, WinDivert NAT table (`NatKey` -> `OriginalFlowMeta`), self-PID anti-loop cache, outbound QUIC/HTTP3 downgrade |
| `rustguard-dns` | DNS Engine | Local UDP/TCP DNS proxy forwarding over DoH (`reqwest` + `rustls`), DoT (`tokio-rustls`), and DoQ (`quinn`), AdGuard DNS rules & `$dnsrewrite`, bounded `moka` cache, Split-DNS suffix router, Parental SafeSearch, CNAME chain hook |
| `rustguard-filter` | Content Engine | Lock-free `ArcSwap<CompiledEngineBundle>` around `adblock-rust` (`0.13`, `Send + Sync`), extended rules (`$removeparam`, `$replace`, `$$`, `#?#`), uBlock-style Dynamic Filtering Matrix, 24h open-source diff updater |
| `rustguard-stealth` | Privacy Engine | Tracking parameter stripping (`utm_*`, `fbclid`, `gclid`), telemetry header scrubber, third-party cookie TTL limiter, CNAME uncloak detector, GPC header injector |
| `rustguard-userscript` | Scripting Engine | `==UserScript==` & `==UserStyle==` metadata parser, `GM_*` polyfills (`GM_addStyle`, `GM_getValue`, `GM_xmlhttpRequest`), nonce-aware injector |
| `rustguard-proxy` | HTTPS MITM | DPAPI-protected ECDSA P-256 Root CA (`rcgen`) + Windows `ROOT` store + Firefox policy installer, LRU leaf cert cache, non-destructive `TcpStream::peek` ClientHello SNI/ALPN inspector, streaming `lol_html` DOM filter & scriptlet injection, automatic certificate-pinning bypass learner |
| `rustguard-firewall` | App Firewall | Installed app discovery, offline DB-IP GeoIP/ASN resolver, `Allow`/`Ask`/`Block` policy compiler, `Ask` prompt cache |
| `rustguard-service` | Daemon Binary | Windows SCM host + `--console` dev runner, orchestrates all subsystems, 24h background updater (deferred during fullscreen/gaming via `SHQueryUserNotificationState`), 250ms coalesced telemetry broadcast |
| `rustguard-ui` | Desktop GUI | 9-screen Apple/Win11 Mica UI (`iced` + `wgpu`), 60-144 FPS damped-spring physics (0 FPS idle), `Ctrl+K` palette, custom branded 64px tray icon & window chrome |
| `rustguard-cli` | Companion CLI | `rustguardctl.exe` command suite, JSON table formatter, PowerShell/Bash/Zsh completion generator, Chrome/Edge/Firefox Native Messaging stdio bridge |

---

## 3. Packet Interception & Anti-Loop Lifecycle

1. **Unconditional Self-Exclusion (`SUBLAYER_SELF_ALLOW`, weight `0xFFFF`)**: On startup, `WfpSession` sweeps orphaned persistent filters from prior unclean exits and pins `rustguard-service.exe` (`ALE_AUTH_CONNECT_V4/V6`) plus loopback exclusions.
2. **WinDivert NAT & Flow Attribution (`rustguard-wfp`)**: Outbound packets are inspected for 5-tuple ownership using cached `GetExtendedTcpTable` / `GetExtendedUdpTable` PID tables. Self-owned sockets bypass immediately.
3. **Extensionless vs. Coexistence Fast-Path**:
   - **Extensionless (default)**: Outbound UDP/443 QUIC is cleanly dropped so browsers fall back to TCP/443 HTTP/2 -> MITM -> streaming `lol_html` CSS hiding + scriptlet injection + `$replace` removes YouTube/web ads *without installing any browser extension*.
   - **Browser Extension Coexistence**: Per-app toggles or Native Messaging (`rustguardctl native-messaging`) put browsers running uBlock Origin into HTML-skip fast-path so DOM work is never duplicated while system apps, DNS, and Stealth remain protected.
4. **Zero-Restart Certificate Pinning Recovery**: `tls::peek_client_hello` inspects SNI via `TcpStream::peek` without draining socket bytes. Bypassed domains/apps splice directly; if an unbypassed TLS client rejects a minted leaf certificate mid-handshake, `BypassLearner` persists an automatic bypass rule so the next retry succeeds silently without restarting apps.

---

## 4. Custom Branding Pipeline

Every visual surface — `rustguard-service.exe`, `rustguard-ui.exe`, `rustguardctl.exe`, `WFS-RustGuard-Setup.exe`, Start Menu shortcuts, Windows System Tray, and Alt-Tab window frames — embeds the **WFS-RustGuard Neon Shield** identity (`assets/wfs-rustguard.ico`, `crates/rustguard-ui/src/brand_icon_64.rgba`), stamped post-link into PE resources via `UpdateResourceW` inside [`build.ps1`](build.ps1).

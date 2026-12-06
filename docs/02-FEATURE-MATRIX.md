# 02 — Complete Feature Matrix (AdGuard Parity + Alternative Superpowers)

**WFS-RustGuard** implements 100% of AdGuard for Windows core capabilities and integrates the highest-value features from **Safing Portmaster**, **uBlock Origin**, **Little Snitch**, **GlassWire**, **NextDNS**, **Control D**, and **Simplewall**.

---

## Part A: AdGuard for Windows Full Parity

| Domain | Feature | Implementation Details |
| :--- | :--- | :--- |
| **System-Wide Ad Blocking** | All-browser & desktop app filtering | Intercepts HTTP/1.1, HTTP/2, WebSocket, and TCP/443 across Chrome, Edge, Firefox, Brave, Vivaldi, Electron apps (Discord, Spotify, Slack), and native Win32 apps |
| **Filter Syntax Engine** | Full AdGuard + uBO + EasyList syntax | Network rules (`\|\|`, `@@`, `$important`, `$badfilter`, `$domain=`, `$app=`, `$third-party`, `$script`, `$xmlhttprequest`, `$websocket`, `$image`, `$subdocument`, `$redirect=`, `$redirect-rule=`, `$removeparam=`, `$csp=`, `$header=`, `$replace=`, `$generichide`, `$elemhide`, `$specifichide`) |
| **Cosmetic & Extended CSS** | Page element hiding & styling | Standard CSS (`##.ad-banner`), Exception (`#@#`), Extended CSS (`#?#` with `:has()`, `:has-text()`, `:matches-css()`, `:xpath()`, `:upward()`, `:remove()`), Injected CSS rules (`#$#`) |
| **Scriptlets & HTML Filtering** | Anti-adblock & inline script blocking | Full compatibility with AdGuard Scriptlets (`#%#//scriptlet(...)`) and uBO syntax (`##+js(...)`); streaming HTML tag stripping (`$$script[tag-content="..."]`, `$@$`) via `lol_html` |
| **HTTPS / TLS Filtering** | Local Root CA + On-the-fly leaf certs | ECDSA P-256 Root CA via `rcgen`, auto-installed to Windows `ROOT` store + Firefox `Policies\Mozilla\Firefox\Certificates\Install` registry; LRU leaf cert cache; TLS 1.3 + ALPN |
| **HTTPS Exclusions & Auto-Bypass** | Banking/Pinned safety | Built-in EV/Banking/Government exclusion list + user app/domain exclusions + automatic pinned-cert failure learning (auto-bypass on `unknown_ca` alert) |
| **Stealth Mode (Tracking Protection)** | Complete anti-tracking suite | Strip URL tracking params (`utm_*`, `fbclid`, `gclid`, `yclid`, `mc_eid`, etc.); hide Referer from 3rd parties; block 3rd-party cookies & cap 1st-party cookie `Max-Age`; mask User-Agent & `Sec-CH-UA`; strip `X-Client-Data`; block `sendBeacon`, Ping (`<a ping>`), WebRTC local IP leak, Push API, Geolocation API, Canvas/WebGL/AudioContext fingerprint randomization scriptlets; hide search queries |
| **DNS Protection** | Local encrypted DNS proxy | Listens on `127.0.0.1:53` & `[::1]:53` + WFP redirect; supports **DoH**, **DoT**, **DoQ (QUIC)**, **DNSCrypt**, **Anonymized DNSCrypt**, **ODoH**; custom DNS blocklists (`hosts`, AdGuard DNS syntax `$dnstype`, `$dnsrewrite`, `$client`); fallback/bootstrap DNS |
| **Browsing Security** | Malware, phishing & cryptojacking guard | Local bloom-filter + k-anonymity hash-prefix check (never leaks full visited URLs to any remote server) + URLhaus / PhishTank / OpenPhish / CoinBlocker lists |
| **Parental Control** | Family & child safety | Adult domain filterlists, forced SafeSearch (Google, Bing, DuckDuckGo, Yandex, Brave) via DNS CNAME/VIP rewrite, YouTube Restricted Mode (`Prefer: safe` / `YouTube-Restrict` header), time-window schedules, PIN/Windows Hello lock |
| **Userscripts & Userstyles** | Built-in Tampermonkey/Stylus engine | Parse `==UserScript==` & `==UserStyle==`; inject into matching HTML pages with CSP nonce; `GM_getValue`/`GM_setValue`/`GM_xmlhttpRequest` (proxied through local loopback endpoint with token)/`GM_addStyle`; auto-update checker; bundled privacy userscripts |
| **Per-App Filtering** | Granular application list | Auto-discovers installed Windows apps, UWP/Store apps, and active binaries with extracted PE icons & publisher signature verification; independent toggles per app |
| **DPI / Anti-Censorship** | Network resilience | ClientHello fragmentation / SNI splitting & fake TTL options for TCP/443 connections (inspired by AdGuard CoreLibs DPI protection) |
| **In-Page Assistant / Rule Creator** | Quick site control | Optional lightweight injected assistant widget (CSP-nonce-safe, toggleable) + native Desktop URL/Rule Tester + Element Rule Builder |

---

## Part B: Standout Features Adopted from Alternatives

### 1. From Safing Portmaster & Simplewall (Application Firewall & Anti-Telemetry)
- **Full Application Firewall (`rustguard-firewall`)**:
  - Control outbound and inbound connections per executable (`ALE_AUTH_CONNECT_V4/V6`, `ALE_AUTH_RECV_ACCEPT_V4/V6`).
  - 4 firewall modes per app: **Allow**, **Block**, **Ask (Interactive Toast)**, **Lockdown (LAN-only / Specific Ports)**.
  - **System-Wide Anti-Bypass DNS Enforcement**: WFP rules block rogue apps from making direct UDP/TCP 53, DoT 853, or known public DoH IP connections outside `rustguard-service`, forcing 100% of apps through your configured DNS policy.
  - **Curated App & OS Telemetry Shield**: One-click toggles to mute Windows DiagTrack/Telemetry, Adobe Creative Cloud, Nvidia Telemetry, Steam analytics, Google Updater, and AI-crawler/telemetry endpoints without breaking app updates.
  - **Per-App Country & ASN Geo-Blocking**: Embedded GeoLite2 Country+ASN lookup lets users block connections to specific countries (e.g., high-risk regions) globally or per app.

### 2. From Little Snitch & GlassWire (Visual Network Monitoring & Context Awareness)
- **Live Network Inspector & Geographic Connection View**:
  - Real-time animated map / regional arc visualization + sortable connection table showing every active socket, remote IP, resolved domain, parent company, GeoIP country, ASN, TLS version, and live KB/s up/down.
- **"First Seen" & Anomaly Alerts**:
  - Non-intrusive Windows Toast notification when a brand-new binary connects to the internet for the first time, or when an existing app connects to a brand-new country/ASN or spikes upload bandwidth unexpectedly.
- **Network Profile Auto-Switcher**:
  - Automatically detects Windows Network List Manager (`INetworkListManager`) SSID/Gateway fingerprint and switches profiles:
    - **Home / Trusted**: Standard ad/tracker protection + LAN discovery allowed.
    - **Work**: Split-DNS corporate suffixes (`*.corp.local`) + relaxed enterprise cert bypass.
    - **Public Wi-Fi (Strict)**: Auto-arms strict firewall Ask-mode, blocks incoming LAN/mDNS/NetBIOS, forces DoQ/DoH, enables strict Stealth Mode.

### 3. From uBlock Origin (Power-User Precision & Performance)
- **Dynamic Filtering Matrix (Medium/Hard Mode)**:
  - Per-site matrix grid in UI: control `1st-party`, `3rd-party`, `inline-script`, `3rd-party script`, `3rd-party frame` with global vs local scope (`noop` / `allow` / `block`), just like uBO's legendary matrix!
- **CNAME Uncloaking**:
  - Correlates DNS CNAME chains inside `rustguard-dns` so first-party disguised trackers (e.g., `metrics.yoursite.com -> tracker.thirdparty.net`) are matched against 3rd-party blocklists and blocked!
- **Strict Blocking Interstitial**:
  - When a top-level navigation hits a malware, tracking-only, or user-strict-blocked domain, serve a crisp local HTML warning page showing the exact matched rule, list name, and a cryptographically signed temporary "Proceed once (5m)" or "Always allow" button.
- **Differential Filter Updates (`Diff-Path`)**:
  - Supports incremental patch updates for large filter lists (saving bandwidth and CPU), falling back to zstd-compressed full fetch when needed.

### 4. From NextDNS & Control D (Profiles, Service Toggles & Traffic Routing)
- **1-Click Profile Switcher**:
  - Switch between `Default`, `Strict Privacy`, `Gaming`, `Work`, `Kids`, or custom profiles from the Tray menu, `Ctrl+K` Command Palette, or CLI.
- **Service-Level Quick Toggles**:
  - Instant switches for 50+ popular services/categories: TikTok, Instagram, Facebook, YouTube Shorts, Roblox, Epic Games, Reddit, X/Twitter, AI Chatbots, Gambling, Crypto/Mining, Telemetry.
- **Per-Domain / Per-App Upstream Proxy Chaining (Split Tunneling)**:
  - Route specific domains or apps through a configured local SOCKS5 / HTTP / WireGuard-interface upstream proxy while keeping everything else direct (inspired by Control D's custom redirect/proxy rules!).
- **Company-Level Privacy Analytics**:
  - Aggregates blocked trackers by parent corporation (Google, Meta, ByteDance, Microsoft, Amazon, Oracle, Criteo, Taboola) with a Privacy Score & Bandwidth Saved counter.

### 5. Quality-of-Life & Performance Power Features
- **Extensionless Full Ad Blocking + Optional Extension Coexistence Mode**:
  - **Zero-Extension Mode (Default)**: Stops all banner, popup, overlay, video/YouTube pre-roll/mid-roll, and tracker ads in Chrome, Edge, Firefox, Brave, Vivaldi, Opera, and native apps with **no browser extension installed**, using HTTPS MITM + `lol_html` cosmetic CSS, Extended CSS (`#?#`), AdGuard/uBO scriptlets (`##+js`), HTML element stripping (`$$`), and QUIC/HTTP3 downgrade.
  - **With-Extension Coexistence Mode**: Per-browser toggle when user runs uBlock Origin / AdGuard Extension—skips redundant proxy HTML/DOM rewriting for that browser while keeping DNS, Stealth, Firewall, and system-wide app protection active, cutting proxy CPU/RAM usage.
  - **Optional Native Messaging Companion**: Headless `rustguardctl --native-messaging` host enabling an optional lightweight browser extension to trigger 1-click element picking and per-tab whitelisting.
- **Ultra-Low Resource Mode ("Efficiency Engine")**:
  - Precompiled `rkyv`+`zstd` / packed binary filter snapshots (`≤ 25 MB` idle service RSS), pooled packet/HTTP buffers, zero-copy binary media streaming, and Tray-Only UI Hibernate (`< 5 MB` tray RSS, `0%` idle CPU/GPU when window is closed).
- **Fullscreen / Gaming Auto-Detection**: Detects DXGI/Win32 fullscreen apps (`SHQueryUserNotificationState`) and automatically activates Silent Mode (defers filter updates, suppresses interactive toast popups, minimizes UI telemetry redraws).
- **Emergency Pause & Kill Switch**: 1-click pause for `30s`, `5m`, `30m`, or `Until Restart`, plus an optional strict WFP Kill Switch.
- **Rule Debugger & Live Tester**: Paste any URL + Referer + App + Content-Type in the UI to trace the exact rule evaluation cascade (`DNS -> Firewall -> Stealth -> Network Filter -> Cosmetic/Scriptlet`).

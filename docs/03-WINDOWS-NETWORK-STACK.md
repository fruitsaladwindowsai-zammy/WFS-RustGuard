# 03 — Windows Network Stack, WFP, WinDivert & HTTPS MITM Engine

## 1. Why a Hybrid WFP + WinDivert Architecture?

Building a pure-Rust, open-source, system-wide AdGuard + Firewall on Windows faces one critical OS reality:
- **User-mode WFP (`Fwpm*` APIs)** can **authorize, block, log, and identify exact executable paths (`ALE_APP_ID`)**, making it ideal for an application firewall and DNS anti-bypass enforcement — **with zero custom kernel driver**.
- However, WFP's transparent TCP stream redirection (`FWPM_LAYER_ALE_CONNECT_REDIRECT_V4/V6`) requires a **kernel callout driver** (`FwpsRedirectHandleCreate0`), and Windows 10/11 blocks unsigned kernel drivers (requiring an expensive EV Code Signing certificate + Microsoft WHQL attestation).
- **WinDivert** ships a pre-signed, battle-tested, LGPL/open-source-compatible Windows kernel driver (`WinDivert64.sys`) that lets user-mode Rust redirect packets/flows transparently with **zero custom `.sys` signing barrier**!

### Architecture Decision: Dual-Layer Interceptor (`PacketInterceptor` Trait)
1. **WFP Engine (`rustguard-wfp::wfp_firewall`)**:
   - Uses official `windows` crate (`Win32::NetworkManagement::WindowsFilteringPlatform`).
   - Owns a deterministic Provider (`RUSTGUARD_PROVIDER_GUID`) and prioritized Sublayers:
     - `Sublayer 0xFFFF` (Highest): Self-exclusion & Loopback Permit (`rustguard-service.exe` allowed unconditionally).
     - `Sublayer 0x8000`: Emergency Kill-Switch / Strict Lockdown (optional).
     - `Sublayer 0x4000`: Application Firewall (`ALE_AUTH_CONNECT_V4/V6`, `ALE_AUTH_RECV_ACCEPT_V4/V6`) — per-app Allow / Block / GeoIP / Ask-mode.
     - `Sublayer 0x2000`: DNS Anti-Bypass (blocks outbound UDP/TCP 53, DoT 853, and known public DoH IP:443 for non-excluded apps when Anti-Bypass is enabled).
   - Uses WFP NetEvent subscription (`FwpmNetEventSubscribe4`) + `IP Helper` (`GetExtendedTcpTable` / `GetExtendedUdpTable`) to map every 5-tuple `(proto, src_ip, src_port, dst_ip, dst_port)` to `(PID, exe_path, app_display_name)` in O(1) cached lookup!
2. **WinDivert Flow & Packet Redirector (`rustguard-wfp::divert`)**:
   - **DNS Fast-Path**: Intercepts outbound UDP/TCP port 53 (`!impostor and outbound and (udp.DstPort == 53 or tcp.DstPort == 53)`) -> rewrites destination or relays via local `127.0.0.1:53` `rustguard-dns` socket while preserving original source port mapping!
   - **HTTP/HTTPS Transparent Proxy Redirection**:
     - Intercepts outbound TCP SYN/packets on ports `80` and `443` (plus user-configured extra proxy ports like `8080`, `8443`) for apps with filtering enabled.
     - Translates NAT destination `(client_ip:client_port -> remote_ip:443)` to `(127.0.0.1:proxy_port)` in a lock-free `DashMap<u16 /*client_ephemeral_port*/, OriginalFlowMeta>` NAT table, and rewrites return packets back from `127.0.0.1:proxy_port` to `remote_ip:443`!
     - Because `rustguard-service.exe` connections go out cleanly (excluded by PID/local-source-port range or `WinDivert` filter `localAddr != ...` / socket mark), **infinite loops are impossible**.
   - **QUIC / HTTP/3 Handling (UDP 443)**:
     - Browsers (Chrome, Edge, Firefox) attempt HTTP/3 over UDP/443. You cannot HTML-filter QUIC without breaking browser TLS expectations unless downgraded.
     - When `https_filtering` is enabled for a browser, `rustguard-wfp` cleanly rejects/drops QUIC Initial packets on UDP/443 (`ICMP Port Unreachable` or silent drop) -> browsers instantly fall back in <1ms to HTTP/2 over TCP/443 (happy eyeballs), enabling full MITM ad/cosmetic/scriptlet filtering!
     - When `https_filtering` is disabled for an app, UDP/443 passes untouched (with optional QUIC Initial SNI extraction for DNS/domain telemetry & blocking!).
   - **Future Swappability**: Both sit behind an async `InterceptorBackend` trait so a future signed RustGuard WFP Callout `.sys` can drop in without touching `rustguard-proxy`, `rustguard-dns`, or `rustguard-firewall`.

---

## 2. Anti-Loop & Process Attribution Guarantees

```text
[Browser PID 4120] --SYN--> 93.184.216.34:443
       │
       ▼ (WinDivert Outbound Filter)
  Is src_port in ProxyEphemeralSet OR PID == ServicePID?
       ├── YES ──▶ Reinject untouched directly to NIC!
       └── NO  ──▶ Lookup PID via GetExtendedTcpTable (cached)
                   ├── App bypassed? ──▶ Reinject untouched (optional ClientHello split)
                   └── Inspect? ──▶ Store OriginalDst(93.184.216.34:443, PID=4120) in NAT table
                                    Rewrite dst -> 127.0.0.1:PROXY_PORT, checksum recalc, reinject
```

- **Checksum Recalculation**: Always call `WinDivertHelperCalcChecksums` (or fast incremental RFC 1624 checksum update) after NAT rewriting IPv4/IPv6 headers and TCP/UDP headers.
- **IPv6 Dual-Stack**: Handle both `WinDivert` IPv4 and IPv6 (`::1:PROXY_PORT`) identically; verify IPv6 link-local and Teredo/tunnel exclusion.
- **MTU & TCP Segmentation Offload (TSO)**: Never break large segments; perform NAT rewrite at IP/TCP header level cleanly or clamp MSS when ClientHello splitting is active.

---

## 3. Local HTTPS MITM Proxy (`rustguard-proxy`)

### 3.1 TLS Certificate Lifecycle (`rcgen` + Windows Cert Store)
1. **Root CA Generation (First Run / Reset)**:
   - Generate an **ECDSA P-256** Root CA (`RustGuard Local Root CA - <MachineShortId>`) valid for 10 years with `BasicConstraints(ca=true, pathlen=0)`, `KeyUsage(keyCertSign, cRLSign)`.
   - Encrypt the private key using Windows **DPAPI** (`CryptProtectData` with `CRYPTPROTECT_LOCAL_MACHINE`) and store at `%ProgramData%\RustGuard\certs\ca.key.dpapi`. Public cert stored as `ca.cer` (DER) and `ca.pem`.
2. **Trust Store Installation**:
   - **Windows System Store**: Open `CertOpenStore(CERT_STORE_PROV_SYSTEM_W, "ROOT")` in `CERT_SYSTEM_STORE_LOCAL_MACHINE` via `windows` crate and add certificate context (`CertAddEncodedCertificateToStore`). Works natively for Edge, Chrome, Brave, Vivaldi, Opera, Electron, curl/Schannel, and .NET.
   - **Firefox / Thunderbird**: Write Windows Policy Registry `HKLM\SOFTWARE\Policies\Mozilla\Firefox\Certificates\Install` pointing to `%ProgramData%\RustGuard\certs\ca.cer` (zero profile-corruption, official Firefox enterprise trust!). Also detect NSS `cert9.db` profiles as fallback prompt.
   - **WSL / Git / Python / Java Hint**: Expose `rustguardctl cert path` and UI copy-button for `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` for developer tools.
3. **On-the-Fly Leaf Certificates**:
   - When receiving a client `ClientHello`, parse SNI + ALPN (`h2`, `http/1.1`) using `tokio_rustls::LazyConfigAcceptor` BEFORE completing handshake!
   - Check Bypass Decision (`App + SNI + IP`):
     - If bypassed (banking, EV cert, user-excluded, or auto-learned pinned domain): **do not terminate TLS**! Splice raw TCP bytes bidirectionally (`tokio::io::copy_bidirectional`) using `LazyConfigAcceptor::into_stream()` or pre-peeked `ClientHello` buffer!
     - If inspected: fetch/mint leaf cert signed by Root CA from a lock-free `moka` LRU cache (capacity 4,096 certs, TTL 12h, SAN = SNI + wildcard/IP if IP-literal) and complete TLS handshake with client.

### 3.2 Automatic Certificate-Pinning Bypass Learner
Many native desktop apps (Steam, Battle.net, Discord updaters, banking apps) pin specific public keys.
- If a client aborts the TLS handshake immediately after receiving our leaf cert (`AlertDescription::BadCertificate`, `UnknownCA`, `CertificateUnknown`, or immediate TCP RST within 50ms of `ServerHello`):
  1. Record `(app_exe_hash, sni_domain)` in an **Auto-Bypass Pinned Cache** (persisted in SQLite with TTL 30 days + surfaced in UI "Auto-Bypassed Pinned Apps").
  2. Immediately emit a UI notification event (silent log entry, non-intrusive) so the next retry 100ms later succeeds cleanly via direct TLS pass-through!

### 3.3 Streaming HTTP/1.1 & HTTP/2 Pipeline (`hyper` + `lol_html`)
1. **Request Stage**:
   - Reconstruct full URL (`https://host/path?query`), `method`, `headers`, `resource_type` (inferred from `Sec-Fetch-Dest`, `Accept`, extension, or `Referer`), and `app_id`.
   - Evaluate **`rustguard-filter`** (URL network rules, `$important`, `$badfilter`, `$redirect`, `$removeparam`, `$header` request rules).
   - Evaluate **`rustguard-stealth`** (strip UTM/fbclid params, spoof/strip `Referer`, strip `X-Client-Data`, apply UA/Client-Hints masking, enforce cookie stripping).
   - If **Blocked**: return immediate synthetic HTTP response (`204 No Content`, `403`, empty JS/CSS/1x1 transparent PNG/GIF `$redirect` stub, or Strict-Block HTML page) without touching origin!
2. **Upstream Stage**:
   - Connect via `rustls` (WebPKI roots + Windows platform verifier `rustls-platform-verifier` so enterprise/corporate CAs also work!) with HTTP/2 + HTTP/1.1 connection pooling per `(origin, proxy_route)`.
   - Optionally route via per-domain/per-app SOCKS5/HTTP upstream proxy (split tunneling) or apply **ClientHello DPI Splitting** (split TLS ClientHello record across 2–4 small TCP writes at 2-byte/SNI-midpoint offset when enabled!).
3. **Response Stage**:
   - Evaluate response-header rules (`$header=`, `$csp=`, cookie `Set-Cookie` TTL capping / 3rd-party cookie blocking).
   - Check `Content-Type` and `Content-Length`:
     - **Fast Zero-Copy Pass-Through**: `video/*`, `audio/*`, `image/*`, `application/octet-stream`, `application/zip`, `font/*`, downloads -> stream raw chunks directly without buffering or decompression!
     - **Filterable Text (`text/html`, `application/xhtml+xml`, `text/css`, `application/javascript`)**:
       - **Extension Coexistence Fast-Path**: If the originating browser process has `extension_coexistence = true` (user runs uBlock Origin / AdGuard Extension inside that browser) and no userscripts/HTML-rules are forced for that host, skip HTML decompression and `lol_html` rewriting completely—passing the response stream through after HTTP header/Stealth/network checks!
       - **Extensionless Full Rewriting (Default)**: Streaming decompress (`async-compression` for `gzip`, `deflate`, `br`, `zstd`) using pooled scratch buffers.
       - For `text/html`: pass chunks through **`lol_html::HtmlRewriter`** (zero-DOM-allocation streaming rewriter):
         - Strip `$$` HTML filtering rules (e.g. inline `<script>` matching substring/regex).
         - Extract or generate cryptographic **CSP Nonce** if page enforces `Content-Security-Policy` `script-src`/`style-src`, and inject our nonce cleanly into the `Content-Security-Policy` response header!
         - Inject matched **Cosmetic CSS** (`<style id="rg-cosmetic">...</style>`) inside `<head>`, plus lightweight Extended CSS (`#?#`) runtime only when the domain actually has extended CSS rules!
         - Inject matched **Scriptlets** (`##+js(...)` / `#%#//scriptlet(...)` — including YouTube/Twitch/anti-adblock JSON/prune/abort scriptlets so ads are blocked without extensions), **Stealth anti-fingerprinting stubs**, and **Userscripts / Userstyles** (`rustguard-userscript`) at `document-start` (`<head>` top) or `document-end` (`</body>` before).
         - Apply `$replace=` text body regex/literal replacements when matched.
       - Re-compress (or stream chunked/identity with stripped `Content-Length` -> `Transfer-Encoding: chunked` / HTTP/2 DATA frames) cleanly back to client.

---

## 4. DPI, Anti-Censorship & Resource Efficiency Techniques
- **TLS ClientHello Splitting**: Fragment the initial TLS `ClientHello` packet into small TCP segments (e.g., 5 bytes + split inside SNI extension) before sending to ISP.
- **HTTP Host Header Case / Space Normalization** (optional toggle for DPI-heavy networks).
- **DNS Anti-Poisoning**: Always prefer encrypted DoH/DoT/DoQ over plain UDP/53 so ISP DNS injection cannot poison results.
- **Hot-Path Allocation Discipline**:
  - Maintain a `PacketBufferPool` (`crossbeam::queue::ArrayQueue<Vec<u8>>` pre-sized to 64 KiB) in `rustguard-wfp` so WinDivert `Recv` / NAT rewrite / `Send` incurs **zero heap allocations** after warmup.
  - Maintain a `RewriterBufferPool` (`BytesMut` pool) in `rustguard-proxy` and cap concurrent HTML rewrites via a semaphore (`max_concurrent_rewrites = 64`) to prevent memory spikes during heavy multi-tab bursts.
  - Apply an **Aho-Corasick / Bloom Fast-Reject** check on domain + path before invoking full regex/scriptlet lookups, keeping median added HTTPS proxy latency **< 1.5 ms** and idle CPU **< 0.3%**.

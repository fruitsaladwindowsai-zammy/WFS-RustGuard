# WFS-RustGuard Configuration & CLI Reference

WFS-RustGuard stores runtime configuration atomically at `%ProgramData%\RustGuard\config.toml`, caches compiled zstd filter snapshots at `%ProgramData%\RustGuard\cache\`, and keeps telemetry + dynamic rules inside a bounded SQLite WAL database (`%ProgramData%\RustGuard\rustguard.db`).

---

## 1. Runtime Configuration (`config.toml`)

```toml
version = 1
protection_state = "active" # active | paused | killswitcharmed | silentgaming
active_profile = "default"

[dns]
bind_address = "127.0.0.1:53"
enable_cache = true
cache_size = 10000
bootstrap_dns = ["1.1.1.1:53", "8.8.8.8:53"]

[[dns.upstreams]]
id = "cloudflare-doh"
upstream_type = "doh"       # plain | doh | dot | doq | dnscrypt
address = "https://cloudflare-dns.com/dns-query"
verify_cert = true

[proxy]
bind_address = "127.0.0.1:8080"
enable_mitm = true
enable_http2 = true
enable_websocket = true
extension_coexistence = true
extension_coexistence_apps = []
dpi_bypass = false
strict_blocking = true
interstitial_port = 8081
bypass_domains = ["windowsupdate.com", "microsoft.com", "google.com"]
bypass_apps = []

[stealth]
enabled = true
strip_tracking_params = true
scrub_headers = true
third_party_cookie_ttl_hours = 24
cname_uncloaking = true
send_gpc = true

[firewall]
enabled = true
default_outbound = "allow"  # allow | ask | block
```

---

## 2. Named Pipe IPC Protocol

- **Endpoint**: `\\.\pipe\rustguard_ipc`
- **Framing**: 4-byte little-endian length prefix (`MAX_FRAME_SIZE = 16 MiB`) + COBS-encoded `postcard` payload.
- **Security**: Windows SDDL ACL restricting full access to `LocalSystem` (`SY`) and interactive Administrators/authenticated console users while rejecting remote network pipes (`reject_remote_clients(true)`).
- **Sensitive Lock**: PIN updates/verification (`VerifyPin` / `SetPin`) hash credentials with **Argon2id**; Root CA private keys are sealed at rest using Windows **DPAPI** (`CryptProtectData` with `CRYPTPROTECT_LOCAL_MACHINE`).

---

## 3. Daily Automatic Open-Source Filter Sync

By default, `rustguard-service.exe` performs an initial catch-up sync 60 seconds after startup and then checks upstream lists every **24 hours** (deferred automatically whenever Windows reports fullscreen/D3D gaming via `SHQueryUserNotificationState` or when Silent Gaming Mode is enabled):

- **Content & Cosmetic Filters**: `AdguardTeam/FiltersRegistry` (Base, Tracking Protection, Annoyances, Mobile) + `uBlockOrigin/uAssets` + `AdguardTeam/Scriptlets`
- **DNS Blocklists**: `AdguardTeam/HostlistsRegistry` + `HaGeZi/dns-blocklists` (Multi PRO)
- **Threat & Privacy Intelligence**: `AdguardTeam/cname-trackers`, `whotracks.me` / `TrackerDB`, `safing/intel-data`, and `DB-IP Lite` GeoIP/ASN databases
- **Safety Guarantees**: Conditional HTTP (`ETag` / `Last-Modified`), bounded streaming downloads, atomic compiled postcard+zstd cache writes (`*.bin.zst`), automatic `.prev.bin.zst` backup rollback, and lock-free `ArcSwap` hot-swap with zero dropped sockets.

---

## 4. `rustguardctl.exe` CLI Commands

```powershell
# Inspect service health, active profile, RSS memory, DNS & cert cache stats
rustguardctl.exe status
rustguardctl.exe --json status

# Protection & profile toggles
rustguardctl.exe pause --seconds 300
rustguardctl.exe resume
rustguardctl.exe profile work

# DNS & filter operations
rustguardctl.exe dns benchmark
rustguardctl.exe dns flush
rustguardctl.exe filter update
rustguardctl.exe filter test https://stats.doubleclick.net/pixel.js

# Root CA certificate management & emergency WFP cleanup
rustguardctl.exe cert status
rustguardctl.exe cert install
rustguardctl.exe cert uninstall
rustguardctl.exe wfp-reset

# Stream live filtering events or act as Browser Native Messaging host
rustguardctl.exe logs --follow
rustguardctl.exe native-messaging

# Shell completions (powershell | bash | zsh | fish | elvish)
rustguardctl.exe completions powershell > rustguardctl.ps1
```

---

## 5. Standalone Setup CLI Flags (`WFS-RustGuard-Setup.exe`)

```powershell
# Interactive dark-obsidian Setup wizard (auto-detects Administrator vs per-user mode)
.\WFS-RustGuard-Setup.exe

# Silent per-user install to a custom folder without shortcuts or auto-launch
.\WFS-RustGuard-Setup.exe --silent --no-service --no-desktop --no-startup --no-launch "--install-dir=D:\Apps\WFS-RustGuard"

# Silent elevated full install (registers + starts RustGuardSvc)
.\WFS-RustGuard-Setup.exe --silent

# Silent clean uninstall (keeps %ProgramData%\RustGuard configs/CA unless --purge-data is passed)
.\WFS-RustGuard-Setup.exe --uninstall --silent
.\WFS-RustGuard-Setup.exe --uninstall --silent --purge-data
```

# 07 — Open-Source Lists, Intelligence Databases & Daily Auto-Updater

## 1. Curated Open-Source Data Sources

**WFS-RustGuard** relies exclusively on transparent, open-source community registries and threat/privacy databases—no proprietary cloud keys or locked vendor feeds required.

| Category | Primary Open-Source Source | Format / Artifact | Consumer Crate | Default Cadence |
| :--- | :--- | :--- | :--- | :--- |
| **Ad & Content Filter Registry** | `AdguardTeam/FiltersRegistry` (GitHub) | `filters.json` + `filters_i18n.json` + AdGuard-syntax `.txt` + `Diff-Path` | `rustguard-filter` | **Every 24h** |
| **Core Browser Filter Lists** | `uBlockOrigin/uAssets` & `easylist/easylist` (GitHub) | EasyList / EasyPrivacy / uBO rules & resource stubs | `rustguard-filter` | **Every 24h** |
| **Scriptlets Library** | `AdguardTeam/Scriptlets` (GitHub) | Scriptlet JS bundle (`##+js` / `#%#//scriptlet`) | `rustguard-filter`, `rustguard-proxy` | **Every 24h** |
| **DNS Blocklist Registry** | `AdguardTeam/HostlistsRegistry` (GitHub) | `metadata.json` + AdGuard DNS / hosts lists | `rustguard-dns` | **Every 24h** |
| **Multi-Tier & Telemetry DNS Lists** | `hagezi/dns-blocklists` (GitHub) | Multi Light/Normal/Pro/Ultimate, Threat Intel (TIF), Native Windows Tracker list | `rustguard-dns`, `rustguard-firewall` | **Every 24h** |
| **Firewall & Anti-Bypass Intel** | `safing/intel-data` (GitHub) | `sources.yml` / Portmaster telemetry, DoH bypass-IPs, service categories | `rustguard-firewall`, `rustguard-wfp` | **Every 24h** |
| **CNAME Uncloaking DB** | `AdguardTeam/cname-trackers` (GitHub) | Disguised tracker CNAME suffix list | `rustguard-stealth`, `rustguard-dns` | **Every 24h** |
| **Tracker Company Ownership** | `whotracks.me` / `TrackerDB` & `duckduckgo/tracker-radar` | Domain -> Entity / Parent Company / Category JSON/SQLite | `rustguard-stealth`, `rustguard-ui` | **Every 7d** (or daily `ETag` check) |
| **Malware & Phishing Feeds** | `HaGeZi TIF`, `URLhaus` (`abuse.ch`), `OpenPhish` | Local k-anonymity bloom/hash-prefix index | `rustguard-filter`, `rustguard-dns` | **Every 24h** (or 6h if Threat Shield strict) |
| **GeoIP & ASN Database** | **DB-IP Lite** (CC-BY 4.0) / optional MaxMind GeoLite2 | Binary `.mmdb` (`Country` + `City` + `ASN`) | `rustguard-firewall` | **Monthly** (automatic check on 2nd of month) |

---

## 2. Automatic Daily Update Scheduler (`UpdateScheduler`)

`rustguard-service` runs a lightweight background `UpdateScheduler` task (sleeping at **0% CPU** between runs via `tokio::time::sleep`):

### 2.1 Trigger Schedule & Catch-Up Logic
1. **Daily Automatic Cycle**: Runs every **24 hours** (configurable: `12h` / `24h` / `48h` / `Manual`), with deterministic per-machine jitter (`0..15 minutes`) so clients never hammer GitHub/CDNs simultaneously.
2. **Startup Catch-Up**: `60 seconds` after `rustguard-service` starts, check `last_successful_update` timestamps in SQLite (`rustguard-storage`). If any enabled source is older than `24h` (e.g., PC was turned off overnight), schedule an immediate catch-up sync.
3. **Manual Override**: `"Update All Now"` button in UI or `rustguardctl filter update` bypasses deferral checks immediately.

### 2.2 Resource & Context-Aware Deferral (Low CPU / Battery / Bandwidth)
Before executing automatic background updates, `UpdateScheduler` checks Windows OS state:
- **Fullscreen / Gaming Mode**: If `SHQueryUserNotificationState` reports `QUNS_BUSY` / `QUNS_RUNNING_D3D_FULL_SCREEN`, defer compilation until gaming exits.
- **Metered Connection**: Check Windows `NetworkInformation::GetInternetConnectionProfile().GetConnectionCost()`; if metered (`Roaming` or `OverDataLimit` or user enabled *"Pause updates on metered Wi-Fi"*), defer large downloads (allow tiny `Diff-Path` patches only if configured).
- **Battery Saver**: Defer heavy filter recompilation while on low battery/Energy Saver unless plugged in.

---

## 3. Zero-Downtime, Memory-Safe Update Pipeline

```text
[1. Conditional Fetch] ──(ETag / If-Modified-Since / Diff-Path)──▶ [304? Done in 0ms]
         │ (200 / Patch)
         ▼
[2. Staging & Validation] ──(SHA-256 / Min-Rule Sanity / Syntax Parse in spawn_blocking)
         │ (Valid)
         ▼
[3. Pack Binary Snapshot] ──(Compile to rkyv + zstd / memmap2 .mmdb)──▶ [Keep *.prev.bin.zst]
         │
         ▼
[4. Atomic Hot-Swap] ──(ArcSwap::store(&new_engine))──▶ [Zero Dropped Flows / Old Arc Freed]
```

### Key Guarantees
1. **HTTP Conditional Caching (`304 Not Modified`)**:
   - Persist `ETag`, `Last-Modified`, and `Content-SHA256` per source in `rustguard-storage`. Unchanged lists transfer zero body bytes and trigger zero recompilation.
2. **Differential Patching (`Diff-Path`)**:
   - Parse `! Diff-Path:` headers in AdGuard/uBO lists to fetch tiny incremental diffs instead of multi-megabyte full lists daily.
3. **Corrupt/Empty Upstream Protection**:
   - Never overwrite an active list if the downloaded payload is empty, HTML error (`403`/`502` captive portal page!), or drops below a sanity threshold (e.g. `< 10%` of previous rule count without upstream metadata change).
4. **Sequential Low-Priority Compilation**:
   - Compile one updated snapshot at a time inside `tokio::task::spawn_blocking` (at `THREAD_MODE_BACKGROUND_BEGIN` / `BELOW_NORMAL_PRIORITY_CLASS` on Windows) so CPU spikes never stutter foreground apps or games.
5. **Instant Rollback**:
   - Retain `*.prev.bin.zst` alongside the active `*.bin.zst`. If loading or post-swap smoke validation fails, roll back immediately and log a structured diagnostic warning.
6. **Memory Cleanup**:
   - Drop raw downloaded text buffers (`Vec<u8>`) immediately after building the packed `rkyv`+`zstd` snapshot so `rustguard-service` returns straight to **≤ 25 MB RSS**.

---

## 4. Bundled Offline Fallback Assets (`assets/`)

Ship a compact, dated baseline bundle inside the installer (`assets/defaults/`):
- Core AdGuard Base + EasyPrivacy + DNS Default + `cname-trackers` + `TrackerDB` compact map + `Scriptlets` bundle.
- Guarantees **instant protection from second zero** on first install even before the first 24h online sync completes (or on offline/airgapped machines).

# 04 — Native Windows UI/UX Design System (Apple-Inspired Fluent 2 in Pure Rust)

## 1. Visual Identity & Aesthetic Direction

**WFS-RustGuard** must feel like a flagship macOS/iOS utility (think *Little Snitch + Raycast + Apple System Settings*) born natively on Windows 11.

### Core Design Pillars
1. **Materiality & Depth**: Native Windows 11 **Mica** (primary window backdrop) and **Acrylic** (floating drawers, command palette, popovers) combined with subtle elevated card surfaces (`1px` translucent hairline borders, soft diffuse shadows, generous `12px`–`16px` corner radii).
2. **Clarity & Hierarchy**: Clean 220px frosted sidebar + fluid workspace canvas + slide-over inspector drawer. Never cram 50 toggles onto one screen; use progressive disclosure and clean bento grids.
3. **Typography**: Native `Segoe UI Variable` (`Display` for hero numbers, `Text` for body, `Cascadia Mono` / `Consolas` for rules, IPs, URLs). Strict `tabular-nums` alignment on all live counters, bandwidth rates, and timestamps so numbers never jitter as they tick.
4. **Motion with Purpose**: Every interaction uses **critically-damped spring physics** or Apple-style `cubic-bezier(0.22, 1, 0.36, 1)` curves at **60–144 FPS** (`wgpu` GPU-accelerated), while dropping to **0% GPU/CPU usage** when idle.

### Color System (Dark & Light Modes, Auto-Follows Windows Accent/Theme)

| Token | Dark Mode (Default) | Light Mode | Usage |
| :--- | :--- | :--- | :--- |
| `bg.mica` | Transparent (DWM Mica) | Transparent (DWM Mica) | Outer window frame & sidebar |
| `surface.card` | `rgba(32, 34, 40, 0.72)` | `rgba(255, 255, 255, 0.78)` | Bento cards & table containers |
| `surface.elevated` | `rgba(44, 47, 56, 0.85)` | `rgba(255, 255, 255, 0.94)` | Hover states, modals, drawers |
| `border.hairline` | `rgba(255, 255, 255, 0.08)` | `rgba(0, 0, 0, 0.07)` | 1px card & divider strokes |
| `text.primary` | `#F5F7FA` | `#111827` | Headings & primary labels |
| `text.secondary` | `#9CA3AF` | `#4B5563` | Subtitles, metadata |
| `accent.shield` | `#10B981` (Emerald) | `#059669` | Active protection, allowed safe |
| `accent.primary` | `#6366F1` (Indigo) | `#4F46E5` | Focus rings, active pills, links |
| `accent.warn` | `#F59E0B` (Amber) | `#D97706` | Paused, Ask-mode, cautions |
| `accent.block` | `#EF4444` (Rose) | `#DC2626` | Blocked ads/trackers/malware |

---

## 2. Native Windows 11 Integration (`iced` + `windows` crate)

### 2.1 Frameless DWM Window & Snap Layouts
- Create `iced` window with `decorations: false`, `transparent: true`.
- On window creation, obtain `HWND` via `iced::window::run_with_id` + `raw-window-handle` (`Win32WindowHandle`):
  - Enable dark titlebar attribute: `DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ...)`.
  - Enable native rounded corners: `DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND)`.
  - Apply backdrop material: `DwmSetWindowAttribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_MAINWINDOW)` (Mica) / `DWMSBT_TABBEDWINDOW` (Mica Alt) / `DWMSBT_TRANSIENTWINDOW` (Acrylic), user-selectable in Settings!
  - Install a Win32 window subclass (`SetWindowSubclass`) handling `WM_NCCALCSIZE` (removes thick white border while keeping drop shadow) and `WM_NCHITTEST` (maps custom titlebar drag zone to `HTCAPTION`, 6px edges to `HTLEFT`/`HTRIGHT`/etc., and our custom Maximize button bounds to `HTMAXBUTTON` so **Windows 11 Snap Layouts** pop up natively on hover!).
- Custom Apple-style / Windows-native window controls (`Minimize`, `Maximize/Restore`, `Hide to Tray`) in the top-right titlebar strip.

### 2.2 System Tray (`tray-icon`), Live Badges & Low-RAM Tray Hibernate
- Persistent Windows notification tray icon with dynamically rendered status dot (Green = Protected, Amber = Paused, Red = Alert/Kill-Switch).
- Native context menu:
  - `Open RustGuard`
  - `Protection: Active` (toggle)
  - `Pause Protection -> 30s / 5m / 30m / Until Restart`
  - `Switch Profile -> Default / Strict / Gaming / Work / Kids`
  - `Silent / Gaming Mode` (toggle)
  - `Exit UI (Service keeps running)` / `Stop Protection & Quit`
- **Tray-Only Low-RAM Hibernate**: Closing the main window does **not** merely hide a live GPU swapchain in memory; `rustguard-ui` closes the `iced` window (dropping `wgpu` surface, glyph atlases, and view caches) while keeping a minimal `tray-icon` + Named Pipe toast listener (< **5 MB RSS**, **0% idle CPU/GPU**). Clicking the tray icon recreates the window in `< 80ms`.

### 2.3 Native Windows Toast Notifications
Using `windows::UI::Notifications::ToastNotificationManager`:
- **Interactive Firewall "Ask" Toast**: Shows App Name, Publisher, Icon, Remote Domain + Country flag, and **two inline buttons**: `[Allow]` and `[Block]`, routed straight back to `rustguard-service` via IPC without even opening the main window!
- **First-Seen Binary Alert** & **Malware Blocked Alert** (suppressed automatically when Windows Focus Assist / Fullscreen Gaming Mode is active).

---

## 3. 60–144 FPS Spring Animation Engine (`rustguard-ui/src/animation.rs`)

### Why Custom Spring Physics in Iced?
Static UI swaps feel clunky. Every interactive element in RustGuard uses a dedicated `Spring` / `Animated<f32>` state machine:
- **Zero Idle Cost**: A global `AnimationCoordinator` checks `any_active()`. Only while at least one spring has `|velocity| > 0.001 || |value - target| > 0.001` does the app subscribe to `iced::window::frames()`. As soon as all springs settle, frame ticks unsubscribe automatically!
- **Spring Presets**:
  - `SPRING_SNAPPY` (`stiffness: 420.0, damping: 32.0`) — Toggle switches, segmented control pills, hover elevation.
  - `SPRING_SMOOTH` (`stiffness: 260.0, damping: 28.0`) — Sidebar indicator slide, drawer slide-in/out, modal sheet scale+fade.
  - `SPRING_GENTLE` (`stiffness: 160.0, damping: 24.0`) — Protection Orb breathing ring, animated donut chart segments, counter roll-ups.

### Key Animated Components
1. **Protection Orb (Hero Widget)**: Custom `iced::widget::Canvas` rendering concentric translucent rings with smooth radial pulse, morphing color/radius smoothly on toggle, with haptic-like press-down scale (`0.96 -> 1.0`).
2. **Sliding Sidebar Capsule**: Instead of jumping between nav items, the active background pill physically slides along the Y-axis from item `i` to item `j`.
3. **Apple-Style Toggle Switch**: Pill tracks morph color smoothly, circular thumb slides with subtle stretch (`width: 18px -> 22px -> 18px`) during travel.
4. **Live Sparkline & Area Charts (`wgpu` Canvas)**: Cubic-Bezier smoothed rolling 60-second graph for Allowed vs Blocked requests/sec and Upload/Download Mbps, with interactive crosshair tooltip on hover.
5. **Slide-Over Inspector Drawer**: Clicking any log row or app slides a 420px frosted drawer from the right edge (`translateX: 420 -> 0`) with dimmed backdrop.
6. **Spotlight-Style Command Palette (`Ctrl+K`)**: Centered floating Acrylic pill modal with instant fuzzy search across pages, rules, apps, profiles, and actions (`"pause 5m"`, `"block tiktok"`, `"flush dns"`, `"open log"`).

---

## 4. Complete Screen-by-Screen Information Architecture

### 1. Dashboard (Home)
- **Top Hero**: Protection Shield Orb + Master Switch + Active Profile Pill (`Default`) + Status Subtitle (`Protected • DoH Cloudflare • 142,810 rules loaded`).
- **4 Bento KPI Cards** (animated rolling numbers + mini sparklines):
  - *Ads & Trackers Blocked* (24h + %)
  - *Encrypted DNS Queries* (latency ms + cache hit %)
  - *Data & Time Saved* (MB/GB saved estimator)
  - *Active App Connections* (live sockets + KB/s up/down)
- **Middle Split**:
  - Left: *Live Traffic & Blocks Timeline* (smooth multi-series area chart, 1m / 1h / 24h toggle).
  - Right: *Top Tracker Companies* (interactive animated Donut + breakdown: Google, Meta, Microsoft, ByteDance, Amazon).
- **Bottom Quick Strip**: One-click toggles for `HTTPS Filtering`, `Stealth Mode`, `DNS Protection`, `App Firewall`, `Userscripts`, `Silent Gaming Mode`.

### 2. Live Filtering Log
- High-performance virtualized list (renders only visible rows, handles 100k+ entries effortlessly).
- Filter Bar: Search box + quick chips (`All`, `Blocked`, `Modified`, `DNS`, `HTTPS`, `Firewall`, `CNAME-Uncloaked`) + App dropdown.
- Each row: Timestamp | App Icon + Name | Method/Proto badge | Domain & Path | Status Pill (`Blocked`, `Stripped`, `Allowed`, `Bypassed`) | Latency.
- **Click any row -> Slide-over Inspector Drawer**: Full URL, Matched Rule + Source Filter List, Applied Stealth Actions (e.g. `Removed ?fbclid`), CNAME chain, GeoIP Country + ASN, TLS Cipher, and **1-click buttons**: `[Allow Always]`, `[Block Domain]`, `[Bypass HTTPS for App]`, `[Copy Rule]`.

### 3. Ad & Privacy Filters
- **Filter Lists Manager**: Categorized cards (Ad Blocking, Privacy/Tracking, Annoyances, Malware/Security, Regional Languages, Custom URLs). Shows rule count, last updated, differential update status, toggle switch, and `"Update All"` animated progress bar.
- **Stealth Mode Panel**: Visual toggle cards with risk/compatibility badges (`Basic`, `Recommended`, `Strict`) for Param Stripping, Referer Hiding, Cookie TTL, WebRTC Guard, Anti-Fingerprinting, UA Masking, Search Query Hiding.
- **User Rules & Dynamic Matrix**: Syntax-highlighted monospace editor for custom AdGuard/uBO rules + **uBO-style Per-Site Dynamic Filtering Matrix** + interactive **Rule Tester** box.

### 4. DNS & Profiles
- **Encrypted DNS Upstream Picker**: Built-in curated providers (AdGuard DNS, Cloudflare, Quad9, Mullvad, NextDNS, Control D, Custom) with **1-click Live Latency Benchmark** (tests DoH/DoT/DoQ RTT concurrently and animates sorted bars!).
- **Profile Switcher & Editor**: `Default`, `Strict Privacy`, `Gaming`, `Work`, `Kids`, `+ New Profile`.
- **Service Quick-Block Grid**: Searchable icon grid of 50+ services (TikTok, Instagram, Roblox, Steam, Windows Telemetry, AI Scrapers, etc.) with instant switches.
- **Custom DNS Rewrites & Split-DNS**: Map `nas.home -> 192.168.1.50` or `*.corp.local -> 10.0.0.2`.

### 5. App Firewall & Split Tunneling
- Discovered Windows apps list (with native extracted `.exe`/UWP icons, publisher signature badge, live Up/Down sparkline, total data transferred).
- Per-app controls:
  - Firewall Mode segmented pill: `[Allow] [Ask] [Block]`
  - Filtering switches: `Ad/HTTPS Filter`, `Telemetry Shield`, `Force Safe DNS`, `Extension Coexistence (Skip HTML Rewrite)`
  - GeoIP Country Rules (e.g. block specific countries for this app)
  - Optional Upstream Proxy Override (`Direct` / `Custom SOCKS5 / WireGuard`).

### 6. Network Map & Analytics
- Interactive **Geographic Connection Breakdown** (stylized vector world map / regional dot cluster canvas showing active remote endpoints + animated connection pulses + Country/ASN sortable table).
- Historical bandwidth charts per application (Today / 7 Days / 30 Days).
- **CNAME Uncloak Hall of Shame** & **Auto-Bypassed Pinned Apps** audit list.

### 7. Userscripts & Userstyles
- Installed scripts/styles list with version, author, `@match` badges, enable/disable toggle, update check, and built-in editor/viewer.
- Drag-and-drop `.user.js` / `.user.css` install or paste GreasyFork/OpenUserJS URL.

### 8. Parental Control & Security
- Safe Browsing (Malware/Phishing/Cryptojacking toggles).
- SafeSearch enforcement + YouTube Restricted Mode + Adult Category filter.
- Schedule Grid (interactive drag-select weekly hours for internet/service limits).
- **Protection Lock**: Set Argon2id PIN and/or require **Windows Hello** (`UserConsentVerifier`) to change settings or uninstall.

### 9. Settings & Diagnostics
- **Appearance**: Theme (`System`, `Dark`, `Light`), Window Backdrop (`Mica`, `Mica Alt`, `Acrylic`, `Solid`), Accent Color, Animation Speed (`Normal`, `Reduced Motion`), Start Minimized to Tray.
- **Network & TLS**: Root CA status badge (`Trusted in Windows & Firefox`), 1-click Reinstall/Export Cert, DPI ClientHello Splitting toggle, QUIC/HTTP3 downgrade toggle, Kill-Switch toggle, Network Auto-Switch rules (Trusted Wi-Fi vs Public Wi-Fi).
- **Backup & Diagnostics**: Export/Import encrypted settings bundle, Live Service Log viewer, Export Diagnostics ZIP, One-Click `Reset WFP Filters`.

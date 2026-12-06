use crate::animation::AnimationCoordinator;
use crate::ipc_client::ServiceSnapshot;
use crate::theme::{BackdropMaterial, RustGuardTheme};
use rustguard_core::telemetry::TelemetryEvent;
use rustguard_ipc::protocol::FilterTestResult;
use std::collections::VecDeque;

/// All 9 navigation screens in WFS-RustGuard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// 1. Hero Protection Orb + KPIs + Traffic/Company charts.
    Dashboard,
    /// 2. Live Filtering Log + Slide-over Inspector Drawer.
    FilteringLog,
    /// 3. Ad & Privacy Filters + Stealth Mode + Rule Tester.
    FiltersAndStealth,
    /// 4. Encrypted DNS + Profiles + Service Quick-Blocks.
    DnsAndProfiles,
    /// 5. Application Firewall & Extension Coexistence / Split Tunnel.
    AppFirewall,
    /// 6. Network Map & Company/Bandwidth Analytics.
    NetworkAnalytics,
    /// 7. Built-in Userscripts & Userstyles Manager.
    Userscripts,
    /// 8. Parental Control & Protection Lock.
    ParentalControl,
    /// 9. Settings (Mica/Acrylic, Root CA, Diagnostics).
    Settings,
}

impl Screen {
    /// Ordered list of screens for sidebar rendering & spring capsule animation.
    pub const ALL: [Screen; 9] = [
        Screen::Dashboard,
        Screen::FilteringLog,
        Screen::FiltersAndStealth,
        Screen::DnsAndProfiles,
        Screen::AppFirewall,
        Screen::NetworkAnalytics,
        Screen::Userscripts,
        Screen::ParentalControl,
        Screen::Settings,
    ];

    /// Sidebar label.
    pub fn label(self) -> &'static str {
        match self {
            Screen::Dashboard => "Dashboard",
            Screen::FilteringLog => "Filtering Log",
            Screen::FiltersAndStealth => "Filters & Stealth",
            Screen::DnsAndProfiles => "DNS & Profiles",
            Screen::AppFirewall => "App Firewall",
            Screen::NetworkAnalytics => "Network & Map",
            Screen::Userscripts => "Userscripts",
            Screen::ParentalControl => "Parental Lock",
            Screen::Settings => "Settings",
        }
    }

    /// Sidebar index (`0..9`).
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|&s| s == self).unwrap_or(0)
    }
}

/// Complete reactive UI state.
pub struct UiState {
    /// Current screen.
    pub active_screen: Screen,
    /// Dark mode flag.
    pub dark_mode: bool,
    /// DWM backdrop material.
    pub backdrop: BackdropMaterial,
    /// Spring animation coordinator.
    pub animations: AnimationCoordinator,
    /// Latest service snapshot.
    pub snapshot: ServiceSnapshot,
    /// Live ring buffer of telemetry events for Filtering Log.
    pub live_logs: VecDeque<TelemetryEvent>,
    /// Rolling blocked-per-tick history for sparkline.
    pub sparkline_blocked: VecDeque<f32>,
    /// Selected log row index for right slide-over Inspector Drawer.
    pub selected_log: Option<TelemetryEvent>,
    /// Log search filter input.
    pub log_search: String,
    /// Show only blocked items in log.
    pub log_only_blocked: bool,
    /// Rule tester URL input.
    pub test_url_input: String,
    /// Rule tester output.
    pub test_url_result: Option<FilterTestResult>,
    /// Command palette (`Ctrl+K`) open flag.
    pub palette_open: bool,
    /// Command palette search query.
    pub palette_query: String,
    /// New userscript paste box.
    pub userscript_draft: String,
    /// Parental PIN input box.
    pub pin_input: String,
    /// Status banner message.
    pub banner_message: Option<String>,
    /// True if window is currently open (false when hibernated in system tray).
    pub window_open: bool,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            active_screen: Screen::Dashboard,
            dark_mode: true,
            backdrop: BackdropMaterial::Mica,
            animations: AnimationCoordinator::new(),
            snapshot: ServiceSnapshot::default(),
            live_logs: VecDeque::with_capacity(512),
            sparkline_blocked: VecDeque::from(vec![
                2.0, 5.0, 3.0, 8.0, 6.0, 11.0, 9.0, 14.0, 7.0, 10.0,
            ]),
            selected_log: None,
            log_search: String::new(),
            log_only_blocked: false,
            test_url_input: "https://ads.doubleclick.net/pixel.js".to_string(),
            test_url_result: None,
            palette_open: false,
            palette_query: String::new(),
            userscript_draft: String::new(),
            pin_input: String::new(),
            banner_message: None,
            window_open: true,
        }
    }
}

impl UiState {
    /// Active theme tokens.
    pub fn theme(&self) -> RustGuardTheme {
        if self.dark_mode {
            RustGuardTheme::dark(self.backdrop)
        } else {
            RustGuardTheme::light(self.backdrop)
        }
    }
}

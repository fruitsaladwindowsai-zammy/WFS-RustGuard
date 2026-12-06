use crate::components::{bento_card, pill_button};
use crate::error::{UiError, UiResult};
use crate::ipc_client::{
    fetch_snapshot, send_command_and_refresh, test_filter_url, ServiceSnapshot,
};
use crate::notifications::verify_windows_hello;
use crate::screens::render_screen;
use crate::state::{Screen, UiState};
use crate::theme::BackdropMaterial;
use crate::tray::{RustGuardTray, TrayAction, BRAND_ICON_64};
use crate::window::apply_windows11_dwm;
use iced::keyboard;
use iced::widget::{button, column, container, mouse_area, row, text, text_input, Space};
use iced::{Alignment, Border, Color, Element, Length, Subscription, Task, Theme};
use rustguard_core::flow::ProtectionState;
use rustguard_core::telemetry::TelemetryEvent;
use rustguard_ipc::protocol::{FilterTestResult, IpcRequest};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

static TRAY_BUS: OnceLock<tokio::sync::broadcast::Sender<TrayAction>> = OnceLock::new();

fn tray_bus() -> &'static tokio::sync::broadcast::Sender<TrayAction> {
    TRAY_BUS.get_or_init(|| tokio::sync::broadcast::channel(16).0)
}

fn tray_subscription_stream() -> impl iced::futures::Stream<Item = Message> {
    let rx = tray_bus().subscribe();
    iced::futures::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(act) => return Some((Message::Tray(act), rx)),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    })
}

/// Iced application messages.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum Message {
    /// Spring animation frame tick.
    Frame(Instant),
    /// Periodic IPC state refresh.
    RefreshTick,
    /// Snapshot received from `rustguard-service`.
    SnapshotLoaded(ServiceSnapshot),
    /// Select navigation screen.
    Navigate(Screen),
    /// Pause protection 5m.
    Pause5m,
    /// Resume protection.
    ResumeProtection,
    /// Toggle Silent Gaming mode.
    ToggleSilentGaming,
    /// Sync open-source filter lists immediately.
    UpdateFiltersNow,
    /// Toggle MITM proxy.
    ToggleMitm(bool),
    /// Toggle Stealth mode.
    ToggleStealth(bool),
    /// Toggle App firewall.
    ToggleFirewall(bool),
    /// Filter log query changed.
    LogSearchChanged(String),
    /// Filter log blocked-only toggle.
    LogBlockedOnlyChanged(bool),
    /// Inspect log row.
    SelectLogEntry(TelemetryEvent),
    /// Close right inspector drawer.
    CloseDrawer,
    /// Rule tester URL input changed.
    TestUrlChanged(String),
    /// Execute live rule test.
    RunUrlTest,
    /// Rule test result arrived.
    UrlTestResult(Option<FilterTestResult>),
    /// Benchmark DNS upstreams.
    BenchmarkDns,
    /// Flush DNS cache.
    FlushDns,
    /// Switch active profile.
    SwitchProfile(String),
    /// Toggle Extension Coexistence for a browser.
    ToggleCoexistence(String, bool),
    /// Userscript draft input changed.
    UserscriptDraftChanged(String),
    /// Install userscript.
    InstallUserscript,
    /// Enable/disable userscript.
    ToggleUserscript(String, bool),
    /// PIN input changed.
    PinInputChanged(String),
    /// Set PIN.
    SetPin,
    /// Verify PIN.
    VerifyPin,
    /// Verify via Windows Hello.
    VerifyWindowsHello,
    /// Windows Hello result.
    WindowsHelloResult(bool),
    /// Toggle Dark/Light mode.
    ToggleDarkMode(bool),
    /// Switch Mica/Acrylic backdrop.
    SetBackdrop(BackdropMaterial),
    /// Install Root CA.
    InstallRootCert,
    /// Remove Root CA.
    RemoveRootCert,
    /// Reset WFP filters.
    ResetWfp,
    /// Toggle Command Palette (`Ctrl+K`).
    TogglePalette,
    /// Command Palette query text changed.
    PaletteQueryChanged(String),
    /// Handle tray action.
    Tray(TrayAction),
    /// Window handle ready for Windows 11 DWM Mica/Acrylic.
    ApplyDwm,
    /// Drag frameless titlebar.
    DragWindow,
    /// Minimize window to taskbar.
    MinimizeWindow,
    /// Minimize/hide window to tray (Low-RAM hibernate).
    HideToTray,
}

/// Top-level native Iced desktop application.
pub struct RustGuardApp;

impl RustGuardApp {
    /// Launch the Iced GUI + Windows System Tray loop.
    pub fn run() -> UiResult<()> {
        let bus = tray_bus().clone();
        let _tray = RustGuardTray::spawn_with(move |act| {
            let _ = bus.send(act);
        });
        let win_icon = iced::window::icon::from_rgba(BRAND_ICON_64.to_vec(), 64, 64).ok();

        iced::application("WFS-RustGuard", update, view)
            .theme(app_theme)
            .subscription(subscription)
            .window(iced::window::Settings {
                size: iced::Size::new(1180.0, 760.0),
                min_size: Some(iced::Size::new(920.0, 620.0)),
                icon: win_icon,
                decorations: false,
                transparent: true,
                ..Default::default()
            })
            .run_with(|| {
                (
                    UiState::default(),
                    Task::batch([
                        Task::perform(fetch_snapshot(), Message::SnapshotLoaded),
                        Task::done(Message::ApplyDwm),
                    ]),
                )
            })
            .map_err(|e| UiError::Iced(e.to_string()))
    }
}

fn app_theme(state: &UiState) -> Theme {
    if state.dark_mode {
        Theme::Dark
    } else {
        Theme::Light
    }
}

fn subscription(state: &UiState) -> Subscription<Message> {
    let mut subs = vec![
        iced::time::every(Duration::from_secs(3)).map(|_| Message::RefreshTick),
        Subscription::run(tray_subscription_stream),
        keyboard::on_key_press(|key, modifiers| {
            if modifiers.control() && matches!(key.as_ref(), keyboard::Key::Character("k")) {
                Some(Message::TogglePalette)
            } else {
                None
            }
        }),
    ];

    // Zero-idle-CPU guarantee: only subscribe to monitor frames while springs are moving!
    if state.animations.any_active() {
        subs.push(iced::window::frames().map(Message::Frame));
    }

    Subscription::batch(subs)
}

fn update(state: &mut UiState, msg: Message) -> Task<Message> {
    match msg {
        Message::Frame(now) => {
            state.animations.tick(now);
            Task::none()
        }
        Message::RefreshTick => Task::perform(fetch_snapshot(), Message::SnapshotLoaded),
        Message::SnapshotLoaded(snap) => {
            let blocked = snap.stats.blocked_flows as f32;
            if state.sparkline_blocked.len() >= 24 {
                state.sparkline_blocked.pop_front();
            }
            state.sparkline_blocked.push_back(blocked);
            state.snapshot = snap;
            Task::none()
        }
        Message::Navigate(screen) => {
            state.active_screen = screen;
            state
                .animations
                .sidebar_index
                .set_target(screen.index() as f32);
            state.palette_open = false;
            Task::none()
        }
        Message::Pause5m => {
            state.animations.orb_active.set_target(0.0);
            let until = Some(chrono::Utc::now() + chrono::Duration::seconds(300));
            Task::perform(
                send_command_and_refresh(IpcRequest::PauseProtection { until }),
                Message::SnapshotLoaded,
            )
        }
        Message::ResumeProtection => {
            state.animations.orb_active.set_target(1.0);
            Task::perform(
                send_command_and_refresh(IpcRequest::ResumeProtection),
                Message::SnapshotLoaded,
            )
        }
        Message::ToggleSilentGaming => Task::perform(
            send_command_and_refresh(IpcRequest::SetProtectionState {
                state: ProtectionState::SilentGaming,
            }),
            Message::SnapshotLoaded,
        ),
        Message::UpdateFiltersNow => Task::perform(
            send_command_and_refresh(IpcRequest::UpdateFilters),
            Message::SnapshotLoaded,
        ),
        Message::ToggleMitm(v) => {
            let mut cfg = state.snapshot.config.clone();
            cfg.proxy.enable_mitm = v;
            Task::perform(
                send_command_and_refresh(IpcRequest::UpdateConfig { config: cfg }),
                Message::SnapshotLoaded,
            )
        }
        Message::ToggleStealth(v) => {
            let mut cfg = state.snapshot.config.clone();
            cfg.stealth.enabled = v;
            Task::perform(
                send_command_and_refresh(IpcRequest::UpdateConfig { config: cfg }),
                Message::SnapshotLoaded,
            )
        }
        Message::ToggleFirewall(v) => {
            let mut cfg = state.snapshot.config.clone();
            cfg.firewall.enabled = v;
            Task::perform(
                send_command_and_refresh(IpcRequest::UpdateConfig { config: cfg }),
                Message::SnapshotLoaded,
            )
        }
        Message::LogSearchChanged(s) => {
            state.log_search = s;
            Task::none()
        }
        Message::LogBlockedOnlyChanged(v) => {
            state.log_only_blocked = v;
            Task::none()
        }
        Message::SelectLogEntry(ev) => {
            state.selected_log = Some(ev);
            state.animations.drawer_open.set_target(1.0);
            Task::none()
        }
        Message::CloseDrawer => {
            state.selected_log = None;
            state.animations.drawer_open.set_target(0.0);
            Task::none()
        }
        Message::TestUrlChanged(u) => {
            state.test_url_input = u;
            Task::none()
        }
        Message::RunUrlTest => Task::perform(
            test_filter_url(state.test_url_input.clone(), "document".to_string()),
            Message::UrlTestResult,
        ),
        Message::UrlTestResult(res) => {
            state.test_url_result = res;
            Task::none()
        }
        Message::BenchmarkDns => Task::perform(
            send_command_and_refresh(IpcRequest::BenchmarkDns),
            Message::SnapshotLoaded,
        ),
        Message::FlushDns => Task::perform(
            send_command_and_refresh(IpcRequest::FlushDnsCache),
            Message::SnapshotLoaded,
        ),
        Message::SwitchProfile(name) => Task::perform(
            send_command_and_refresh(IpcRequest::SetActiveProfile { name }),
            Message::SnapshotLoaded,
        ),
        Message::ToggleCoexistence(app_exe, coexistence) => Task::perform(
            send_command_and_refresh(IpcRequest::SetBrowserCoexistence {
                app_exe,
                coexistence,
            }),
            Message::SnapshotLoaded,
        ),
        Message::UserscriptDraftChanged(s) => {
            state.userscript_draft = s;
            Task::none()
        }
        Message::InstallUserscript => {
            let src = std::mem::take(&mut state.userscript_draft);
            Task::perform(
                send_command_and_refresh(IpcRequest::InstallUserscript {
                    source: src,
                    enabled: true,
                }),
                Message::SnapshotLoaded,
            )
        }
        Message::ToggleUserscript(id, enabled) => Task::perform(
            send_command_and_refresh(IpcRequest::ToggleUserscript { id, enabled }),
            Message::SnapshotLoaded,
        ),
        Message::PinInputChanged(p) => {
            state.pin_input = p;
            Task::none()
        }
        Message::SetPin => {
            let pin = std::mem::take(&mut state.pin_input);
            Task::perform(
                send_command_and_refresh(IpcRequest::SetPin { new_pin: pin }),
                Message::SnapshotLoaded,
            )
        }
        Message::VerifyPin => {
            let pin = std::mem::take(&mut state.pin_input);
            Task::perform(
                send_command_and_refresh(IpcRequest::VerifyPin { pin }),
                Message::SnapshotLoaded,
            )
        }
        Message::VerifyWindowsHello => Task::perform(
            verify_windows_hello("Unlock WFS-RustGuard sensitive settings"),
            Message::WindowsHelloResult,
        ),
        Message::WindowsHelloResult(ok) => {
            state.banner_message = Some(if ok {
                "Windows Hello verified".to_string()
            } else {
                "Windows Hello canceled".to_string()
            });
            Task::none()
        }
        Message::ToggleDarkMode(v) => {
            state.dark_mode = v;
            Task::done(Message::ApplyDwm)
        }
        Message::SetBackdrop(mat) => {
            state.backdrop = mat;
            Task::done(Message::ApplyDwm)
        }
        Message::ApplyDwm => {
            let dark = state.dark_mode;
            let backdrop = state.backdrop;
            iced::window::get_oldest().and_then(move |id| {
                iced::window::run_with_handle(id, move |handle| {
                    apply_windows11_dwm(&handle, dark, backdrop);
                })
                .discard()
            })
        }
        Message::InstallRootCert => Task::perform(
            send_command_and_refresh(IpcRequest::InstallRootCert),
            Message::SnapshotLoaded,
        ),
        Message::RemoveRootCert => Task::perform(
            send_command_and_refresh(IpcRequest::RemoveRootCert),
            Message::SnapshotLoaded,
        ),
        Message::ResetWfp => Task::perform(
            send_command_and_refresh(IpcRequest::ResetWfp),
            Message::SnapshotLoaded,
        ),
        Message::TogglePalette => {
            state.palette_open = !state.palette_open;
            state
                .animations
                .palette_open
                .set_target(if state.palette_open { 1.0 } else { 0.0 });
            Task::none()
        }
        Message::PaletteQueryChanged(q) => {
            state.palette_query = q;
            Task::none()
        }
        Message::DragWindow => iced::window::get_oldest().and_then(iced::window::drag),
        Message::MinimizeWindow => {
            iced::window::get_oldest().and_then(|id| iced::window::minimize(id, true))
        }
        Message::HideToTray => {
            state.window_open = false;
            iced::window::get_oldest()
                .and_then(|id| iced::window::change_mode(id, iced::window::Mode::Hidden))
        }
        Message::Tray(TrayAction::Open) => {
            state.window_open = true;
            iced::window::get_oldest().and_then(|id| {
                Task::batch([
                    iced::window::change_mode(id, iced::window::Mode::Windowed),
                    iced::window::minimize(id, false),
                    iced::window::gain_focus(id),
                ])
            })
        }
        Message::Tray(TrayAction::Pause5m) => Task::done(Message::Pause5m),
        Message::Tray(TrayAction::ToggleProtection) => {
            if state
                .snapshot
                .status
                .as_ref()
                .is_some_and(|s| s.protection_state.is_active())
            {
                Task::done(Message::Pause5m)
            } else {
                Task::done(Message::ResumeProtection)
            }
        }
        Message::Tray(TrayAction::ToggleSilentGaming) => Task::done(Message::ToggleSilentGaming),
        Message::Tray(TrayAction::Quit) => iced::exit(),
    }
}

fn view(state: &UiState) -> Element<'_, Message> {
    let t = state.theme();
    let status_pill = if !state.snapshot.connected {
        ("Service Offline", t.accent_block)
    } else if state
        .snapshot
        .status
        .as_ref()
        .is_some_and(|s| s.protection_state.is_active())
    {
        ("Protected", t.accent_shield)
    } else {
        ("Paused", t.accent_warn)
    };

    let drag_region = mouse_area(
        row![
            pill_button("RG", t.accent_primary, Message::Navigate(Screen::Dashboard)),
            text("WFS-RustGuard").size(14).color(t.text_primary),
            text(format!("v{}", env!("CARGO_PKG_VERSION")))
                .size(11)
                .color(t.text_secondary),
            pill_button(
                status_pill.0,
                status_pill.1,
                Message::Navigate(Screen::Dashboard)
            ),
            Space::with_width(Length::Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .on_press(Message::DragWindow);

    let titlebar = container(
        row![
            drag_region,
            pill_button("Ctrl+K", t.accent_primary, Message::TogglePalette),
            pill_button("—", t.text_secondary, Message::MinimizeWindow),
            pill_button("Hide to Tray", t.text_secondary, Message::HideToTray),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .padding([10, 16]);

    let mut nav_col = column![].spacing(4).width(Length::Fixed(210.0)).padding(12);
    for screen in Screen::ALL {
        let active = state.active_screen == screen;
        let accent = t.accent_primary;
        let txt_color = if active {
            t.text_primary
        } else {
            t.text_secondary
        };
        let nav_btn = button(text(screen.label()).size(14).color(txt_color))
            .width(Length::Fill)
            .padding([9, 12])
            .on_press(Message::Navigate(screen))
            .style(move |_, status| {
                let bg = if active {
                    Color { a: 0.22, ..accent }
                } else if matches!(status, button::Status::Hovered) {
                    Color::from_rgba8(255, 255, 255, 0.06)
                } else {
                    Color::TRANSPARENT
                };
                button::Style {
                    background: Some(bg.into()),
                    text_color: txt_color,
                    border: Border {
                        color: if active {
                            Color { a: 0.4, ..accent }
                        } else {
                            Color::TRANSPARENT
                        },
                        width: 1.0,
                        radius: 10.0.into(),
                    },
                    ..Default::default()
                }
            });
        nav_col = nav_col.push(nav_btn);
    }

    let sidebar = container(nav_col)
        .height(Length::Fill)
        .style(move |_| container::Style {
            background: Some(t.sidebar_bg.into()),
            border: Border {
                color: t.border_hairline,
                width: 1.0,
                radius: 0.0.into(),
            },
            ..Default::default()
        });

    let workspace = row![sidebar, render_screen(state)].height(Length::Fill);
    let mut root_col = column![titlebar, workspace]
        .width(Length::Fill)
        .height(Length::Fill);

    if state.palette_open {
        let q = state.palette_query.to_ascii_lowercase();
        let mut results = column![].spacing(4);
        for s in Screen::ALL {
            if q.is_empty() || s.label().to_ascii_lowercase().contains(&q) {
                results = results.push(pill_button(
                    format!("Go to {}", s.label()),
                    t.accent_primary,
                    Message::Navigate(s),
                ));
            }
        }
        let commands = [
            (
                "Action: Pause Protection (5m)",
                t.accent_warn,
                Message::Pause5m,
            ),
            (
                "Action: Resume Protection",
                t.accent_shield,
                Message::ResumeProtection,
            ),
            (
                "Action: Silent Gaming Mode",
                t.accent_primary,
                Message::ToggleSilentGaming,
            ),
            (
                "Action: Sync Open-Source Lists Now",
                t.accent_primary,
                Message::UpdateFiltersNow,
            ),
            (
                "Action: Benchmark Encrypted DNS",
                t.accent_primary,
                Message::BenchmarkDns,
            ),
            (
                "Action: Hide Window to Tray",
                t.text_secondary,
                Message::HideToTray,
            ),
        ];
        for (label, color, act) in commands {
            if q.is_empty() || label.to_ascii_lowercase().contains(&q) {
                results = results.push(pill_button(label, color, act));
            }
        }
        root_col = root_col.push(container(bento_card(
            &t,
            column![
                text_input("Type a screen or command...", &state.palette_query)
                    .on_input(Message::PaletteQueryChanged)
                    .padding(8),
                results,
            ]
            .spacing(8),
        )));
    }

    container(root_col)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(move |_| container::Style {
            background: Some(t.window_bg.into()),
            text_color: Some(t.text_primary),
            ..Default::default()
        })
        .into()
}

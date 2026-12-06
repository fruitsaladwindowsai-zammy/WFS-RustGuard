use crate::error::{UiError, UiResult};
use muda::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tokio::sync::mpsc;
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

/// Embedded 64x64 RGBA brand icon (obsidian squircle neon shield).
pub const BRAND_ICON_64: &[u8] = include_bytes!("brand_icon_64.rgba");

/// Actions triggered from the Windows system tray context menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayAction {
    /// Open or restore main window.
    Open,
    /// Toggle protection active/paused.
    ToggleProtection,
    /// Pause for 5 minutes.
    Pause5m,
    /// Toggle Silent Gaming Mode.
    ToggleSilentGaming,
    /// Quit tray & UI (background service keeps protecting).
    Quit,
}

/// Manages the native Windows system tray icon and menu.
pub struct RustGuardTray {
    _tray: TrayIcon,
}

impl RustGuardTray {
    /// Create the Windows system tray icon and start forwarding menu events on `tx`.
    pub fn spawn(tx: mpsc::UnboundedSender<TrayAction>) -> UiResult<Self> {
        Self::spawn_with(move |action| {
            let _ = tx.send(action);
        })
    }

    /// Create the Windows system tray icon and forward menu events to `on_action`.
    pub fn spawn_with<F>(on_action: F) -> UiResult<Self>
    where
        F: Fn(TrayAction) + Send + 'static,
    {
        let menu = Menu::new();
        let open_item = MenuItem::new("Open WFS-RustGuard", true, None);
        let toggle_item = MenuItem::new("Pause / Resume Protection", true, None);
        let pause5_item = MenuItem::new("Pause for 5 minutes", true, None);
        let gaming_item = MenuItem::new("Silent / Gaming Mode", true, None);
        let quit_item = MenuItem::new("Exit Tray UI (Service keeps running)", true, None);

        let open_id = open_item.id().clone();
        let toggle_id = toggle_item.id().clone();
        let pause5_id = pause5_item.id().clone();
        let gaming_id = gaming_item.id().clone();
        let quit_id = quit_item.id().clone();

        let _ = menu.append_items(&[
            &open_item,
            &PredefinedMenuItem::separator(),
            &toggle_item,
            &pause5_item,
            &gaming_item,
            &PredefinedMenuItem::separator(),
            &quit_item,
        ]);

        let icon = build_shield_rgba_icon()?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("WFS-RustGuard — Protected")
            .with_icon(icon)
            .build()
            .map_err(|e| UiError::TrayIcon(e.to_string()))?;

        std::thread::Builder::new()
            .name("rustguard-tray-events".to_string())
            .spawn(move || {
                while let Ok(ev) = MenuEvent::receiver().recv() {
                    let action = if ev.id == open_id {
                        TrayAction::Open
                    } else if ev.id == toggle_id {
                        TrayAction::ToggleProtection
                    } else if ev.id == pause5_id {
                        TrayAction::Pause5m
                    } else if ev.id == gaming_id {
                        TrayAction::ToggleSilentGaming
                    } else if ev.id == quit_id {
                        TrayAction::Quit
                    } else {
                        continue;
                    };
                    let is_quit = action == TrayAction::Quit;
                    on_action(action);
                    if is_quit {
                        break;
                    }
                }
            })
            .map_err(|e| UiError::TrayIcon(e.to_string()))?;

        Ok(Self { _tray: tray })
    }
}

fn build_shield_rgba_icon() -> UiResult<Icon> {
    Icon::from_rgba(BRAND_ICON_64.to_vec(), 64, 64).map_err(|e| UiError::TrayIcon(e.to_string()))
}

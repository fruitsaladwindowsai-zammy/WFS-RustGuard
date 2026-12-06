#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(rustdoc::broken_intra_doc_links)]

//! Native Windows 11 Iced+wgpu GUI.
//!
//! This crate provides:
//! - 9 main screens: Home, DNS, Firewall, Filters, Stealth, Userscripts, Proxy, Logs, Settings
//! - Windows 11 Mica/Acrylic DWM backdrop via `windows` crate
//! - Custom titlebar with `WM_NCHITTEST` for native snap layouts
//! - Apple-inspired spring physics animations (60–144 FPS)
//! - System tray icon with context menu and instant reopen
//! - Windows Toast notifications
//! - Zero idle CPU/GPU when tray-hibernated (< 5 MB RSS)

pub mod animation;
pub mod app;
pub mod components;
pub mod error;
pub mod ipc_client;
pub mod notifications;
pub mod screens;
pub mod settings_ui;
pub mod state;
pub mod theme;
pub mod tray;
pub mod window;

pub use animation::*;
pub use app::*;
pub use components::*;
pub use error::*;
pub use ipc_client::*;
pub use notifications::*;
pub use screens::*;
pub use settings_ui::*;
pub use state::*;
pub use theme::*;
pub use tray::*;
pub use window::*;

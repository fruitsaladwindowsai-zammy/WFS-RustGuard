#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![warn(missing_docs, rustdoc::broken_intra_doc_links)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! RustGuard native Windows 11 Iced + wgpu UI entry point.

use rustguard_ui::{app::RustGuardApp, UiResult};

fn main() -> UiResult<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    RustGuardApp::run()
}

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![warn(missing_docs, rustdoc::broken_intra_doc_links)]

//! RustGuard Windows Service entry point.

use rustguard_service::{
    service::{define_windows_service, install_service, run_console, uninstall_service},
    ServiceResult,
};
use tracing::info;

fn main() -> ServiceResult<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--console") {
        info!("Starting RustGuard Service in foreground console mode");
        return run_console();
    }
    if args.iter().any(|a| a == "--install") {
        return install_service();
    }
    if args.iter().any(|a| a == "--uninstall") {
        return uninstall_service();
    }

    info!("Starting RustGuard Windows Service via SCM");
    define_windows_service()
}

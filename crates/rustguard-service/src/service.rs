use crate::error::{ServiceError, ServiceResult};
use crate::orchestrator::ServiceOrchestrator;
use std::ffi::OsString;
use std::time::Duration;
use tracing::{error, info};
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher, service_manager};

const SERVICE_NAME: &str = "RustGuardSvc";
const SERVICE_DISPLAY: &str = "WFS-RustGuard Privacy & Firewall Service";

define_windows_service!(ffi_service_main, rustguard_service_main);

/// Entry point invoked by Windows Service Control Manager (SCM).
pub fn define_windows_service() -> ServiceResult<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(ServiceError::WinSvc)
}

/// Run in interactive console mode (for development/debugging without SCM).
pub fn run_console() -> ServiceResult<()> {
    let orch = ServiceOrchestrator::new();
    let shut = orch.shutdown_handle();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let shut_ctrl = shut.clone();
    std::thread::spawn(move || {
        rt.block_on(async move {
            let _ = tokio::signal::ctrl_c().await;
            info!("Ctrl+C received, stopping console service...");
            shut_ctrl.notify_waiters();
        });
    });

    orch.run_blocking()
}

/// Register `RustGuardSvc` with Windows SCM (`LocalSystem`, auto-start).
pub fn install_service() -> ServiceResult<()> {
    let mgr = service_manager::ServiceManager::local_computer(
        None::<&str>,
        service_manager::ServiceManagerAccess::CONNECT
            | service_manager::ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let exe_path = std::env::current_exe()?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path,
        launch_arguments: vec![],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let svc = mgr.create_service(&info, ServiceAccess::CHANGE_CONFIG)?;
    let _ = svc.set_description(
        "System-wide Rust ad blocker, encrypted DNS, HTTPS MITM filter, and WFP firewall.",
    );
    info!("Installed Windows service '{}'", SERVICE_NAME);
    Ok(())
}

/// Uninstall `RustGuardSvc` from Windows SCM.
pub fn uninstall_service() -> ServiceResult<()> {
    let mgr = service_manager::ServiceManager::local_computer(
        None::<&str>,
        service_manager::ServiceManagerAccess::CONNECT,
    )?;
    let svc = mgr.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::DELETE)?;
    let _ = svc.stop();
    svc.delete()?;
    info!("Uninstalled Windows service '{}'", SERVICE_NAME);
    Ok(())
}

fn rustguard_service_main(_arguments: Vec<OsString>) {
    let orch = ServiceOrchestrator::new();
    let shut = orch.shutdown_handle();

    let status_handle =
        match service_control_handler::register(SERVICE_NAME, move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                shut.notify_waiters();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }) {
            Ok(h) => h,
            Err(e) => {
                error!("Failed to register service control handler: {}", e);
                return;
            }
        };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    if let Err(e) = orch.run_blocking() {
        error!("Service orchestrator exited with error: {}", e);
    }

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}

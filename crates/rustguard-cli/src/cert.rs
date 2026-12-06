use crate::error::{CliError, CliResult};
use crate::ipc_client::connect_service;
use rustguard_ipc::protocol::{CertExportFormat, IpcRequest, IpcResponse, ResponseData};
use std::path::Path;

/// Print Root CA status.
pub async fn cert_status(json: bool) -> CliResult<()> {
    let mut client = connect_service().await?;
    match client.request(IpcRequest::GetCertificateStatus).await? {
        IpcResponse::Ok {
            data: ResponseData::CertificateStatus(st),
        } => {
            if json {
                crate::output::print_json(&st)?;
            } else {
                println!(
                    "Installed: {} | Windows Store: {} | Firefox Policy: {}",
                    st.installed, st.in_system_store, st.in_firefox_policy
                );
                if let Some(fp) = st.fingerprint_sha256 {
                    println!("SHA-256: {}", fp);
                }
            }
            Ok(())
        }
        IpcResponse::Err { message, .. } => Err(CliError::Command(message)),
        _ => Err(CliError::Command("Unexpected response".to_string())),
    }
}

/// Install Root CA into system trust store.
pub async fn cert_install() -> CliResult<()> {
    let mut client = connect_service().await?;
    match client.request(IpcRequest::InstallRootCert).await? {
        IpcResponse::Ok { .. } => {
            println!("Root CA installed successfully.");
            Ok(())
        }
        IpcResponse::Err { message, .. } => Err(CliError::Command(message)),
    }
}

/// Export Root CA certificate to `out_path`.
pub async fn cert_export(out_path: &Path, pem: bool) -> CliResult<()> {
    let mut client = connect_service().await?;
    let format = if pem {
        CertExportFormat::Pem
    } else {
        CertExportFormat::Der
    };
    match client
        .request(IpcRequest::ExportRootCert { format })
        .await?
    {
        IpcResponse::Ok {
            data: ResponseData::CertificateExport(bytes),
        } => {
            std::fs::write(out_path, bytes)?;
            println!("Exported Root CA to {}", out_path.display());
            Ok(())
        }
        IpcResponse::Err { message, .. } => Err(CliError::Command(message)),
        _ => Err(CliError::Command("Unexpected response".to_string())),
    }
}

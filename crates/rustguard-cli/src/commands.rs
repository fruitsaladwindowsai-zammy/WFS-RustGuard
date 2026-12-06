use crate::cert::{cert_export, cert_install, cert_status};
use crate::diagnostics::{benchmark_dns, follow_logs, run_native_messaging_host};
use crate::error::{CliError, CliResult};
use crate::ipc_client::connect_service;
use clap::{Parser, Subcommand};
use clap_complete::Shell;
use rustguard_ipc::protocol::{IpcRequest, IpcResponse, ResponseData};
use std::path::PathBuf;

/// WFS-RustGuard command-line controller (`rustguardctl`).
#[derive(Debug, Parser)]
#[command(
    name = "rustguardctl",
    version,
    about = "Control and inspect WFS-RustGuard"
)]
pub struct Cli {
    /// Output JSON instead of human-readable tables.
    #[arg(long, global = true)]
    pub json: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Commands,
}

/// Supported CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Show live service status & memory/cache stats.
    Status,
    /// Pause protection (optionally for `seconds`).
    Pause {
        /// Optional pause duration in seconds.
        #[arg(long)]
        seconds: Option<i64>,
    },
    /// Resume protection.
    Resume,
    /// Switch active profile.
    Profile {
        /// Profile name (e.g. default, strict, gaming, work, kids).
        name: String,
    },
    /// DNS operations.
    Dns {
        #[command(subcommand)]
        action: DnsCommands,
    },
    /// Filter operations.
    Filter {
        #[command(subcommand)]
        action: FilterCommands,
    },
    /// Certificate trust management.
    Cert {
        #[command(subcommand)]
        action: CertCommands,
    },
    /// Stream live filtering logs.
    Logs {
        /// Follow live events.
        #[arg(long)]
        follow: bool,
    },
    /// Emergency reset of all RustGuard WFP filters.
    WfpReset,
    /// Run as Browser Native Messaging stdio host.
    NativeMessaging,
    /// Generate shell completions.
    Completions {
        /// Target shell.
        shell: Shell,
    },
}

/// DNS subcommands.
#[derive(Debug, Subcommand)]
pub enum DnsCommands {
    /// Benchmark enabled encrypted DNS upstreams.
    Benchmark,
    /// Flush local DNS cache.
    Flush,
}

/// Filter subcommands.
#[derive(Debug, Subcommand)]
pub enum FilterCommands {
    /// Trigger immediate open-source filter sync.
    Update,
    /// Test a URL against active filter rules.
    Test {
        /// URL to test.
        url: String,
        /// Resource type (`document`, `script`, `image`, `xhr`).
        #[arg(long, default_value = "document")]
        resource_type: String,
    },
}

/// Certificate subcommands.
#[derive(Debug, Subcommand)]
pub enum CertCommands {
    /// Inspect Root CA trust status.
    Status,
    /// Install Root CA to Windows & Firefox trust stores.
    Install,
    /// Export Root CA certificate.
    Export {
        /// Output path.
        path: PathBuf,
        /// Export as PEM instead of DER.
        #[arg(long)]
        pem: bool,
    },
}

impl Cli {
    /// Execute the parsed CLI command.
    pub async fn execute(self) -> CliResult<()> {
        match self.command {
            Commands::Status => {
                let mut client = connect_service().await?;
                let st = client.get_status().await?;
                if self.json {
                    crate::output::print_json(&st)?;
                } else {
                    println!(
                        "RustGuard Running={} | Profile={} | State={:?} | Uptime={}s | RSS={}MB",
                        st.running,
                        st.active_profile,
                        st.protection_state,
                        st.uptime_secs,
                        st.memory_rss_mb
                    );
                }
                Ok(())
            }
            Commands::Pause { seconds } => {
                let mut client = connect_service().await?;
                let until = seconds.map(|s| chrono::Utc::now() + chrono::Duration::seconds(s));
                client.pause_protection(until).await?;
                println!("Protection paused.");
                Ok(())
            }
            Commands::Resume => {
                let mut client = connect_service().await?;
                client.resume_protection().await?;
                println!("Protection resumed.");
                Ok(())
            }
            Commands::Profile { name } => {
                let mut client = connect_service().await?;
                match client
                    .request(IpcRequest::SetActiveProfile { name: name.clone() })
                    .await?
                {
                    IpcResponse::Ok { .. } => {
                        println!("Switched active profile to '{}'", name);
                        Ok(())
                    }
                    IpcResponse::Err { message, .. } => Err(CliError::Command(message)),
                }
            }
            Commands::Dns { action } => match action {
                DnsCommands::Benchmark => benchmark_dns().await,
                DnsCommands::Flush => {
                    let mut client = connect_service().await?;
                    let _ = client.request(IpcRequest::FlushDnsCache).await?;
                    println!("DNS cache flushed.");
                    Ok(())
                }
            },
            Commands::Filter { action } => match action {
                FilterCommands::Update => {
                    let mut client = connect_service().await?;
                    let _ = client.request(IpcRequest::UpdateFilters).await?;
                    println!("Filter lists updated.");
                    Ok(())
                }
                FilterCommands::Test { url, resource_type } => {
                    let mut client = connect_service().await?;
                    match client
                        .request(IpcRequest::TestFilter { url, resource_type })
                        .await?
                    {
                        IpcResponse::Ok {
                            data: ResponseData::FilterTestResult(res),
                        } => {
                            if self.json {
                                crate::output::print_json(&res)?;
                            } else {
                                println!(
                                    "Matched={} | Action={:?} | Rule={}",
                                    res.matched,
                                    res.action,
                                    res.rule.as_deref().unwrap_or("-")
                                );
                            }
                            Ok(())
                        }
                        IpcResponse::Err { message, .. } => Err(CliError::Command(message)),
                        _ => Err(CliError::Command("Unexpected response".to_string())),
                    }
                }
            },
            Commands::Cert { action } => match action {
                CertCommands::Status => cert_status(self.json).await,
                CertCommands::Install => cert_install().await,
                CertCommands::Export { path, pem } => cert_export(&path, pem).await,
            },
            Commands::Logs { follow } => {
                if follow {
                    follow_logs(self.json).await
                } else {
                    let mut client = connect_service().await?;
                    let stats = match client
                        .request(IpcRequest::GetAggregatedStats { since: None })
                        .await?
                    {
                        IpcResponse::Ok {
                            data: ResponseData::AggregatedStats(s),
                        } => s,
                        _ => Default::default(),
                    };
                    crate::output::print_json(&stats)?;
                    Ok(())
                }
            }
            Commands::WfpReset => {
                let mut client = connect_service().await?;
                let _ = client.request(IpcRequest::ResetWfp).await?;
                println!("RustGuard WFP filters reset.");
                Ok(())
            }
            Commands::NativeMessaging => run_native_messaging_host().await,
            Commands::Completions { shell } => {
                crate::completions::print_completions(shell);
                Ok(())
            }
        }
    }
}

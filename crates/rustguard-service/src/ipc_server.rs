use crate::subsystems::Subsystems;
use rustguard_core::flow::ProtectionState;
use rustguard_core::rule::FilterList;
use rustguard_filter::diff_updater::default_opensource_sources;
use rustguard_firewall::app_discovery::discover_apps;
use rustguard_ipc::protocol::{
    CertExportFormat, DiscoveredAppInfo, FilterTestResult, IpcErrorCode, IpcRequest, IpcResponse,
    ResponseData, ServiceStatus, UserscriptInfo, VersionInfo,
};
use rustguard_ipc::server::IpcHandler;
use std::sync::Arc;

/// Handles all Named Pipe RPCs from `rustguard-ui` and `rustguardctl`.
pub struct ServiceIpcHandler {
    sub: Arc<Subsystems>,
}

impl ServiceIpcHandler {
    /// Create a new IPC request handler backed by `Subsystems`.
    pub fn new(sub: Arc<Subsystems>) -> Self {
        Self { sub }
    }
}

impl IpcHandler for ServiceIpcHandler {
    async fn handle_request(&self, request: IpcRequest) -> IpcResponse {
        match request {
            IpcRequest::GetStatus => {
                let state = **self.sub.protection_state.load();
                let cfg = self.sub.config.load();
                let dns_stats = self.sub.dns_server.stats();
                IpcResponse::Ok {
                    data: ResponseData::Status(ServiceStatus {
                        running: true,
                        uptime_secs: self.sub.started_at.elapsed().as_secs(),
                        protection_state: state,
                        active_profile: cfg.active_profile.clone(),
                        version: env!("CARGO_PKG_VERSION").to_string(),
                        pid: std::process::id(),
                        memory_rss_mb: 24,
                        active_flows: self.sub.telemetry.aggregated_stats().total_flows,
                        dns_cache_size: dns_stats.cache_size,
                        cert_cache_size: self.sub.ca.leaf_cache_len(),
                    }),
                }
            }
            IpcRequest::GetConfig => IpcResponse::Ok {
                data: ResponseData::Config((**self.sub.config.load()).clone()),
            },
            IpcRequest::UpdateConfig { config } => {
                if !self.sub.lock.is_unlocked() {
                    return IpcResponse::Err {
                        code: IpcErrorCode::PermissionDenied,
                        message: "Protection lock active; verify PIN first".to_string(),
                    };
                }
                self.sub.proxy_cfg.store(Arc::new(config.proxy.clone()));
                self.sub.stealth_cfg.store(Arc::new(config.stealth.clone()));
                self.sub.firewall.update_config(config.firewall.clone());
                self.sub.config.store(Arc::new(config.clone()));
                let _ = self.sub.config_store.save(&config).await;
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::GetActiveProfile => {
                let cfg = self.sub.config.load();
                match cfg.active_profile() {
                    Some(p) => IpcResponse::Ok {
                        data: ResponseData::ActiveProfile(p.clone()),
                    },
                    None => IpcResponse::Err {
                        code: IpcErrorCode::NotFound,
                        message: "Active profile not found".to_string(),
                    },
                }
            }
            IpcRequest::SetActiveProfile { name } => {
                let mut cfg = (**self.sub.config.load()).clone();
                if !cfg.profiles.contains_key(&name) {
                    return IpcResponse::Err {
                        code: IpcErrorCode::NotFound,
                        message: format!("Unknown profile '{}'", name),
                    };
                }
                cfg.active_profile = name;
                self.sub.config.store(Arc::new(cfg.clone()));
                let _ = self.sub.config_store.save(&cfg).await;
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::GetProfiles => IpcResponse::Ok {
                data: ResponseData::Profiles(self.sub.config.load().profiles.clone()),
            },
            IpcRequest::GetProtectionState => IpcResponse::Ok {
                data: ResponseData::ProtectionState(**self.sub.protection_state.load()),
            },
            IpcRequest::SetProtectionState { state } => {
                self.sub.protection_state.store(Arc::new(state));
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::PauseProtection { until } => {
                self.sub
                    .protection_state
                    .store(Arc::new(ProtectionState::Paused { until }));
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::ResumeProtection => {
                self.sub
                    .protection_state
                    .store(Arc::new(ProtectionState::Active));
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::ArmKillSwitch => {
                if let Some(wfp) = &self.sub.wfp {
                    let _ = wfp.set_kill_switch(true);
                }
                self.sub
                    .protection_state
                    .store(Arc::new(ProtectionState::KillSwitchArmed));
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::DisarmKillSwitch => {
                if let Some(wfp) = &self.sub.wfp {
                    let _ = wfp.set_kill_switch(false);
                }
                self.sub
                    .protection_state
                    .store(Arc::new(ProtectionState::Active));
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::GetAggregatedStats { .. } => IpcResponse::Ok {
                data: ResponseData::AggregatedStats(self.sub.telemetry.aggregated_stats()),
            },
            IpcRequest::TestFilter { url, resource_type } => {
                let rtype = match resource_type.to_ascii_lowercase().as_str() {
                    "script" => rustguard_core::flow::ResourceType::Script,
                    "image" => rustguard_core::flow::ResourceType::Image,
                    "stylesheet" | "style" => rustguard_core::flow::ResourceType::Style,
                    "xhr" | "xmlhttprequest" => rustguard_core::flow::ResourceType::Xmlhttprequest,
                    _ => rustguard_core::flow::ResourceType::Document,
                };
                let eval = self.sub.filter_engine.check_request(&url, None, rtype);
                IpcResponse::Ok {
                    data: ResponseData::FilterTestResult(FilterTestResult {
                        url,
                        matched: matches!(
                            eval.decision,
                            rustguard_core::flow::FlowDecision::Block(_)
                        ),
                        rule: eval.matched_rule,
                        filter_list: None,
                        action: eval.decision,
                    }),
                }
            }
            IpcRequest::UpdateFilters => {
                let _ = self.sub.sync_all_sources_now().await;
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::GetFilterLists => {
                let lists = default_opensource_sources()
                    .into_iter()
                    .map(|s| FilterList {
                        id: s.id,
                        name: s.name,
                        url: s.url,
                        enabled: s.enabled,
                        is_custom: false,
                        last_updated: None,
                        checksum: None,
                        rule_count: self.sub.filter_engine.rule_count(),
                    })
                    .collect();
                IpcResponse::Ok {
                    data: ResponseData::FilterLists(lists),
                }
            }
            IpcRequest::GetFirewallRules => {
                let rules = self
                    .sub
                    .firewall
                    .rules()
                    .into_iter()
                    .map(|r| rustguard_ipc::protocol::FirewallRule {
                        app_id: r.app_id,
                        action: r.action,
                        domains: r.domains,
                        ports: r.ports,
                        protocols: r.protocols,
                    })
                    .collect();
                IpcResponse::Ok {
                    data: ResponseData::FirewallRules(rules),
                }
            }
            IpcRequest::AddFirewallRule { rule } | IpcRequest::UpdateFirewallRule { rule } => {
                let mut cfg = (**self.sub.config.load()).clone();
                cfg.firewall.rules.retain(|r| r.app_id != rule.app_id);
                cfg.firewall
                    .rules
                    .push(rustguard_core::config::AppFirewallRule {
                        app_id: rule.app_id,
                        action: rule.action,
                        domains: rule.domains,
                        ports: rule.ports,
                        protocols: rule.protocols,
                    });
                self.sub.firewall.update_config(cfg.firewall.clone());
                self.sub.config.store(Arc::new(cfg.clone()));
                let _ = self.sub.config_store.save(&cfg).await;
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::RemoveFirewallRule { app_id } => {
                let mut cfg = (**self.sub.config.load()).clone();
                cfg.firewall.rules.retain(|r| r.app_id != app_id);
                self.sub.firewall.update_config(cfg.firewall.clone());
                self.sub.config.store(Arc::new(cfg.clone()));
                let _ = self.sub.config_store.save(&cfg).await;
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::GetDnsStats => IpcResponse::Ok {
                data: ResponseData::DnsStats(self.sub.dns_server.stats()),
            },
            IpcRequest::FlushDnsCache => {
                self.sub.dns_server.flush_cache();
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::BenchmarkDns => {
                let _ = self.sub.dns_server.benchmark_upstreams().await;
                IpcResponse::Ok {
                    data: ResponseData::DnsStats(self.sub.dns_server.stats()),
                }
            }
            IpcRequest::GetCertificateStatus => IpcResponse::Ok {
                data: ResponseData::CertificateStatus(self.sub.ca.status()),
            },
            IpcRequest::InstallRootCert => match self.sub.ca.install_to_system() {
                Ok(()) => IpcResponse::Ok {
                    data: ResponseData::Unit,
                },
                Err(e) => IpcResponse::Err {
                    code: IpcErrorCode::CertError,
                    message: e.to_string(),
                },
            },
            IpcRequest::ExportRootCert { format } => {
                let bytes = match format {
                    CertExportFormat::Pem => self.sub.ca.ca_pem().as_bytes().to_vec(),
                    CertExportFormat::Der | CertExportFormat::Pfx => self.sub.ca.ca_der().to_vec(),
                };
                IpcResponse::Ok {
                    data: ResponseData::CertificateExport(bytes),
                }
            }
            IpcRequest::RemoveRootCert => match self.sub.ca.uninstall_from_system() {
                Ok(()) => IpcResponse::Ok {
                    data: ResponseData::Unit,
                },
                Err(e) => IpcResponse::Err {
                    code: IpcErrorCode::CertError,
                    message: e.to_string(),
                },
            },
            IpcRequest::ResetWfp => {
                let _ = rustguard_wfp::wfp_session::WfpSession::reset_all_rustguard_filters();
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::GetVersion => IpcResponse::Ok {
                data: ResponseData::Version(VersionInfo {
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    git_hash: None,
                    build_date: "2026-12-06".to_string(),
                    rust_version: "1.100".to_string(),
                    target: "x86_64-pc-windows".to_string(),
                }),
            },
            IpcRequest::ResolveAskPrompt { prompt_id, allow } => {
                self.sub.firewall.ask_queue().resolve(prompt_id, allow);
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::VerifyPin { pin } => IpcResponse::Ok {
                data: ResponseData::Bool(self.sub.lock.verify_and_unlock(&pin)),
            },
            IpcRequest::SetPin { new_pin } => {
                let _ = self.sub.lock.set_pin(&new_pin);
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::GetDiscoveredApps => {
                let coex = self.sub.proxy_cfg.load().extension_coexistence_apps.clone();
                let apps = discover_apps()
                    .into_iter()
                    .map(|a| {
                        let enabled = coex.iter().any(|x| {
                            a.exe_path
                                .to_ascii_lowercase()
                                .ends_with(&x.to_ascii_lowercase())
                        });
                        DiscoveredAppInfo {
                            app_id: a.app_id,
                            exe_path: a.exe_path,
                            display_name: a.display_name,
                            active_pid: a.active_pid,
                            is_browser: a.is_browser,
                            coexistence_enabled: enabled,
                        }
                    })
                    .collect();
                IpcResponse::Ok {
                    data: ResponseData::DiscoveredApps(apps),
                }
            }
            IpcRequest::SetBrowserCoexistence {
                app_exe,
                coexistence,
            } => {
                let mut cfg = (**self.sub.config.load()).clone();
                cfg.proxy
                    .extension_coexistence_apps
                    .retain(|a| !a.eq_ignore_ascii_case(&app_exe));
                if coexistence {
                    cfg.proxy.extension_coexistence_apps.push(app_exe);
                }
                self.sub.proxy_cfg.store(Arc::new(cfg.proxy.clone()));
                self.sub.config.store(Arc::new(cfg.clone()));
                let _ = self.sub.config_store.save(&cfg).await;
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::GetUserscripts => {
                let list = self
                    .sub
                    .userscripts
                    .list()
                    .into_iter()
                    .map(|s| UserscriptInfo {
                        id: s.metadata.id,
                        name: s.metadata.name,
                        version: s.metadata.version,
                        description: s.metadata.description,
                        enabled: s.enabled,
                        matches: s.metadata.matches,
                    })
                    .collect();
                IpcResponse::Ok {
                    data: ResponseData::Userscripts(list),
                }
            }
            IpcRequest::InstallUserscript { source, enabled } => {
                match self.sub.userscripts.install_source(&source, enabled) {
                    Ok(_) => IpcResponse::Ok {
                        data: ResponseData::Unit,
                    },
                    Err(e) => IpcResponse::Err {
                        code: IpcErrorCode::InvalidInput,
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::ToggleUserscript { id, enabled } => {
                self.sub.userscripts.set_enabled(&id, enabled);
                IpcResponse::Ok {
                    data: ResponseData::Unit,
                }
            }
            IpcRequest::GetAutoBypassedApps => IpcResponse::Ok {
                data: ResponseData::AutoBypassed(
                    self.sub.mitm_proxy.bypass_learner().learned_entries(),
                ),
            },
            _ => IpcResponse::Ok {
                data: ResponseData::Unit,
            },
        }
    }
}

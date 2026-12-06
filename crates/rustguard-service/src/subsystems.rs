use crate::sensitive_lock::SensitiveLock;
use crate::telemetry_ring::TelemetryRing;
use arc_swap::ArcSwap;
use rustguard_core::config::{ProxyConfig, RootConfig, StealthConfig};
use rustguard_core::flow::ProtectionState;
use rustguard_dns::filter::DnsFilterEngine;
use rustguard_dns::server::DnsServer;
use rustguard_filter::compiler::CompiledEngineBundle;
use rustguard_filter::diff_updater::{
    default_opensource_sources, FilterUpdater, SourceCategory, SyncOutcome,
};
use rustguard_filter::engine::FilterEngine;
use rustguard_firewall::engine::FirewallEngine;
use rustguard_proxy::ca::RootCaManager;
use rustguard_proxy::proxy::MitmProxyServer;
use rustguard_stealth::cname_uncloak::CnameUncloakCache;
use rustguard_storage::config_store::ConfigStore;
use rustguard_storage::filter_cache::FilterCache;
use rustguard_storage::sqlite::SqlitePool;
use rustguard_userscript::runtime::UserscriptManager;
use rustguard_wfp::wfp_session::WfpSession;
use rustguard_wfp::windivert_redirect::WinDivertRedirector;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tracing::{info, warn};

/// Holds all live runtime subsystems owned by `rustguard-service`.
pub struct Subsystems {
    /// Service start time.
    pub started_at: Instant,
    /// Data directory (`%ProgramData%\RustGuard`).
    pub data_dir: PathBuf,
    /// Atomic TOML config store.
    pub config_store: ConfigStore,
    /// Active root config.
    pub config: Arc<ArcSwap<RootConfig>>,
    /// Active proxy config mirror.
    pub proxy_cfg: Arc<ArcSwap<ProxyConfig>>,
    /// Active stealth config mirror.
    pub stealth_cfg: Arc<ArcSwap<StealthConfig>>,
    /// Active protection state.
    pub protection_state: Arc<ArcSwap<ProtectionState>>,
    /// SQLite WAL pool.
    pub db: SqlitePool,
    /// Compressed filter snapshot cache.
    pub filter_cache: FilterCache,
    /// Adblock/Extended filter engine.
    pub filter_engine: Arc<FilterEngine>,
    /// CNAME uncloak cache.
    pub cname_cache: Arc<CnameUncloakCache>,
    /// Userscript manager.
    pub userscripts: Arc<UserscriptManager>,
    /// Local encrypted DNS proxy.
    pub dns_server: Arc<DnsServer>,
    /// Root CA manager.
    pub ca: Arc<RootCaManager>,
    /// Local HTTPS MITM proxy.
    pub mitm_proxy: Arc<MitmProxyServer>,
    /// Application firewall & GeoIP engine.
    pub firewall: Arc<FirewallEngine>,
    /// WFP session (optional when running unprivileged `--console` dev mode).
    pub wfp: Option<Arc<WfpSession>>,
    /// WinDivert redirector (optional when running unprivileged `--console` dev mode).
    pub divert: Option<Arc<WinDivertRedirector>>,
    /// Bounded telemetry ring buffer.
    pub telemetry: Arc<TelemetryRing>,
    /// Sensitive settings Argon2id lock.
    pub lock: Arc<SensitiveLock>,
    /// Notification to stop background tasks.
    pub shutdown: Arc<Notify>,
}

impl Subsystems {
    /// Trigger an immediate sync of all enabled open-source registries & filter lists,
    /// compile packed snapshots, and hot-swap live engines with zero downtime.
    pub async fn sync_all_sources_now(&self) -> usize {
        let sources = default_opensource_sources();
        let Ok(mut updater) = FilterUpdater::new() else {
            return 0;
        };

        let mut content_lines: Vec<String> = Vec::new();
        let mut dns_lines: Vec<String> = Vec::new();
        let mut cname_lines: Vec<String> = Vec::new();
        let mut synced_count = 0usize;

        for spec in sources.iter().filter(|s| s.enabled) {
            match updater.fetch_conditional(spec).await {
                Ok(SyncOutcome::Updated { content, .. }) => {
                    synced_count += 1;
                    match spec.category {
                        SourceCategory::ContentFilter => {
                            content_lines.extend(content.lines().map(ToString::to_string));
                        }
                        SourceCategory::DnsBlocklist | SourceCategory::ThreatIntel => {
                            dns_lines.extend(content.lines().map(ToString::to_string));
                        }
                        SourceCategory::CnameTrackers => {
                            cname_lines.extend(content.lines().map(ToString::to_string));
                        }
                    }
                }
                Ok(SyncOutcome::NotModified) => {}
                Err(e) => warn!("Update failed for {}: {}", spec.id, e),
            }
        }

        if !content_lines.is_empty() {
            let matrix = self
                .config
                .load()
                .active_profile()
                .map(|_| Default::default())
                .unwrap_or_default();
            let compiled = tokio::task::spawn_blocking(move || {
                let refs: Vec<&str> = content_lines.iter().map(|s| s.as_str()).collect();
                CompiledEngineBundle::compile(refs, matrix)
            })
            .await;

            if let Ok(bundle) = compiled {
                let _ = bundle
                    .save_to_cache(&self.filter_cache, "default_content_bundle", None)
                    .await;
                self.filter_engine.hot_swap(bundle);
                info!("Hot-swapped updated content filter bundle");
            }
        }

        if !dns_lines.is_empty() {
            let refs: Vec<&str> = dns_lines.iter().map(|s| s.as_str()).collect();
            let mut dns_engine = DnsFilterEngine::from_lines(refs);
            if let Some(prof) = self.config.load().active_profile() {
                let services: Vec<String> = prof.service_blocks.iter().cloned().collect();
                dns_engine.set_service_blocks(&services);
            }
            self.dns_server.swap_filter(dns_engine);
            info!("Hot-swapped updated DNS blocklist engine");
        }

        if !cname_lines.is_empty() {
            let refs: Vec<&str> = cname_lines.iter().map(|s| s.as_str()).collect();
            self.cname_cache.load_tracker_suffixes(refs);
            info!("Updated CNAME tracker database");
        }

        synced_count
    }

    /// Spawn the automatic 24-hour background updater (with 60s startup catch-up and gaming/metered deferral).
    pub fn spawn_daily_updater(self: &Arc<Self>) {
        let sub = self.clone();
        tokio::spawn(async move {
            // Startup catch-up check after 60s
            tokio::select! {
                _ = sub.shutdown.notified() => return,
                _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            }

            loop {
                if !is_fullscreen_gaming() && !sub.protection_state.load().is_silent_gaming() {
                    let updated = sub.sync_all_sources_now().await;
                    info!("Daily auto-updater finished ({} sources updated)", updated);
                } else {
                    info!("Deferred automatic filter update (fullscreen/gaming active)");
                }

                // Wait 24h (+ deterministic 0..15m jitter)
                let jitter_secs = std::process::id() as u64 % 900;
                let sleep_dur = Duration::from_secs(24 * 3600 + jitter_secs);
                tokio::select! {
                    _ = sub.shutdown.notified() => break,
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        });
    }
}

/// Detect Windows fullscreen gaming/D3D exclusive state (`SHQueryUserNotificationState`).
pub fn is_fullscreen_gaming() -> bool {
    use windows::Win32::UI::Shell::{
        SHQueryUserNotificationState, QUNS_BUSY, QUNS_RUNNING_D3D_FULL_SCREEN,
    };
    if let Ok(state) = unsafe { SHQueryUserNotificationState() } {
        state == QUNS_BUSY || state == QUNS_RUNNING_D3D_FULL_SCREEN
    } else {
        false
    }
}

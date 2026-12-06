use rustguard_core::config::RootConfig;
use rustguard_core::flow::ProtectionState;
use rustguard_core::rule::FilterList;
use rustguard_core::telemetry::AggregatedStats;
use rustguard_ipc::client::IpcClient;
use rustguard_ipc::protocol::{
    CertificateStatus, DiscoveredAppInfo, DnsStats, FilterTestResult, FirewallRule, IpcRequest,
    IpcResponse, ResponseData, ServiceStatus, UserscriptInfo,
};
use rustguard_ipc::sddl::DEFAULT_PIPE_NAME;
use std::time::Duration;

/// Combined UI snapshot fetched from `rustguard-service` over Named Pipes.
#[derive(Debug, Clone, Default)]
pub struct ServiceSnapshot {
    /// True if connected to service.
    pub connected: bool,
    /// Service runtime status.
    pub status: Option<ServiceStatus>,
    /// Aggregated telemetry stats.
    pub stats: AggregatedStats,
    /// Root config.
    pub config: RootConfig,
    /// DNS stats & latencies.
    pub dns_stats: Option<DnsStats>,
    /// Root CA trust status.
    pub cert_status: Option<CertificateStatus>,
    /// Active filter lists.
    pub filter_lists: Vec<FilterList>,
    /// Discovered Windows applications.
    pub apps: Vec<DiscoveredAppInfo>,
    /// Firewall rules.
    pub firewall_rules: Vec<FirewallRule>,
    /// Installed userscripts.
    pub userscripts: Vec<UserscriptInfo>,
    /// Auto-bypassed pinned domains.
    pub auto_bypassed: Vec<(String, String)>,
}

/// Fetch a complete state snapshot asynchronously from `rustguard-service`.
pub async fn fetch_snapshot() -> ServiceSnapshot {
    let mut snap = ServiceSnapshot::default();
    let client_cfg = IpcClient::new(DEFAULT_PIPE_NAME)
        .with_max_reconnect_attempts(2)
        .with_connect_timeout(Duration::from_millis(600));
    let Ok(mut client) = client_cfg.connect_once().await else {
        return snap;
    };

    snap.connected = true;
    if let Ok(st) = client.get_status().await {
        snap.status = Some(st);
    }
    if let Ok(cfg) = client.get_config().await {
        snap.config = cfg;
    }
    if let Ok(IpcResponse::Ok {
        data: ResponseData::AggregatedStats(stats),
    }) = client
        .request(IpcRequest::GetAggregatedStats { since: None })
        .await
    {
        snap.stats = stats;
    }
    if let Ok(IpcResponse::Ok {
        data: ResponseData::DnsStats(dns),
    }) = client.request(IpcRequest::GetDnsStats).await
    {
        snap.dns_stats = Some(dns);
    }
    if let Ok(IpcResponse::Ok {
        data: ResponseData::CertificateStatus(cert),
    }) = client.request(IpcRequest::GetCertificateStatus).await
    {
        snap.cert_status = Some(cert);
    }
    if let Ok(IpcResponse::Ok {
        data: ResponseData::FilterLists(lists),
    }) = client.request(IpcRequest::GetFilterLists).await
    {
        snap.filter_lists = lists;
    }
    if let Ok(IpcResponse::Ok {
        data: ResponseData::DiscoveredApps(apps),
    }) = client.request(IpcRequest::GetDiscoveredApps).await
    {
        snap.apps = apps;
    }
    if let Ok(IpcResponse::Ok {
        data: ResponseData::FirewallRules(rules),
    }) = client.request(IpcRequest::GetFirewallRules).await
    {
        snap.firewall_rules = rules;
    }
    if let Ok(IpcResponse::Ok {
        data: ResponseData::Userscripts(scripts),
    }) = client.request(IpcRequest::GetUserscripts).await
    {
        snap.userscripts = scripts;
    }
    if let Ok(IpcResponse::Ok {
        data: ResponseData::AutoBypassed(auto),
    }) = client.request(IpcRequest::GetAutoBypassedApps).await
    {
        snap.auto_bypassed = auto;
    }

    snap
}

/// Send a single fire-and-forget IPC command and refresh snapshot.
pub async fn send_command_and_refresh(req: IpcRequest) -> ServiceSnapshot {
    let client_cfg = IpcClient::new(DEFAULT_PIPE_NAME)
        .with_max_reconnect_attempts(2)
        .with_connect_timeout(Duration::from_millis(600));
    if let Ok(mut client) = client_cfg.connect_once().await {
        let _ = client.request(req).await;
    }
    fetch_snapshot().await
}

/// Test a URL against the live service filter engine.
pub async fn test_filter_url(url: String, resource_type: String) -> Option<FilterTestResult> {
    let client_cfg = IpcClient::new(DEFAULT_PIPE_NAME);
    let mut client = client_cfg.connect_once().await.ok()?;
    match client
        .request(IpcRequest::TestFilter { url, resource_type })
        .await
        .ok()?
    {
        IpcResponse::Ok {
            data: ResponseData::FilterTestResult(res),
        } => Some(res),
        _ => None,
    }
}

/// Set protection state shortcut.
pub fn req_set_protection(state: ProtectionState) -> IpcRequest {
    IpcRequest::SetProtectionState { state }
}

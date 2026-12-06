use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use uuid::Uuid;

/// Global protection state of the service.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProtectionState {
    /// Protection is active and filtering traffic.
    #[default]
    Active,
    /// Protection is paused, optionally with a resume time.
    Paused { until: Option<DateTime<Utc>> },
    /// Kill switch armed - all traffic blocked except allowlist.
    KillSwitchArmed,
    /// Silent gaming mode - minimal logging, no UI prompts.
    SilentGaming,
}

impl ProtectionState {
    /// Check if protection is currently active (not paused or kill-switched).
    pub fn is_active(&self) -> bool {
        matches!(
            self,
            ProtectionState::Active | ProtectionState::SilentGaming
        )
    }

    /// Check if kill switch is armed.
    pub fn is_kill_switch(&self) -> bool {
        matches!(self, ProtectionState::KillSwitchArmed)
    }

    /// Check if in silent gaming mode.
    pub fn is_silent_gaming(&self) -> bool {
        matches!(self, ProtectionState::SilentGaming)
    }
}

/// Decision made for a network flow.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum FlowDecision {
    /// Allow the flow through without modification.
    Allow,
    /// Block the flow with a reason.
    Block(BlockReason),
    /// Redirect the flow to a different target.
    Redirect(RedirectTarget),
    /// Modify the flow (e.g., strip headers, inject scripts).
    Modify(Vec<StealthAction>),
    /// Bypass filtering for this flow.
    Bypass(BypassReason),
}

/// Reason for blocking a flow.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BlockReason {
    /// Matched an ad/tracking filter rule.
    FilterMatch,
    /// Matched a DNS block rule.
    DnsBlock,
    /// Matched a firewall rule.
    FirewallBlock,
    /// Domain is in parental control block list.
    ParentalBlock,
    /// Safe browsing match.
    SafeBrowsing,
    /// Kill switch is active.
    KillSwitch,
    /// Certificate pinning detected (MITM bypass).
    CertPinning,
    /// Unknown/other reason.
    Other,
}

/// Target for redirecting a flow.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum RedirectTarget {
    /// Redirect to local interstitial page.
    Interstitial { port: u16, token: String },
    /// Redirect to different IP/port.
    Address(SocketAddr),
    /// Redirect to SOCKS5 proxy.
    Socks5(SocketAddr),
    /// Redirect to HTTP proxy.
    HttpProxy(String),
}

/// Stealth/privacy modification actions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum StealthAction {
    /// Remove tracking query parameters from URL.
    RemoveTrackingParams(Vec<String>),
    /// Sanitize Referer header.
    SanitizeReferer,
    /// Mask User-Agent header.
    MaskUserAgent,
    /// Block third-party cookies.
    BlockThirdPartyCookies,
    /// Cap first-party cookie TTL.
    CapCookieTtl(u32),
    /// Remove specific header.
    RemoveHeader(String),
    /// Add/modify header.
    SetHeader(String, String),
    /// Inject script into HTML response.
    InjectScript(String),
    /// Inject style into HTML response.
    InjectStyle(String),
    /// Remove HTML element (cosmetic).
    RemoveElement(String),
}

/// Reason for bypassing filtering.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BypassReason {
    /// Domain in bypass list.
    DomainBypass,
    /// Application in bypass list.
    AppBypass,
    /// Certificate pinning detected.
    CertPinning,
    /// Extension coexistence mode.
    ExtensionCoexistence,
    /// Binary/media stream.
    BinaryStream,
    /// Internal/service traffic.
    InternalTraffic,
    /// Error in filter engine (fail-open).
    EngineError,
}

/// Unique identifier for a network flow.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct FlowId(pub Uuid);

impl FlowId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for FlowId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for FlowId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Context for evaluating rules against a request.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleEvalContext {
    /// Full request URL.
    pub url: String,
    /// Referrer/source URL.
    pub source_url: Option<String>,
    /// Resource type (document, script, image, etc.).
    pub resource_type: ResourceType,
    /// Application executable path.
    pub app_exe: String,
    /// Whether request is third-party relative to source.
    pub is_third_party: bool,
    /// Request headers.
    pub headers: Vec<(String, String)>,
    /// Process ID.
    pub pid: u32,
    /// Local address/port.
    pub local_addr: Option<SocketAddr>,
    /// Remote address/port.
    pub remote_addr: Option<SocketAddr>,
}

/// Resource type for rule matching.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ResourceType {
    Document,
    Script,
    Image,
    Style,
    Font,
    Media,
    Websocket,
    Fetch,
    Xmlhttprequest,
    Ping,
    CspReport,
    #[default]
    Other,
}

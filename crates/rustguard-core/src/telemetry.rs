use crate::flow::{FlowDecision, FlowId, ResourceType};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Telemetry event emitted for each processed flow.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TelemetryEvent {
    /// Event timestamp (UTC).
    pub timestamp: DateTime<Utc>,
    /// Unique flow identifier.
    pub flow_id: FlowId,
    /// Process ID that originated the flow.
    pub pid: u32,
    /// Application identifier (executable path hash).
    pub app_id: String,
    /// Application executable path.
    pub app_exe: String,
    /// Protocol (TCP/UDP).
    pub protocol: Protocol,
    /// Request host/domain.
    pub host: String,
    /// Full request URL.
    pub url: String,
    /// Action taken on the flow.
    pub action: FlowAction,
    /// Matched rule identifier (if any).
    pub matched_rule: Option<String>,
    /// Filter list ID that matched (if any).
    pub filter_list_id: Option<String>,
    /// Bytes received.
    pub bytes_in: u64,
    /// Bytes sent.
    pub bytes_out: u64,
    /// Country code (ISO 3166-1 alpha-2).
    pub country_code: Option<String>,
    /// ASN number.
    pub asn: Option<u32>,
    /// ASN organization name.
    pub asn_org: Option<String>,
    /// CNAME chain for the host.
    pub cname_chain: Vec<String>,
    /// Processing latency in microseconds.
    pub latency_us: u64,
    /// Resource type.
    pub resource_type: ResourceType,
    /// Whether the request was third-party.
    pub is_third_party: bool,
}

/// Protocol type.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

/// High-level flow action for telemetry.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlowAction {
    Allowed,
    Blocked,
    Redirected,
    Modified,
    Bypassed,
    Error,
}

impl From<&FlowDecision> for FlowAction {
    fn from(decision: &FlowDecision) -> Self {
        match decision {
            FlowDecision::Allow => FlowAction::Allowed,
            FlowDecision::Block(_) => FlowAction::Blocked,
            FlowDecision::Redirect(_) => FlowAction::Redirected,
            FlowDecision::Modify(_) => FlowAction::Modified,
            FlowDecision::Bypass(_) => FlowAction::Bypassed,
        }
    }
}

/// Batched telemetry events for efficient IPC streaming.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryBatch {
    pub events: Vec<TelemetryEvent>,
    pub sequence: u64,
}

impl TelemetryBatch {
    pub fn new(events: Vec<TelemetryEvent>, sequence: u64) -> Self {
        Self { events, sequence }
    }
}

/// Aggregated statistics for UI dashboards.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AggregatedStats {
    pub total_flows: u64,
    pub blocked_flows: u64,
    pub allowed_flows: u64,
    pub redirected_flows: u64,
    pub modified_flows: u64,
    pub bypassed_flows: u64,
    pub total_bytes_in: u64,
    pub total_bytes_out: u64,
    pub top_blocked_domains: Vec<(String, u64)>,
    pub top_apps: Vec<(String, u64)>,
    pub top_countries: Vec<(String, u64)>,
    pub filter_hits: Vec<(String, u64)>,
    pub avg_latency_us: u64,
    pub last_updated: DateTime<Utc>,
}

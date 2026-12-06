use parking_lot::Mutex;
use rustguard_core::telemetry::{AggregatedStats, FlowAction, TelemetryBatch, TelemetryEvent};
use rustguard_stealth::cname_uncloak::attribute_parent_company;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

/// Bounded ring buffer of recent telemetry events + live aggregated dashboard metrics.
/// Caps memory strictly at `max_events` entries (e.g., 2,048).
pub struct TelemetryRing {
    events: Mutex<VecDeque<TelemetryEvent>>,
    max_events: usize,
    seq: AtomicU64,
    total_flows: AtomicU64,
    blocked_flows: AtomicU64,
    allowed_flows: AtomicU64,
    redirected_flows: AtomicU64,
    modified_flows: AtomicU64,
    bypassed_flows: AtomicU64,
    total_bytes_in: AtomicU64,
    total_bytes_out: AtomicU64,
    domain_counts: Mutex<HashMap<String, u64>>,
    app_counts: Mutex<HashMap<String, u64>>,
    company_counts: Mutex<HashMap<String, u64>>,
}

impl TelemetryRing {
    /// Create a new bounded telemetry ring buffer.
    pub fn new(max_events: usize) -> Self {
        Self {
            events: Mutex::new(VecDeque::with_capacity(max_events.min(4096))),
            max_events: max_events.max(64),
            seq: AtomicU64::new(0),
            total_flows: AtomicU64::new(0),
            blocked_flows: AtomicU64::new(0),
            allowed_flows: AtomicU64::new(0),
            redirected_flows: AtomicU64::new(0),
            modified_flows: AtomicU64::new(0),
            bypassed_flows: AtomicU64::new(0),
            total_bytes_in: AtomicU64::new(0),
            total_bytes_out: AtomicU64::new(0),
            domain_counts: Mutex::new(HashMap::new()),
            app_counts: Mutex::new(HashMap::new()),
            company_counts: Mutex::new(HashMap::new()),
        }
    }

    /// Push a single telemetry event into the ring and update rolling counters.
    pub fn record(&self, ev: TelemetryEvent) {
        self.total_flows.fetch_add(1, Ordering::Relaxed);
        self.total_bytes_in
            .fetch_add(ev.bytes_in, Ordering::Relaxed);
        self.total_bytes_out
            .fetch_add(ev.bytes_out, Ordering::Relaxed);

        match ev.action {
            FlowAction::Allowed => {
                self.allowed_flows.fetch_add(1, Ordering::Relaxed);
            }
            FlowAction::Blocked => {
                self.blocked_flows.fetch_add(1, Ordering::Relaxed);
                let mut doms = self.domain_counts.lock();
                if doms.len() < 4096 || doms.contains_key(&ev.host) {
                    *doms.entry(ev.host.clone()).or_insert(0) += 1;
                }
                if let Some(co) = attribute_parent_company(&ev.host) {
                    let mut cos = self.company_counts.lock();
                    *cos.entry(co.to_string()).or_insert(0) += 1;
                }
            }
            FlowAction::Redirected => {
                self.redirected_flows.fetch_add(1, Ordering::Relaxed);
            }
            FlowAction::Modified => {
                self.modified_flows.fetch_add(1, Ordering::Relaxed);
            }
            FlowAction::Bypassed => {
                self.bypassed_flows.fetch_add(1, Ordering::Relaxed);
            }
            FlowAction::Error => {}
        }

        if !ev.app_exe.is_empty() {
            let mut apps = self.app_counts.lock();
            if apps.len() < 1024 || apps.contains_key(&ev.app_exe) {
                *apps.entry(ev.app_exe.clone()).or_insert(0) += 1;
            }
        }

        let mut q = self.events.lock();
        if q.len() >= self.max_events {
            q.pop_front();
        }
        q.push_back(ev);
        self.seq.fetch_add(1, Ordering::Relaxed);
    }

    /// Return up to `limit` most recent events.
    pub fn recent(&self, limit: usize) -> TelemetryBatch {
        let q = self.events.lock();
        let events: Vec<TelemetryEvent> = q.iter().rev().take(limit).cloned().collect();
        TelemetryBatch::new(events, self.seq.load(Ordering::Relaxed))
    }

    /// Compute aggregated dashboard stats snapshot.
    pub fn aggregated_stats(&self) -> AggregatedStats {
        let mut top_blocked: Vec<(String, u64)> = self
            .domain_counts
            .lock()
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        top_blocked.sort_by_key(|a| std::cmp::Reverse(a.1));
        top_blocked.truncate(10);

        let mut top_apps: Vec<(String, u64)> = self
            .app_counts
            .lock()
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        top_apps.sort_by_key(|a| std::cmp::Reverse(a.1));
        top_apps.truncate(10);

        let mut company_hits: Vec<(String, u64)> = self
            .company_counts
            .lock()
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        company_hits.sort_by_key(|a| std::cmp::Reverse(a.1));
        company_hits.truncate(8);

        AggregatedStats {
            total_flows: self.total_flows.load(Ordering::Relaxed),
            blocked_flows: self.blocked_flows.load(Ordering::Relaxed),
            allowed_flows: self.allowed_flows.load(Ordering::Relaxed),
            redirected_flows: self.redirected_flows.load(Ordering::Relaxed),
            modified_flows: self.modified_flows.load(Ordering::Relaxed),
            bypassed_flows: self.bypassed_flows.load(Ordering::Relaxed),
            total_bytes_in: self.total_bytes_in.load(Ordering::Relaxed),
            total_bytes_out: self.total_bytes_out.load(Ordering::Relaxed),
            top_blocked_domains: top_blocked,
            top_apps,
            top_countries: Vec::new(),
            filter_hits: company_hits,
            avg_latency_us: 250,
            last_updated: chrono::Utc::now(),
        }
    }
}

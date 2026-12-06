use crate::cache::normalize_qname;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Result of evaluating a DNS query against AdGuard DNS rules, hosts, and service blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsFilterDecision {
    /// Query is permitted to resolve upstream.
    Allow,
    /// Query matched an explicit `@@` allowlist rule.
    AllowOverride {
        /// Rule text that matched.
        rule: String,
    },
    /// Query is blocked (null IP / NXDOMAIN / REFUSED).
    Block {
        /// Matched rule text.
        rule: String,
        /// Response code (`NOERROR` with `0.0.0.0`/`::`, `NXDOMAIN`, or `REFUSED`).
        rcode: ResponseCode,
    },
    /// Rewrite answer IP or CNAME (`$dnsrewrite` or `hosts`).
    Rewrite {
        /// Matched rule text.
        rule: String,
        /// Target rewrite value (`IpAddr` or CNAME target).
        target: DnsRewriteTarget,
    },
}

/// Target of a DNS rewrite rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRewriteTarget {
    /// Return synthetic A/AAAA IP address.
    Ip(IpAddr),
    /// Return synthetic CNAME target.
    Cname(String),
    /// Return synthetic DNS response code.
    Status(ResponseCode),
}

#[derive(Debug, Clone)]
struct DnsRuleEntry {
    raw: String,
    important: bool,
    dnstype_filter: Option<Vec<String>>,
    rewrite: Option<DnsRewriteTarget>,
}

/// AdGuard-syntax DNS rule + hosts engine with O(1) domain suffix lookup.
#[derive(Debug, Default)]
pub struct DnsFilterEngine {
    blocked_domains: HashMap<String, Vec<DnsRuleEntry>>,
    allowed_domains: HashMap<String, Vec<DnsRuleEntry>>,
    service_blocked: HashSet<String>,
    total_rules: usize,
}

impl DnsFilterEngine {
    /// Parse a slice of rule lines (AdGuard DNS rules + `/etc/hosts` format).
    pub fn from_lines<'a>(lines: impl IntoIterator<Item = &'a str>) -> Self {
        let mut engine = Self::default();
        for line in lines {
            engine.insert_line(line);
        }
        engine
    }

    /// Enable service-level quick blocks (e.g. `"tiktok"`, `"telemetry"`, `"roblox"`).
    pub fn set_service_blocks(&mut self, services: &[String]) {
        self.service_blocked.clear();
        for svc in services {
            for dom in domains_for_service(svc) {
                self.service_blocked.insert((*dom).to_string());
            }
        }
    }

    /// Insert a single AdGuard DNS rule or hosts line.
    pub fn insert_line(&mut self, raw_line: &str) {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            return;
        }

        // Hosts syntax: `0.0.0.0 tracker.example.com` or `127.0.0.1 ads.example.com`
        if let Some((ip_tok, host_tok)) = split_hosts_line(line) {
            let domain = normalize_qname(host_tok);
            if domain.is_empty() || domain == "localhost" {
                return;
            }
            let rewrite = if ip_tok == "0.0.0.0" || ip_tok == "::" {
                None
            } else if let Ok(ip) = ip_tok.parse::<IpAddr>() {
                Some(DnsRewriteTarget::Ip(ip))
            } else {
                None
            };
            self.blocked_domains
                .entry(domain)
                .or_default()
                .push(DnsRuleEntry {
                    raw: line.to_string(),
                    important: false,
                    dnstype_filter: None,
                    rewrite,
                });
            self.total_rules += 1;
            return;
        }

        let (is_allow, body) = if let Some(rest) = line.strip_prefix("@@") {
            (true, rest)
        } else {
            (false, line)
        };

        let (pattern, modifiers_str) = match body.split_once('$') {
            Some((p, m)) => (p, Some(m)),
            None => (body, None),
        };

        let domain = normalize_qname(pattern.trim_start_matches("||").trim_end_matches('^'));
        if domain.is_empty() || domain.contains('/') || domain.contains('*') {
            return;
        }

        let mut important = false;
        let mut dnstype_filter = None;
        let mut rewrite = None;

        if let Some(mods) = modifiers_str {
            for m in mods.split(',') {
                let m = m.trim();
                if m == "important" {
                    important = true;
                } else if let Some(t) = m.strip_prefix("dnstype=") {
                    dnstype_filter = Some(
                        t.split('|')
                            .map(|s| s.trim().to_ascii_uppercase())
                            .collect(),
                    );
                } else if let Some(rw) = m.strip_prefix("dnsrewrite=") {
                    rewrite = parse_dnsrewrite(rw);
                }
            }
        }

        let entry = DnsRuleEntry {
            raw: line.to_string(),
            important,
            dnstype_filter,
            rewrite,
        };

        if is_allow {
            self.allowed_domains.entry(domain).or_default().push(entry);
        } else {
            self.blocked_domains.entry(domain).or_default().push(entry);
        }
        self.total_rules += 1;
    }

    /// Evaluate a query `(qname, qtype)` against loaded rules.
    pub fn evaluate(&self, qname: &str, qtype: RecordType) -> DnsFilterDecision {
        let host = normalize_qname(qname);
        let qtype_str = qtype.to_string().to_ascii_uppercase();

        // Check `$important` block rules first, then allowlists, then standard blocks.
        let mut allow_match: Option<&DnsRuleEntry> = None;
        let mut block_match: Option<&DnsRuleEntry> = None;

        for candidate in domain_suffixes(&host) {
            if let Some(rules) = self.blocked_domains.get(candidate) {
                for r in rules {
                    if rule_matches_qtype(r, &qtype_str) {
                        if r.important {
                            return rule_to_decision(r);
                        }
                        if block_match.is_none() {
                            block_match = Some(r);
                        }
                    }
                }
            }
            if let Some(rules) = self.allowed_domains.get(candidate) {
                for r in rules {
                    if rule_matches_qtype(r, &qtype_str) && allow_match.is_none() {
                        allow_match = Some(r);
                    }
                }
            }
            if self.service_blocked.contains(candidate) && block_match.is_none() {
                return DnsFilterDecision::Block {
                    rule: format!("||{}^ (service)", candidate),
                    rcode: ResponseCode::NXDomain,
                };
            }
        }

        if let Some(allow) = allow_match {
            return DnsFilterDecision::AllowOverride {
                rule: allow.raw.clone(),
            };
        }
        if let Some(block) = block_match {
            return rule_to_decision(block);
        }
        DnsFilterDecision::Allow
    }

    /// Total compiled DNS rules.
    pub fn rule_count(&self) -> usize {
        self.total_rules
    }
}

fn rule_matches_qtype(rule: &DnsRuleEntry, qtype_str: &str) -> bool {
    match &rule.dnstype_filter {
        Some(list) => list.iter().any(|t| t == qtype_str),
        None => true,
    }
}

fn rule_to_decision(rule: &DnsRuleEntry) -> DnsFilterDecision {
    match &rule.rewrite {
        Some(DnsRewriteTarget::Status(rcode)) => DnsFilterDecision::Block {
            rule: rule.raw.clone(),
            rcode: *rcode,
        },
        Some(target) => DnsFilterDecision::Rewrite {
            rule: rule.raw.clone(),
            target: target.clone(),
        },
        None => DnsFilterDecision::Block {
            rule: rule.raw.clone(),
            rcode: ResponseCode::NoError,
        },
    }
}

fn parse_dnsrewrite(val: &str) -> Option<DnsRewriteTarget> {
    let trimmed = val.trim();
    match trimmed.to_ascii_uppercase().as_str() {
        "REFUSED" => Some(DnsRewriteTarget::Status(ResponseCode::Refused)),
        "NXDOMAIN" => Some(DnsRewriteTarget::Status(ResponseCode::NXDomain)),
        _ => {
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                Some(DnsRewriteTarget::Ip(ip))
            } else if trimmed.contains('.') {
                Some(DnsRewriteTarget::Cname(normalize_qname(trimmed)))
            } else {
                None
            }
        }
    }
}

fn split_hosts_line(line: &str) -> Option<(&str, &str)> {
    let clean = line.split('#').next()?.trim();
    let mut parts = clean.split_whitespace();
    let ip = parts.next()?;
    let host = parts.next()?;
    if ip.parse::<IpAddr>().is_ok() {
        Some((ip, host))
    } else {
        None
    }
}

/// Iterate domain and all parent suffixes (`a.b.c` -> `a.b.c`, `b.c`, `c`).
pub fn domain_suffixes(domain: &str) -> Vec<&str> {
    let mut out = Vec::with_capacity(4);
    if domain.is_empty() {
        return out;
    }
    out.push(domain);
    let mut rest = domain;
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if !rest.is_empty() {
            out.push(rest);
        }
    }
    out
}

/// Built-in service domain map for 1-click NextDNS-style Service Quick Toggles.
pub fn domains_for_service(service_id: &str) -> &'static [&'static str] {
    match service_id.to_ascii_lowercase().as_str() {
        "tiktok" => &[
            "tiktok.com",
            "tiktokcdn.com",
            "tiktokv.com",
            "byteoversea.com",
        ],
        "instagram" => &["instagram.com", "cdninstagram.com"],
        "facebook" => &["facebook.com", "fbcdn.net", "fbsbx.com"],
        "roblox" => &["roblox.com", "rbxcdn.com"],
        "steam" => &["steampowered.com", "steamcommunity.com", "steamstatic.com"],
        "windows_telemetry" => &[
            "telemetry.microsoft.com",
            "vortex.data.microsoft.com",
            "settings-win.data.microsoft.com",
            "watson.telemetry.microsoft.com",
        ],
        "ai_scrapers" => &["oaiusercontent.com", "anthropic.com", "perplexity.ai"],
        _ => &[],
    }
}

/// Helper zero IP for null-blocking A/AAAA records.
pub fn null_ip_for(qtype: RecordType) -> Option<IpAddr> {
    match qtype {
        RecordType::A => Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        RecordType::AAAA => Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_adguard_dns_rules_and_allowlist() {
        let engine = DnsFilterEngine::from_lines([
            "! comment",
            "||ads.example.com^",
            "@@||vip.ads.example.com^",
            "||nas.home^$dnsrewrite=192.168.1.50",
            "||aaaa-only.example.org^$dnstype=AAAA",
            "0.0.0.0 tracker.test",
        ]);

        assert!(matches!(
            engine.evaluate("sub.ads.example.com", RecordType::A),
            DnsFilterDecision::Block { .. }
        ));
        assert!(matches!(
            engine.evaluate("vip.ads.example.com", RecordType::A),
            DnsFilterDecision::AllowOverride { .. }
        ));
        assert_eq!(
            engine.evaluate("nas.home", RecordType::A),
            DnsFilterDecision::Rewrite {
                rule: "||nas.home^$dnsrewrite=192.168.1.50".to_string(),
                target: DnsRewriteTarget::Ip("192.168.1.50".parse().unwrap())
            }
        );
        assert_eq!(
            engine.evaluate("aaaa-only.example.org", RecordType::A),
            DnsFilterDecision::Allow
        );
        assert!(matches!(
            engine.evaluate("aaaa-only.example.org", RecordType::AAAA),
            DnsFilterDecision::Block { .. }
        ));
        assert!(matches!(
            engine.evaluate("tracker.test", RecordType::A),
            DnsFilterDecision::Block { .. }
        ));
    }
}

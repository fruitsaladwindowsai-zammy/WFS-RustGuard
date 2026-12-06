use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use moka::sync::Cache;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Cache lookup key `(lowercase_fqdn, record_type)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DnsCacheKey {
    /// Query name without trailing dot, lowercased.
    pub qname: String,
    /// DNS record type (`u16` wire code).
    pub qtype: u16,
}

#[derive(Debug, Clone)]
struct CachedEntry {
    wire_response: Vec<u8>,
    inserted_at: Instant,
    ttl: Duration,
}

/// Bounded in-memory DNS response cache with TTL clamping and negative caching.
pub struct DnsCache {
    entries: Cache<DnsCacheKey, CachedEntry>,
    min_ttl: Duration,
    max_ttl: Duration,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl DnsCache {
    /// Create a new bounded DNS cache.
    pub fn new(max_entries: usize, min_ttl: Duration, max_ttl: Duration) -> Self {
        Self {
            entries: Cache::builder()
                .max_capacity(max_entries.max(64) as u64)
                .build(),
            min_ttl,
            max_ttl,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Look up a cached DNS response, adjusting remaining TTL and rewriting the query ID.
    pub fn get(&self, qname: &str, qtype: RecordType, query_id: u16) -> Option<Vec<u8>> {
        let key = DnsCacheKey {
            qname: normalize_qname(qname),
            qtype: u16::from(qtype),
        };

        let Some(entry) = self.entries.get(&key) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };

        let elapsed = entry.inserted_at.elapsed();
        if elapsed >= entry.ttl {
            self.entries.invalidate(&key);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        self.hits.fetch_add(1, Ordering::Relaxed);
        let mut resp = entry.wire_response.clone();
        if resp.len() >= 2 {
            let id_bytes = query_id.to_be_bytes();
            resp[0] = id_bytes[0];
            resp[1] = id_bytes[1];
        }
        Some(resp)
    }

    /// Insert a serialized DNS response into cache, clamping TTL between `[min_ttl, max_ttl]`.
    pub fn put(&self, qname: &str, qtype: RecordType, msg: &Message, wire_response: Vec<u8>) {
        if wire_response.len() < 12 {
            return;
        }
        let min_record_ttl = msg
            .answers()
            .iter()
            .chain(msg.name_servers().iter())
            .map(|r| r.ttl())
            .min()
            .unwrap_or(60);

        let clamped = Duration::from_secs(min_record_ttl as u64).clamp(self.min_ttl, self.max_ttl);
        let key = DnsCacheKey {
            qname: normalize_qname(qname),
            qtype: u16::from(qtype),
        };
        self.entries.insert(
            key,
            CachedEntry {
                wire_response,
                inserted_at: Instant::now(),
                ttl: clamped,
            },
        );
    }

    /// Clear all cached DNS responses.
    pub fn flush(&self) {
        self.entries.invalidate_all();
        self.entries.run_pending_tasks();
    }

    /// Current approximate entry count.
    pub fn len(&self) -> usize {
        self.entries.run_pending_tasks();
        self.entries.entry_count() as usize
    }

    /// Returns `true` if no entries are cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total cache hits.
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// Total cache misses.
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }
}

/// Normalize a domain name for cache/filter lookup.
pub fn normalize_qname(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cache_put_get_and_id_rewrite() {
        let cache = DnsCache::new(128, Duration::from_secs(30), Duration::from_secs(300));
        let msg = Message::new();
        let mut wire = vec![0u8; 20];
        wire[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        cache.put("Example.COM.", RecordType::A, &msg, wire);

        let hit = cache
            .get("example.com", RecordType::A, 0xABCD)
            .expect("hit");
        assert_eq!(&hit[0..2], &0xABCDu16.to_be_bytes());
        assert_eq!(cache.hits(), 1);
    }
}

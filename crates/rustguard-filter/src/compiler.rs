use crate::error::{FilterError, FilterResult};
use crate::parser::{partition_filter_lines, ExtendedRule};
use adblock::engine::Engine;
use adblock::lists::{FilterSet, ParseOptions};
use rustguard_core::rule::DynamicMatrix;
use rustguard_storage::filter_cache::{CachedFilterSnapshot, FilterCache};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Serialized packed bundle stored inside `CachedFilterSnapshot::payload`.
#[derive(Serialize, Deserialize)]
struct PackedFilterBundle {
    adblock_raw: Vec<u8>,
    extended_rules: Vec<ExtendedRule>,
    dynamic_matrix: DynamicMatrix,
}

/// Runtime compiled filter bundle ready for zero-lock `ArcSwap` evaluation.
pub struct CompiledEngineBundle {
    /// Core `adblock-rust` network + cosmetic engine.
    pub adblock_engine: Engine,
    /// Extended AdGuard rules (`$removeparam`, `$replace`, `$$`, `#?#`, `#%#//scriptlet`).
    pub extended_rules: Vec<ExtendedRule>,
    /// uBlock-style dynamic filtering matrix.
    pub dynamic_matrix: DynamicMatrix,
    /// Total loaded rule count.
    pub rule_count: usize,
}

impl CompiledEngineBundle {
    /// Compile raw filter text lines and a dynamic matrix into an immutable runtime bundle.
    pub fn compile<'a>(
        lines: impl IntoIterator<Item = &'a str>,
        dynamic_matrix: DynamicMatrix,
    ) -> Self {
        let (standard_lines, extended_rules) = partition_filter_lines(lines);
        let rule_count = standard_lines.len() + extended_rules.len();
        let mut filter_set = FilterSet::new(false);
        filter_set.add_filter_list(standard_lines.join("\n"), ParseOptions::default());
        let adblock_engine = Engine::new_with_filter_set(filter_set);

        Self {
            adblock_engine,
            extended_rules,
            dynamic_matrix,
            rule_count,
        }
    }

    /// Serialize bundle into compact postcard bytes for zstd disk caching.
    pub fn to_bytes(&self) -> FilterResult<Vec<u8>> {
        let adblock_raw = self.adblock_engine.serialize();
        let packed = PackedFilterBundle {
            adblock_raw,
            extended_rules: self.extended_rules.clone(),
            dynamic_matrix: self.dynamic_matrix.clone(),
        };
        postcard::to_allocvec(&packed)
            .map_err(|e| FilterError::Cache(format!("Postcard encode failed: {}", e)))
    }

    /// Deserialize bundle from cached bytes (`< 150ms` cold startup target).
    pub fn from_bytes(bytes: &[u8]) -> FilterResult<Self> {
        let packed: PackedFilterBundle = postcard::from_bytes(bytes)
            .map_err(|e| FilterError::Cache(format!("Postcard decode failed: {}", e)))?;
        let mut engine = Engine::default();
        engine
            .deserialize(&packed.adblock_raw)
            .map_err(|e| FilterError::Cache(format!("Adblock deserialize failed: {:?}", e)))?;
        let rule_count = packed.extended_rules.len() + packed.dynamic_matrix.rules.len();
        Ok(Self {
            adblock_engine: engine,
            extended_rules: packed.extended_rules,
            dynamic_matrix: packed.dynamic_matrix,
            rule_count,
        })
    }

    /// Persist this compiled bundle into `FilterCache` (`zstd` compressed).
    pub async fn save_to_cache(
        &self,
        cache: &FilterCache,
        key: &str,
        etag: Option<String>,
    ) -> FilterResult<()> {
        let payload = self.to_bytes()?;
        let source_hash = blake3::hash(&payload).to_hex().to_string();
        let snap = CachedFilterSnapshot {
            version: 1,
            source_url: key.to_string(),
            etag,
            last_modified: None,
            source_hash,
            rule_count: self.rule_count,
            compiled_at: chrono::Utc::now(),
            payload,
        };
        cache
            .save_snapshot(key, &snap)
            .await
            .map_err(|e| FilterError::Cache(e.to_string()))
    }

    /// Attempt fast startup load from `FilterCache`.
    pub async fn load_from_cache(
        cache: &FilterCache,
        key: &str,
    ) -> FilterResult<Option<Arc<Self>>> {
        let Some(snap) = cache
            .load_snapshot(key)
            .await
            .map_err(|e| FilterError::Cache(e.to_string()))?
        else {
            return Ok(None);
        };
        let mut bundle = Self::from_bytes(&snap.payload)?;
        bundle.rule_count = snap.rule_count;
        Ok(Some(Arc::new(bundle)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compile_serialize_roundtrip() {
        let bundle = CompiledEngineBundle::compile(
            [
                "||ads.example.com^",
                "@@||allow.ads.example.com^",
                "example.com##.ad-box",
                "||example.org^$removeparam=utm_source",
            ],
            DynamicMatrix::default(),
        );
        let bytes = bundle.to_bytes().unwrap();
        let loaded = CompiledEngineBundle::from_bytes(&bytes).unwrap();
        let req = adblock::request::Request::new(
            "https://ads.example.com/banner.js",
            "https://news.com/",
            "script",
            "get",
        )
        .unwrap();
        assert!(loaded
            .adblock_engine
            .check_network_request(&req)
            .should_block());
    }
}

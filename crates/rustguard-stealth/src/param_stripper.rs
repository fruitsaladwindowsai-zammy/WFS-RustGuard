use url::Url;

/// Built-in tracking query parameter prefixes and exact keys stripped by Stealth Mode.
pub const DEFAULT_TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "fbclid",
    "gclid",
    "gbraid",
    "wbraid",
    "dclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "yclid",
    "_hsenc",
    "_hsmi",
    "igshid",
    "igsh",
    "si",
    "spm",
    "mkt_tok",
    "vero_id",
    "oly_anon_id",
    "oly_enc_id",
    "wickedid",
    "twclid",
    "ttclid",
    "ref_src",
    "ref_url",
];

/// Strip tracking query parameters from `raw_url` (returns `Some((cleaned_url, removed_keys))` if modified).
pub fn strip_tracking_params(
    raw_url: &str,
    extra_remove_params: &[String],
) -> Option<(String, Vec<String>)> {
    let mut parsed = Url::parse(raw_url).ok()?;
    let query_pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if query_pairs.is_empty() {
        return None;
    }

    let mut kept = Vec::with_capacity(query_pairs.len());
    let mut removed = Vec::new();

    for (k, v) in query_pairs {
        let k_lc = k.to_ascii_lowercase();
        let is_default =
            DEFAULT_TRACKING_PARAMS.iter().any(|&p| p == k_lc) || k_lc.starts_with("utm_");
        let is_extra = extra_remove_params
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&k));
        if is_default || is_extra {
            removed.push(k);
        } else {
            kept.push((k, v));
        }
    }

    if removed.is_empty() {
        return None;
    }

    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        let mut ser = parsed.query_pairs_mut();
        ser.clear();
        for (k, v) in kept {
            ser.append_pair(&k, &v);
        }
        drop(ser);
    }

    Some((parsed.into(), removed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_tracking_params() {
        let (clean, removed) = strip_tracking_params(
            "https://example.com/post?id=42&utm_source=twitter&fbclid=IwAR0xyz",
            &[],
        )
        .unwrap();
        assert_eq!(clean, "https://example.com/post?id=42");
        assert_eq!(removed, vec!["utm_source", "fbclid"]);
    }
}

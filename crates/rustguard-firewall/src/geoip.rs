use crate::error::{FirewallError, FirewallResult};
use maxminddb::geoip2;
use memmap2::Mmap;
use std::fs::File;
use std::net::IpAddr;
use std::path::Path;

/// Resolved geographic & ASN metadata for a remote IP endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoLookupResult {
    /// Two-letter ISO 3166-1 country code.
    pub country_code: Option<String>,
    /// Country name.
    pub country_name: Option<String>,
    /// Autonomous System Number.
    pub asn: Option<u32>,
    /// ASN organization name.
    pub asn_org: Option<String>,
}

/// Memory-mapped (`memmap2`) GeoIP + ASN reader for DB-IP Lite / MaxMind `.mmdb` databases.
/// Keeps private RSS near zero until pages are faulted in.
pub struct GeoIpResolver {
    city_or_country: Option<maxminddb::Reader<Mmap>>,
    asn: Option<maxminddb::Reader<Mmap>>,
}

impl Default for GeoIpResolver {
    fn default() -> Self {
        Self::empty()
    }
}

impl GeoIpResolver {
    /// Create an empty resolver when no `.mmdb` file is installed yet.
    pub fn empty() -> Self {
        Self {
            city_or_country: None,
            asn: None,
        }
    }

    /// Open memory-mapped `.mmdb` files from disk.
    pub fn open(country_mmdb: Option<&Path>, asn_mmdb: Option<&Path>) -> FirewallResult<Self> {
        let city_or_country = match country_mmdb {
            Some(p) if p.exists() => Some(open_mmap_reader(p)?),
            _ => None,
        };
        let asn = match asn_mmdb {
            Some(p) if p.exists() => Some(open_mmap_reader(p)?),
            _ => None,
        };
        Ok(Self {
            city_or_country,
            asn,
        })
    }

    /// Look up Country + ASN metadata for `ip`.
    pub fn lookup(&self, ip: IpAddr) -> GeoLookupResult {
        if ip.is_loopback() {
            return GeoLookupResult {
                country_code: Some("LOCAL".to_string()),
                country_name: Some("Loopback".to_string()),
                asn: None,
                asn_org: Some("Localhost".to_string()),
            };
        }

        let mut out = GeoLookupResult::default();
        if let Some(reader) = &self.city_or_country {
            if let Ok(country) = reader.lookup::<geoip2::Country>(ip) {
                if let Some(c) = country.country {
                    out.country_code = c.iso_code.map(ToString::to_string);
                    if let Some(names) = c.names {
                        out.country_name = names.get("en").map(|s| (*s).to_string());
                    }
                }
            }
        }

        if let Some(reader) = &self.asn {
            if let Ok(asn_rec) = reader.lookup::<geoip2::Asn>(ip) {
                out.asn = asn_rec.autonomous_system_number;
                out.asn_org = asn_rec
                    .autonomous_system_organization
                    .map(ToString::to_string);
            }
        }

        out
    }
}

fn open_mmap_reader(path: &Path) -> FirewallResult<maxminddb::Reader<Mmap>> {
    let file = File::open(path)?;
    // Safety: MMDB file is opened read-only and replaced atomically on updates.
    let mmap = unsafe { Mmap::map(&file)? };
    maxminddb::Reader::from_source(mmap)
        .map_err(|e| FirewallError::GeoIp(format!("MMDB open failed: {}", e)))
}

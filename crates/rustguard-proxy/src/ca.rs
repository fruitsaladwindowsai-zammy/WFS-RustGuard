use crate::error::{ProxyError, ProxyResult};
use moka::sync::Cache;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustguard_ipc::protocol::CertificateStatus;
use rustguard_storage::dpapi::ProtectedSecret;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};
use windows::core::{w, PCWSTR};
use windows::Win32::Security::Cryptography::{
    CertAddEncodedCertificateToStore, CertCloseStore, CertDeleteCertificateFromStore,
    CertFindCertificateInStore, CertOpenStore, CERT_FIND_SHA1_HASH, CERT_OPEN_STORE_FLAGS,
    CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_LOCAL_MACHINE,
    CRYPT_INTEGER_BLOB, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
    HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
};

/// Cached leaf cert + private key pair ready for `rustls::ServerConfig`.
#[derive(Clone)]
pub struct LeafIdentity {
    /// Leaf + CA chain DER bytes.
    pub chain: Vec<CertificateDer<'static>>,
    /// Leaf PKCS#8 private key DER bytes.
    pub key_der: Vec<u8>,
}

/// Manages the local Root CA (DPAPI-protected private key), Windows/Firefox trust stores, and LRU leaf cert minting.
pub struct RootCaManager {
    cert_dir: PathBuf,
    ca_cert_der: Vec<u8>,
    ca_cert_pem: String,
    ca_cert: Certificate,
    ca_key_pair: KeyPair,
    leaf_cache: Cache<String, LeafIdentity>,
}

impl RootCaManager {
    /// Load an existing DPAPI-protected Root CA from `cert_dir`, or generate a new ECDSA P-256 Root CA.
    pub fn load_or_create(cert_dir: impl AsRef<Path>) -> ProxyResult<Self> {
        let dir = cert_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let cer_path = dir.join("ca.cer");
        let pem_path = dir.join("ca.pem");
        let key_path = dir.join("ca.key.dpapi");

        if cer_path.exists() && key_path.exists() {
            let ca_cert_der = fs::read(&cer_path)?;
            let ca_cert_pem = fs::read_to_string(&pem_path).unwrap_or_default();
            let enc = fs::read(&key_path)?;
            let secret = ProtectedSecret::from_bytes(enc, true);
            let key_pem_bytes = secret
                .decrypt()
                .map_err(|e| ProxyError::Ca(format!("DPAPI decrypt CA key failed: {}", e)))?;
            let key_pem = String::from_utf8(key_pem_bytes)
                .map_err(|e| ProxyError::Ca(format!("Invalid CA key UTF-8: {}", e)))?;
            let ca_key_pair = KeyPair::from_pem(&key_pem)?;
            let ca_cert = build_ca_params()?.self_signed(&ca_key_pair)?;

            info!("Loaded existing Root CA from {}", dir.display());
            return Ok(Self {
                cert_dir: dir,
                ca_cert_der,
                ca_cert_pem,
                ca_cert,
                ca_key_pair,
                leaf_cache: Cache::builder()
                    .max_capacity(4096)
                    .time_to_live(Duration::from_secs(12 * 3600))
                    .build(),
            });
        }

        let ca_key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let ca_params = build_ca_params()?;
        let ca_cert = ca_params.self_signed(&ca_key_pair)?;
        let ca_cert_der = ca_cert.der().to_vec();
        let ca_cert_pem = ca_cert.pem();

        let key_pem = ca_key_pair.serialize_pem();
        let secret = ProtectedSecret::encrypt_machine(key_pem.as_bytes())
            .map_err(|e| ProxyError::Ca(format!("DPAPI encrypt CA key failed: {}", e)))?;

        fs::write(&cer_path, &ca_cert_der)?;
        fs::write(&pem_path, &ca_cert_pem)?;
        fs::write(&key_path, secret.as_bytes())?;

        info!("Generated new ECDSA P-256 Root CA in {}", dir.display());
        Ok(Self {
            cert_dir: dir,
            ca_cert_der,
            ca_cert_pem,
            ca_cert,
            ca_key_pair,
            leaf_cache: Cache::builder()
                .max_capacity(4096)
                .time_to_live(Duration::from_secs(12 * 3600))
                .build(),
        })
    }

    /// Mint or retrieve from LRU cache a leaf TLS certificate for `host` (SNI or IP).
    pub fn leaf_for_host(&self, host: &str) -> ProxyResult<LeafIdentity> {
        let key = host.to_ascii_lowercase();
        if let Some(cached) = self.leaf_cache.get(&key) {
            return Ok(cached);
        }

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, &key);
        params.distinguished_name = dn;
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        if let Ok(ip) = key.parse::<IpAddr>() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else {
            params.subject_alt_names =
                vec![SanType::DnsName(key.clone().try_into().map_err(|e| {
                    ProxyError::Ca(format!("Invalid SAN '{}': {}", key, e))
                })?)];
        }

        let leaf_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let leaf_cert = params.signed_by(&leaf_kp, &self.ca_cert, &self.ca_key_pair)?;

        let identity = LeafIdentity {
            chain: vec![
                CertificateDer::from(leaf_cert.der().to_vec()),
                CertificateDer::from(self.ca_cert_der.clone()),
            ],
            key_der: leaf_kp.serialize_der(),
        };

        self.leaf_cache.insert(key, identity.clone());
        Ok(identity)
    }

    /// Return Root CA DER bytes.
    pub fn ca_der(&self) -> &[u8] {
        &self.ca_cert_der
    }

    /// Return Root CA PEM string.
    pub fn ca_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Return current leaf cert cache count.
    pub fn leaf_cache_len(&self) -> usize {
        self.leaf_cache.entry_count() as usize
    }

    /// SHA-256 hex fingerprint of the Root CA.
    pub fn sha256_fingerprint(&self) -> String {
        let digest = Sha256::digest(&self.ca_cert_der);
        hex::encode(digest)
    }

    /// Install Root CA into Windows LocalMachine `ROOT` store + Firefox Enterprise Policy registry.
    pub fn install_to_system(&self) -> ProxyResult<()> {
        install_windows_root_store(&self.ca_cert_der)?;
        let cer_path = self.cert_dir.join("ca.cer");
        if let Err(e) = install_firefox_policy(&cer_path) {
            warn!("Firefox policy registry update skipped: {}", e);
        }
        Ok(())
    }

    /// Remove Root CA from Windows LocalMachine `ROOT` store + Firefox Policy registry.
    pub fn uninstall_from_system(&self) -> ProxyResult<()> {
        uninstall_windows_root_store(&self.ca_cert_der)?;
        let _ = uninstall_firefox_policy();
        Ok(())
    }

    /// Query Windows & Firefox trust store status.
    pub fn status(&self) -> CertificateStatus {
        let in_system_store = is_in_windows_root_store(&self.ca_cert_der);
        let in_firefox_policy = is_firefox_policy_installed();
        CertificateStatus {
            installed: in_system_store,
            subject: Some("CN=RustGuard Local Root CA".to_string()),
            issuer: Some("CN=RustGuard Local Root CA".to_string()),
            not_before: None,
            not_after: None,
            fingerprint_sha256: Some(self.sha256_fingerprint()),
            in_system_store,
            in_firefox_policy,
        }
    }

    /// Build a `PrivateKeyDer` helper from cached leaf identity bytes.
    pub fn private_key_from_der(der: &[u8]) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec()))
    }
}

fn build_ca_params() -> ProxyResult<CertificateParams> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "RustGuard Local Root CA");
    dn.push(DnType::OrganizationName, "WFS-RustGuard");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    Ok(params)
}

fn sha1_hash(data: &[u8]) -> [u8; 20] {
    // Windows CertFindCertificateInStore uses SHA-1 thumbprint; use ring::digest::SHA1_FOR_LEGACY_USE_ONLY
    let d = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data);
    let mut out = [0u8; 20];
    out.copy_from_slice(d.as_ref());
    out
}

fn install_windows_root_store(der: &[u8]) -> ProxyResult<()> {
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            None,
            CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_LOCAL_MACHINE),
            Some(w!("ROOT").as_ptr().cast()),
        )
    }
    .map_err(|e| ProxyError::Ca(format!("CertOpenStore(ROOT) failed: {}", e)))?;

    let add_res = unsafe {
        CertAddEncodedCertificateToStore(
            Some(store),
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der,
            CERT_STORE_ADD_REPLACE_EXISTING,
            None,
        )
    };
    unsafe {
        let _ = CertCloseStore(Some(store), 0);
    }
    add_res
        .map_err(|e| ProxyError::Ca(format!("CertAddEncodedCertificateToStore failed: {}", e)))?;
    info!("Installed Root CA into Windows LocalMachine ROOT store");
    Ok(())
}

fn uninstall_windows_root_store(der: &[u8]) -> ProxyResult<()> {
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            None,
            CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_LOCAL_MACHINE),
            Some(w!("ROOT").as_ptr().cast()),
        )
    }
    .map_err(|e| ProxyError::Ca(format!("CertOpenStore(ROOT) failed: {}", e)))?;

    let mut hash = sha1_hash(der);
    let blob = CRYPT_INTEGER_BLOB {
        cbData: hash.len() as u32,
        pbData: hash.as_mut_ptr(),
    };
    let ctx = unsafe {
        CertFindCertificateInStore(
            store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SHA1_HASH,
            Some((&blob as *const CRYPT_INTEGER_BLOB).cast()),
            None,
        )
    };
    if !ctx.is_null() {
        let _ = unsafe { CertDeleteCertificateFromStore(ctx) };
    }
    unsafe {
        let _ = CertCloseStore(Some(store), 0);
    }
    Ok(())
}

fn is_in_windows_root_store(der: &[u8]) -> bool {
    let Ok(store) = (unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            None,
            CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_LOCAL_MACHINE),
            Some(w!("ROOT").as_ptr().cast()),
        )
    }) else {
        return false;
    };

    let mut hash = sha1_hash(der);
    let blob = CRYPT_INTEGER_BLOB {
        cbData: hash.len() as u32,
        pbData: hash.as_mut_ptr(),
    };
    let ctx = unsafe {
        CertFindCertificateInStore(
            store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SHA1_HASH,
            Some((&blob as *const CRYPT_INTEGER_BLOB).cast()),
            None,
        )
    };
    let found = !ctx.is_null();
    unsafe {
        let _ = CertCloseStore(Some(store), 0);
    }
    found
}

fn install_firefox_policy(cer_path: &Path) -> ProxyResult<()> {
    let mut hkey = HKEY::default();
    let subkey: Vec<u16> = "SOFTWARE\\Policies\\Mozilla\\Firefox\\Certificates\\Install\0"
        .encode_utf16()
        .collect();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
    };
    if status.0 != 0 {
        return Err(ProxyError::Ca(format!(
            "RegCreateKeyExW failed: {}",
            status.0
        )));
    }

    let val_name: Vec<u16> = "RustGuardRootCA\0".encode_utf16().collect();
    let val_data: Vec<u16> = format!("{}\0", cer_path.display()).encode_utf16().collect();
    let bytes =
        unsafe { std::slice::from_raw_parts(val_data.as_ptr() as *const u8, val_data.len() * 2) };
    let set_st = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            Some(0),
            REG_SZ,
            Some(bytes),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if set_st.0 != 0 {
        return Err(ProxyError::Ca(format!(
            "RegSetValueExW failed: {}",
            set_st.0
        )));
    }
    Ok(())
}

fn uninstall_firefox_policy() -> ProxyResult<()> {
    let mut hkey = HKEY::default();
    let subkey: Vec<u16> = "SOFTWARE\\Policies\\Mozilla\\Firefox\\Certificates\\Install\0"
        .encode_utf16()
        .collect();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_SET_VALUE,
            &mut hkey,
        )
    };
    if status.0 == 0 {
        let val_name: Vec<u16> = "RustGuardRootCA\0".encode_utf16().collect();
        unsafe {
            let _ = RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr()));
            let _ = RegCloseKey(hkey);
        }
    }
    Ok(())
}

fn is_firefox_policy_installed() -> bool {
    let mut hkey = HKEY::default();
    let subkey: Vec<u16> = "SOFTWARE\\Policies\\Mozilla\\Firefox\\Certificates\\Install\0"
        .encode_utf16()
        .collect();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    };
    if status.0 == 0 {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        true
    } else {
        false
    }
}

/// Build an upstream `rustls::ClientConfig` trusting WebPKI roots (`ring`).
pub fn build_upstream_tls_config() -> ProxyResult<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_ca_generation_and_leaf_minting() {
        let dir = tempdir().unwrap();
        let ca = RootCaManager::load_or_create(dir.path()).unwrap();
        let leaf = ca.leaf_for_host("example.com").unwrap();
        assert_eq!(leaf.chain.len(), 2);
        assert!(!leaf.key_der.is_empty());

        // Reloading from DPAPI persists same fingerprint
        let ca2 = RootCaManager::load_or_create(dir.path()).unwrap();
        assert_eq!(ca.sha256_fingerprint(), ca2.sha256_fingerprint());
    }
}

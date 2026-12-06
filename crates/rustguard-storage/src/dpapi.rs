use crate::error::{StorageError, StorageResult};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
    CRYPT_INTEGER_BLOB,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// DPAPI-protected secret that zeroizes decrypted material on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ProtectedSecret {
    #[zeroize(skip)]
    encrypted: Vec<u8>,
    #[zeroize(skip)]
    is_machine_scope: bool,
}

impl ProtectedSecret {
    /// Encrypt data using DPAPI (current user scope).
    pub fn encrypt_user(data: &[u8]) -> StorageResult<Self> {
        Self::encrypt_internal(data, false)
    }

    /// Encrypt data using DPAPI (local machine scope — for LocalSystem service).
    pub fn encrypt_machine(data: &[u8]) -> StorageResult<Self> {
        Self::encrypt_internal(data, true)
    }

    fn encrypt_internal(data: &[u8], machine_scope: bool) -> StorageResult<Self> {
        let data_blob = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut encrypted_blob = CRYPT_INTEGER_BLOB::default();
        let flags = if machine_scope {
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN
        } else {
            CRYPTPROTECT_UI_FORBIDDEN
        };

        unsafe {
            CryptProtectData(
                &data_blob,
                PCWSTR::null(),
                None,
                None,
                None,
                flags,
                &mut encrypted_blob,
            )
            .map_err(|e| StorageError::Dpapi(format!("CryptProtectData failed: {}", e)))?;
        }

        let encrypted = unsafe {
            std::slice::from_raw_parts(encrypted_blob.pbData, encrypted_blob.cbData as usize)
                .to_vec()
        };

        unsafe {
            let _ = LocalFree(Some(HLOCAL(encrypted_blob.pbData.cast())));
        }

        Ok(Self {
            encrypted,
            is_machine_scope: machine_scope,
        })
    }

    /// Decrypt the protected secret.
    pub fn decrypt(&self) -> StorageResult<Vec<u8>> {
        let encrypted_blob = CRYPT_INTEGER_BLOB {
            cbData: self.encrypted.len() as u32,
            pbData: self.encrypted.as_ptr() as *mut u8,
        };
        let mut data_blob = CRYPT_INTEGER_BLOB::default();
        let flags = if self.is_machine_scope {
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN
        } else {
            CRYPTPROTECT_UI_FORBIDDEN
        };

        unsafe {
            CryptUnprotectData(
                &encrypted_blob,
                None,
                None,
                None,
                None,
                flags,
                &mut data_blob,
            )
            .map_err(|e| StorageError::Dpapi(format!("CryptUnprotectData failed: {}", e)))?;
        }

        let data = unsafe {
            std::slice::from_raw_parts(data_blob.pbData, data_blob.cbData as usize).to_vec()
        };

        unsafe {
            let _ = LocalFree(Some(HLOCAL(data_blob.pbData.cast())));
        }

        Ok(data)
    }

    /// Borrow the encrypted ciphertext bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.encrypted
    }

    /// Reconstruct from persisted encrypted bytes.
    pub fn from_bytes(bytes: Vec<u8>, machine_scope: bool) -> Self {
        Self {
            encrypted: bytes,
            is_machine_scope: machine_scope,
        }
    }
}

/// High-level DPAPI and Argon2id PIN helpers.
pub mod helpers {
    use super::*;
    use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
    use argon2::Argon2;
    use rand::RngCore;

    /// Encrypt a UTF-8 string using machine-scope DPAPI.
    pub fn encrypt_string_machine(s: &str) -> StorageResult<Vec<u8>> {
        Ok(ProtectedSecret::encrypt_machine(s.as_bytes())?
            .as_bytes()
            .to_vec())
    }

    /// Decrypt a UTF-8 string using machine-scope DPAPI.
    pub fn decrypt_string_machine(data: &[u8]) -> StorageResult<String> {
        let secret = ProtectedSecret::from_bytes(data.to_vec(), true);
        let bytes = secret.decrypt()?;
        String::from_utf8(bytes).map_err(|_| StorageError::Dpapi("Invalid UTF-8".to_string()))
    }

    /// Encrypt a UTF-8 string using user-scope DPAPI.
    pub fn encrypt_string_user(s: &str) -> StorageResult<Vec<u8>> {
        Ok(ProtectedSecret::encrypt_user(s.as_bytes())?
            .as_bytes()
            .to_vec())
    }

    /// Decrypt a UTF-8 string using user-scope DPAPI.
    pub fn decrypt_string_user(data: &[u8]) -> StorageResult<String> {
        let secret = ProtectedSecret::from_bytes(data.to_vec(), false);
        let bytes = secret.decrypt()?;
        String::from_utf8(bytes).map_err(|_| StorageError::Dpapi("Invalid UTF-8".to_string()))
    }

    /// Hash a sensitive settings / parental PIN with Argon2id.
    pub fn hash_pin(pin: &str) -> StorageResult<String> {
        let mut salt_bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut salt_bytes);
        let salt = SaltString::encode_b64(&salt_bytes)
            .map_err(|e| StorageError::Dpapi(format!("Salt encode failed: {}", e)))?;
        let hash = Argon2::default()
            .hash_password(pin.as_bytes(), &salt)
            .map_err(|e| StorageError::Dpapi(format!("Argon2 hash failed: {}", e)))?;
        Ok(hash.to_string())
    }

    /// Verify a PIN against a stored Argon2id PHC hash string.
    pub fn verify_pin(pin: &str, phc_hash: &str) -> StorageResult<bool> {
        let parsed = PasswordHash::new(phc_hash)
            .map_err(|e| StorageError::Dpapi(format!("Invalid PHC hash: {}", e)))?;
        Ok(Argon2::default()
            .verify_password(pin.as_bytes(), &parsed)
            .is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dpapi_roundtrip_user() {
        let original = b"test secret data";
        let secret = ProtectedSecret::encrypt_user(original).unwrap();
        assert_eq!(secret.decrypt().unwrap(), original);
    }

    #[test]
    fn test_dpapi_roundtrip_machine() {
        let original = b"test secret data for machine";
        let secret = ProtectedSecret::encrypt_machine(original).unwrap();
        assert_eq!(secret.decrypt().unwrap(), original);
    }

    #[test]
    fn test_argon2_pin_roundtrip() {
        let hash = helpers::hash_pin("8421").unwrap();
        assert!(helpers::verify_pin("8421", &hash).unwrap());
        assert!(!helpers::verify_pin("0000", &hash).unwrap());
    }
}

use parking_lot::RwLock;
use rustguard_storage::dpapi::helpers::{hash_pin, verify_pin};
use std::time::{Duration, Instant};

/// Protects Parental Control & Admin settings using Argon2id PIN hashing.
pub struct SensitiveLock {
    pin_hash: RwLock<Option<String>>,
    unlocked_until: RwLock<Option<Instant>>,
}

impl Default for SensitiveLock {
    fn default() -> Self {
        Self::new(None)
    }
}

impl SensitiveLock {
    /// Initialize lock manager with an optional persisted Argon2id PHC hash.
    pub fn new(initial_hash: Option<String>) -> Self {
        Self {
            pin_hash: RwLock::new(initial_hash),
            unlocked_until: RwLock::new(None),
        }
    }

    /// True if a protection lock PIN has been configured.
    pub fn is_configured(&self) -> bool {
        self.pin_hash.read().is_some()
    }

    /// True if unlocked (either no PIN set or within active 10-minute unlock window).
    pub fn is_unlocked(&self) -> bool {
        if !self.is_configured() {
            return true;
        }
        self.unlocked_until
            .read()
            .map(|t| t > Instant::now())
            .unwrap_or(false)
    }

    /// Set or replace the protection lock PIN (empty string disables lock).
    pub fn set_pin(&self, new_pin: &str) -> Result<(), String> {
        if new_pin.is_empty() {
            *self.pin_hash.write() = None;
            *self.unlocked_until.write() = None;
            return Ok(());
        }
        let hashed = hash_pin(new_pin).map_err(|e| e.to_string())?;
        *self.pin_hash.write() = Some(hashed);
        *self.unlocked_until.write() = Some(Instant::now() + Duration::from_secs(600));
        Ok(())
    }

    /// Verify `pin` and unlock privileged changes for 10 minutes on success.
    pub fn verify_and_unlock(&self, pin: &str) -> bool {
        let guard = self.pin_hash.read();
        let Some(ref hash) = *guard else {
            return true;
        };
        if verify_pin(pin, hash).unwrap_or(false) {
            *self.unlocked_until.write() = Some(Instant::now() + Duration::from_secs(600));
            true
        } else {
            false
        }
    }
}

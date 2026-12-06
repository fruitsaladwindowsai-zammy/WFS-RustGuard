use crate::error::IpcError;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

/// Well-known SDDL string for the RustGuard Named Pipe.
///
/// Grants `GENERIC_ALL` to:
/// - `SY` (LocalSystem)
/// - `BA` (Built-in Administrators)
/// - `IU` (Interactive Users)
pub const SDDL_PIPE_RUSTGUARD: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)S:(ML;;NW;;;LW)";

/// Default Windows Named Pipe path.
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\rustguard-ipc";

/// RAII wrapper around a Windows `PSECURITY_DESCRIPTOR` allocated by SDDL conversion.
pub struct OwnedSecurityDescriptor {
    raw: PSECURITY_DESCRIPTOR,
}

unsafe impl Send for OwnedSecurityDescriptor {}
unsafe impl Sync for OwnedSecurityDescriptor {}

impl OwnedSecurityDescriptor {
    /// Convert an SDDL string into an owned Windows security descriptor.
    pub fn from_sddl(sddl: &str) -> Result<Self, IpcError> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();

        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                1, // SDDL_REVISION_1
                &mut sd,
                None,
            )?;
        }

        Ok(Self { raw: sd })
    }

    /// Build `SECURITY_ATTRIBUTES` borrowing this descriptor.
    pub fn security_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.raw.0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.raw.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.raw.0)));
            }
            self.raw = PSECURITY_DESCRIPTOR::default();
        }
    }
}

/// Build the default RustGuard pipe security descriptor from `SDDL_PIPE_RUSTGUARD`.
pub fn build_pipe_security_descriptor() -> Result<OwnedSecurityDescriptor, IpcError> {
    OwnedSecurityDescriptor::from_sddl(SDDL_PIPE_RUSTGUARD)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sddl_parses_on_windows() {
        let sd = build_pipe_security_descriptor().expect("valid SDDL");
        let attrs = sd.security_attributes();
        assert!(!attrs.lpSecurityDescriptor.is_null());
        assert_eq!(
            attrs.nLength as usize,
            std::mem::size_of::<SECURITY_ATTRIBUTES>()
        );
    }
}

use crate::theme::BackdropMaterial;

/// Persisted UI preferences helper.
#[derive(Debug, Clone)]
pub struct UiPreferences {
    /// Dark mode enabled.
    pub dark_mode: bool,
    /// Preferred Windows 11 DWM backdrop.
    pub backdrop: BackdropMaterial,
    /// Accessibility reduced motion flag.
    pub reduced_motion: bool,
}

impl Default for UiPreferences {
    fn default() -> Self {
        Self {
            dark_mode: true,
            backdrop: BackdropMaterial::Mica,
            reduced_motion: false,
        }
    }
}

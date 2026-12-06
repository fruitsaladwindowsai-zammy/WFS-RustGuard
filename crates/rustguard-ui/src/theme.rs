use iced::Color;

/// Windows 11 DWM backdrop material selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackdropMaterial {
    /// Native Windows 11 Mica backdrop.
    #[default]
    Mica,
    /// Tabbed Mica Alt backdrop.
    MicaAlt,
    /// Translucent Acrylic backdrop.
    Acrylic,
    /// Solid fallback surface.
    Solid,
}

/// Apple-inspired Fluent 2 theme tokens.
#[derive(Debug, Clone, Copy)]
pub struct RustGuardTheme {
    /// Dark mode active.
    pub dark: bool,
    /// Active backdrop material.
    pub backdrop: BackdropMaterial,
    /// Outer window background (semi-transparent when Mica/Acrylic is enabled).
    pub window_bg: Color,
    /// Translucent sidebar surface.
    pub sidebar_bg: Color,
    /// Elevated bento card fill.
    pub surface_card: Color,
    /// Elevated modal/drawer fill.
    pub surface_elevated: Color,
    /// Subtle 1px hairline border stroke.
    pub border_hairline: Color,
    /// Primary text color.
    pub text_primary: Color,
    /// Secondary muted text color.
    pub text_secondary: Color,
    /// Emerald shield active accent (`#10B981`).
    pub accent_shield: Color,
    /// Indigo focus/selection accent (`#6366F1`).
    pub accent_primary: Color,
    /// Amber warning/paused accent (`#F59E0B`).
    pub accent_warn: Color,
    /// Rose block/danger accent (`#EF4444`).
    pub accent_block: Color,
}

impl RustGuardTheme {
    /// Dark Cupertino-meets-Fluent-2 palette (default).
    pub fn dark(backdrop: BackdropMaterial) -> Self {
        let alpha_win = if backdrop == BackdropMaterial::Solid {
            1.0
        } else {
            0.78
        };
        Self {
            dark: true,
            backdrop,
            window_bg: Color::from_rgba8(18, 20, 26, alpha_win),
            sidebar_bg: Color::from_rgba8(24, 26, 33, 0.72),
            surface_card: Color::from_rgba8(32, 34, 42, 0.80),
            surface_elevated: Color::from_rgba8(44, 47, 58, 0.94),
            border_hairline: Color::from_rgba8(255, 255, 255, 0.08),
            text_primary: Color::from_rgb8(245, 247, 250),
            text_secondary: Color::from_rgb8(156, 163, 175),
            accent_shield: Color::from_rgb8(16, 185, 129),
            accent_primary: Color::from_rgb8(99, 102, 241),
            accent_warn: Color::from_rgb8(245, 158, 11),
            accent_block: Color::from_rgb8(239, 68, 68),
        }
    }

    /// Light Cupertino-meets-Fluent-2 palette.
    pub fn light(backdrop: BackdropMaterial) -> Self {
        let alpha_win = if backdrop == BackdropMaterial::Solid {
            1.0
        } else {
            0.84
        };
        Self {
            dark: false,
            backdrop,
            window_bg: Color::from_rgba8(243, 244, 248, alpha_win),
            sidebar_bg: Color::from_rgba8(236, 238, 244, 0.75),
            surface_card: Color::from_rgba8(255, 255, 255, 0.84),
            surface_elevated: Color::from_rgba8(255, 255, 255, 0.96),
            border_hairline: Color::from_rgba8(0, 0, 0, 0.07),
            text_primary: Color::from_rgb8(17, 24, 39),
            text_secondary: Color::from_rgb8(75, 85, 99),
            accent_shield: Color::from_rgb8(5, 150, 105),
            accent_primary: Color::from_rgb8(79, 70, 229),
            accent_warn: Color::from_rgb8(217, 119, 6),
            accent_block: Color::from_rgb8(220, 38, 38),
        }
    }
}

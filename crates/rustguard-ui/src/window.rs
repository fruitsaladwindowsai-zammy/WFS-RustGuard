use crate::theme::BackdropMaterial;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use tracing::debug;
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMSBT_MAINWINDOW, DWMSBT_NONE, DWMSBT_TABBEDWINDOW,
    DWMSBT_TRANSIENTWINDOW, DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};

/// Apply Windows 11 DWM Mica/Acrylic backdrop, rounded corners, and dark titlebar attributes to `window`.
pub fn apply_windows11_dwm(handle: &dyn HasWindowHandle, dark: bool, backdrop: BackdropMaterial) {
    let Ok(wh) = handle.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(win32) = wh.as_raw() else {
        return;
    };
    let hwnd = HWND(win32.hwnd.get() as *mut std::ffi::c_void);

    unsafe {
        let dark_val: i32 = if dark { 1 } else { 0 };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark_val as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );

        let corner = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&corner as *const _) as *const _,
            std::mem::size_of_val(&corner) as u32,
        );

        let backdrop_val = match backdrop {
            BackdropMaterial::Mica => DWMSBT_MAINWINDOW,
            BackdropMaterial::MicaAlt => DWMSBT_TABBEDWINDOW,
            BackdropMaterial::Acrylic => DWMSBT_TRANSIENTWINDOW,
            BackdropMaterial::Solid => DWMSBT_NONE,
        };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_SYSTEMBACKDROP_TYPE,
            (&backdrop_val as *const _) as *const _,
            std::mem::size_of_val(&backdrop_val) as u32,
        );
    }

    debug!(
        "Applied Windows 11 DWM backdrop {:?} (dark={})",
        backdrop, dark
    );
}

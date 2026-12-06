use crate::error::{UiError, UiResult};
use windows::core::HSTRING;
use windows::Data::Xml::Dom::XmlDocument;
use windows::Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier};
use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};

/// Show a native Windows 11 Toast notification (e.g., First-Seen app or Ask-mode alert).
pub fn show_windows_toast(title: &str, body: &str) -> UiResult<()> {
    let xml_str = format!(
        r#"<toast><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual></toast>"#,
        escape_xml(title),
        escape_xml(body)
    );
    let doc = XmlDocument::new().map_err(|e| UiError::Notification(e.to_string()))?;
    doc.LoadXml(&HSTRING::from(xml_str))
        .map_err(|e| UiError::Notification(e.to_string()))?;
    let toast = ToastNotification::CreateToastNotification(&doc)
        .map_err(|e| UiError::Notification(e.to_string()))?;
    let notifier =
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from("WFS.RustGuard"))
            .map_err(|e| UiError::Notification(e.to_string()))?;
    notifier
        .Show(&toast)
        .map_err(|e| UiError::Notification(e.to_string()))?;
    Ok(())
}

/// Request Windows Hello biometric/PIN verification before modifying locked settings.
pub async fn verify_windows_hello(reason: &str) -> bool {
    let Ok(op) = UserConsentVerifier::RequestVerificationAsync(&HSTRING::from(reason)) else {
        return false;
    };
    let Ok(res) = op.await else {
        return false;
    };
    res == UserConsentVerificationResult::Verified
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

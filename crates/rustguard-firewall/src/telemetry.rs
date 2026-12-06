use rustguard_core::config::TelemetryProfile;

/// Curated anti-telemetry domain/app shield profiles (Windows DiagTrack, Nvidia, Adobe, Steam, Google Updater).
pub fn default_telemetry_profiles() -> Vec<TelemetryProfile> {
    vec![
        TelemetryProfile {
            name: "Windows OS Telemetry".to_string(),
            domains: vec![
                "vortex.data.microsoft.com".to_string(),
                "settings-win.data.microsoft.com".to_string(),
                "watson.telemetry.microsoft.com".to_string(),
                "telemetry.microsoft.com".to_string(),
                "oca.telemetry.microsoft.com".to_string(),
            ],
            apps: vec!["diagtrack".to_string(), "compattelrunner.exe".to_string()],
        },
        TelemetryProfile {
            name: "Nvidia Telemetry".to_string(),
            domains: vec![
                "events.gfe.nvidia.com".to_string(),
                "telemetry.gfe.nvidia.com".to_string(),
            ],
            apps: vec!["nvtelemetrycontainer.exe".to_string()],
        },
        TelemetryProfile {
            name: "Adobe Telemetry".to_string(),
            domains: vec![
                "cc-api-data.adobe.io".to_string(),
                "geo2.adobe.com".to_string(),
            ],
            apps: vec![],
        },
    ]
}

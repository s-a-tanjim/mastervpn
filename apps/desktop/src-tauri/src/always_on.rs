//! "Always-on VPN" and "Block connections without VPN" belong to Android's
//! settings: an app reads them only while its VPN runs, and cannot change them.

/// Android's setting for this app.
#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(super) enum AlwaysOnVpn {
    /// No VPN of this app is up.
    Unknown,
    Off,
    On,
    /// On, and nothing leaves without the VPN.
    Blocking,
}

/// `None` where the system has no such setting that an app can read.
#[tauri::command]
pub(super) async fn always_on_vpn() -> Option<AlwaysOnVpn> {
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_mastervpn::AlwaysOn;
        Some(match tauri_plugin_mastervpn::always_on().await {
            None => AlwaysOnVpn::Unknown,
            Some(AlwaysOn { enabled: false, .. }) => AlwaysOnVpn::Off,
            Some(AlwaysOn { lockdown, .. }) if lockdown => AlwaysOnVpn::Blocking,
            Some(_) => AlwaysOnVpn::On,
        })
    }
    #[cfg(not(target_os = "android"))]
    None
}

/// Opens the system's VPN settings, where the user changes it.
#[tauri::command]
pub(super) async fn open_vpn_settings() -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        tauri_plugin_mastervpn::open_vpn_settings()
            .await
            .map_err(|_| "The VPN settings could not be opened.".to_string())
    }
    #[cfg(not(target_os = "android"))]
    Err("This setting is not available on this system.".into())
}

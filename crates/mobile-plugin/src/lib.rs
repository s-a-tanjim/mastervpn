//! What needs the app's window on a phone: asking the user for a VPN, and the
//! system's VPN settings. Everything else goes through `mastervpn-mobile`.
//! UNVERIFIED on a device.
//!
//! `android/` holds all of the app's own Kotlin, also what `mastervpn-mobile`
//! calls, because Tauri adds a plugin's Gradle module to the app it generates.
//! A desktop build is empty.
#![cfg(mobile)]

use serde::Deserialize;
use std::sync::OnceLock;
use tauri::{
    Wry,
    plugin::{Builder, PluginHandle, TauriPlugin, mobile::PluginInvokeError},
};

static PLUGIN: OnceLock<PluginHandle<Wry>> = OnceLock::new();

pub fn init() -> TauriPlugin<Wry> {
    Builder::new("mastervpn")
        .setup(|_app, _api| {
            #[cfg(target_os = "android")]
            {
                let plugin = _api.register_android_plugin("app.mastervpn.vpn", "VpnPlugin")?;
                let _ = PLUGIN.set(plugin);
            }
            Ok(())
        })
        .build()
}

async fn run<T: serde::de::DeserializeOwned>(command: &str) -> Result<T, PluginInvokeError> {
    let plugin = PLUGIN.get().ok_or(PluginInvokeError::UnreachableWebview)?;
    plugin.run_mobile_plugin_async(command, ()).await
}

/// Whether the user lets this app run a VPN, after asking if they have not
/// said so yet. Also asks to show notifications, whose answer changes nothing
/// here. `false` when nobody could be asked.
pub async fn ask_to_connect() -> bool {
    #[derive(Deserialize)]
    struct Answer {
        allowed: bool,
    }
    run("askToConnect")
        .await
        .is_ok_and(|answer: Answer| answer.allowed)
}

/// Shows the system's list of VPNs, where "Always-on VPN" is.
pub async fn open_vpn_settings() -> Result<(), PluginInvokeError> {
    run("openVpnSettings").await
}

/// The system's own setting for this app's VPN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlwaysOn {
    pub enabled: bool,
    /// "Block connections without VPN".
    pub lockdown: bool,
}

/// `None` while no VPN of this app is up: Android tells only a running one.
pub async fn always_on() -> Option<AlwaysOn> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Answer {
        always_on: Option<AlwaysOn>,
    }
    run("alwaysOn")
        .await
        .ok()
        .and_then(|answer: Answer| answer.always_on)
}

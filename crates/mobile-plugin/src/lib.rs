//! What needs the app on a phone: asking the user for a VPN, the system's VPN
//! settings and, on iOS, everything between the app and its tunnel extension.
//! The rest goes through `pyxis-mobile`. UNVERIFIED on a device.
//!
//! `android/` holds all of the app's own Kotlin, also what `pyxis-mobile`
//! calls, because Tauri adds a plugin's Gradle module to the app it generates.
//! `ios/` holds the app's Swift; the extension's is in `native/ios`. A desktop
//! build is empty.
#![cfg(mobile)]

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::sync::OnceLock;
use tauri::{
    Wry,
    plugin::{Builder, PluginHandle, TauriPlugin, mobile::PluginInvokeError},
};

#[cfg(target_os = "ios")]
mod ios;
#[cfg(target_os = "ios")]
pub use ios::{Answer, Exchange, exchange, is_on_demand, open_url, set_on_demand};

static PLUGIN: OnceLock<PluginHandle<Wry>> = OnceLock::new();

pub fn init() -> TauriPlugin<Wry> {
    Builder::new("pyxis")
        .setup(|_app, api| {
            #[cfg(target_os = "android")]
            let plugin = api.register_android_plugin("app.pyxis.vpn", "VpnPlugin")?;
            #[cfg(target_os = "ios")]
            let plugin = ios::register(&api)?;
            let _ = PLUGIN.set(plugin);
            Ok(())
        })
        .build()
}

async fn run<T: DeserializeOwned>(
    command: &str,
    arguments: impl Serialize,
) -> Result<T, PluginInvokeError> {
    let plugin = PLUGIN.get().ok_or(PluginInvokeError::UnreachableWebview)?;
    plugin.run_mobile_plugin_async(command, arguments).await
}

/// Whether the user lets this app run a VPN, after asking if they have not
/// said so yet. Android also asks to show notifications and, from Android 17
/// on, to reach the local network; those answers change nothing here. `false`
/// when nobody could be asked.
pub async fn ask_to_connect() -> bool {
    #[derive(Deserialize)]
    struct Answer {
        allowed: bool,
    }
    run("askToConnect", ())
        .await
        .is_ok_and(|answer: Answer| answer.allowed)
}

/// Shows the system's list of VPNs, where Android has "Always-on VPN". iOS
/// lets an app open its own page in the settings only.
pub async fn open_vpn_settings() -> Result<(), PluginInvokeError> {
    run("openVpnSettings", ()).await
}

/// Shows Android's page of this app, where the user changes its permissions.
#[cfg(target_os = "android")]
pub async fn open_app_settings() -> Result<(), PluginInvokeError> {
    run("openAppSettings", ()).await
}

/// Deletes what the system wrote for the web view's file inputs: photos and, on
/// iOS, copies of chosen files. Fails if one is left.
pub async fn discard_photos() -> Result<(), PluginInvokeError> {
    run("discardPhotos", ()).await
}

/// The system's own setting for this app's VPN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlwaysOn {
    pub enabled: bool,
    /// "Block connections without VPN".
    pub lockdown: bool,
}

/// `None` while no VPN of this app is up, as Android tells only a running one,
/// and always on iOS, which has no such setting.
pub async fn always_on() -> Option<AlwaysOn> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Answer {
        always_on: Option<AlwaysOn>,
    }
    run("alwaysOn", ())
        .await
        .ok()
        .and_then(|answer: Answer| answer.always_on)
}

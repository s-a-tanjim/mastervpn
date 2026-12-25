//! The app's side of the tunnel extension, whose other half is
//! `ios/Sources/VpnPlugin.swift`.
use super::run;
use serde::{Deserialize, Serialize};
use tauri::{
    Wry,
    plugin::{PluginApi, PluginHandle, mobile::PluginInvokeError},
};

tauri::ios_plugin_binding!(init_plugin_mastervpn);

pub(super) fn register(api: &PluginApi<Wry, ()>) -> Result<PluginHandle<Wry>, PluginInvokeError> {
    api.register_ios_plugin(init_plugin_mastervpn)
}

/// What became of a request.
pub enum Answer {
    /// The controller's reply, as JSON.
    Reply(String),
    /// The extension did not start, for this `ErrorCode`.
    Refused(String),
    /// There is no session, and so no controller.
    NotRunning,
}

/// Sends one request, which is JSON. With `status`, a Status request, the
/// extension is started with `request` unless it runs, and the answer is its
/// first one to `status`.
///
/// The request can hold a profile. Tauri and iOS copy it on the way, and those
/// copies are not wiped.
pub async fn exchange(request: &str, status: Option<&str>) -> Result<Answer, PluginInvokeError> {
    #[derive(Serialize)]
    struct Exchange<'a> {
        request: &'a str,
        status: Option<&'a str>,
    }
    /// `TunnelSession.Answer`.
    #[derive(Deserialize)]
    struct Outcome {
        reply: Option<String>,
        refused: Option<String>,
    }
    let outcome: Outcome = run("exchange", Exchange { request, status }).await?;
    Ok(match (outcome.reply, outcome.refused) {
        (Some(reply), _) => Answer::Reply(reply),
        (None, Some(code)) => Answer::Refused(code),
        (None, None) => Answer::NotRunning,
    })
}

/// Opens an `https` address in the browser; Swift refuses any other.
pub async fn open_url(url: &str) -> Result<(), PluginInvokeError> {
    #[derive(Serialize)]
    struct Address<'a> {
        url: &'a str,
    }
    run("openUrl", Address { url }).await
}

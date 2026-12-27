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

/// How a request goes to the extension.
#[derive(Clone, Copy)]
pub enum Exchange<'a> {
    /// To one that runs.
    Message,
    /// The same, and iOS is told to stop the tunnel if no answer comes.
    Stop,
    /// Starts the extension with the request unless it runs. The answer is its
    /// first one to `status`, a Status request. Without one in time iOS is told
    /// to stop the tunnel.
    Start { status: &'a str },
}

/// What became of a request.
pub enum Answer {
    /// The controller's reply, as JSON.
    Reply(String),
    /// No extension runs, and iOS says why the last one ended: an `ErrorCode`
    /// if it refused its start, or its session's `FailureCode`.
    Ended(String),
    /// There is no session, and so no controller.
    NotRunning,
}

/// Sends one request, which is JSON.
///
/// The request can hold a profile. Tauri and iOS copy it on the way, and those
/// copies are not wiped.
pub async fn exchange(request: &str, exchange: Exchange<'_>) -> Result<Answer, PluginInvokeError> {
    #[derive(Serialize)]
    struct Arguments<'a> {
        request: &'a str,
        status: Option<&'a str>,
        stops: bool,
    }
    /// `TunnelSession.Answer`.
    #[derive(Deserialize)]
    struct Outcome {
        reply: Option<String>,
        ended: Option<String>,
    }
    let arguments = Arguments {
        request,
        status: match exchange {
            Exchange::Start { status } => Some(status),
            Exchange::Message | Exchange::Stop => None,
        },
        stops: matches!(exchange, Exchange::Stop),
    };
    let outcome: Outcome = run("exchange", arguments).await?;
    Ok(match (outcome.reply, outcome.ended) {
        (Some(reply), _) => Answer::Reply(reply),
        (None, Some(reason)) => Answer::Ended(reason),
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

/// Whether iOS connects by itself when an app needs the network ("Connect On
/// Demand"). `false` too when the user removed the VPN's configuration.
pub async fn is_on_demand() -> bool {
    #[derive(Deserialize)]
    struct OnDemand {
        enabled: bool,
    }
    run("isOnDemand", ())
        .await
        .is_ok_and(|on_demand: OnDemand| on_demand.enabled)
}

/// Turning it on asks the user for a VPN if they have not allowed one yet.
pub async fn set_on_demand(enabled: bool) -> Result<(), PluginInvokeError> {
    #[derive(Serialize)]
    struct OnDemand {
        enabled: bool,
    }
    run("setOnDemand", OnDemand { enabled }).await
}

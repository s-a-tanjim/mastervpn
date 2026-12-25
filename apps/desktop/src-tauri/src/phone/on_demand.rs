//! iOS's "Connect On Demand": iOS starts the tunnel extension by itself, which
//! then has only what the app left in the keychain that both read: the request
//! the app would have sent. It is there while a profile is chosen that can
//! connect without the user. UNVERIFIED on a device.
use super::extension;
use crate::{
    SharedState, access,
    network::automatic::{self, NotConnected},
};
use mastervpn_ipc::{Command, client::ClientError};
use mastervpn_mobile::ios::{answer_without_controller, on_demand as shared};
use tauri::async_runtime::Mutex;

/// One change at a time, so that no older request replaces a newer one.
static CHANGING: Mutex<()> = Mutex::const_new(());

/// Leaves the extension what fits the profile, its sign-in and the settings
/// now, or nothing.
pub(super) async fn refresh(state: &SharedState) {
    let _one = CHANGING.lock().await;
    let reason = match renew(state).await {
        Ok(()) => return,
        // The device was not unlocked yet: what is there is still right.
        Err(NotConnected::Failed(reason)) => return eprintln!("{reason}"),
        Err(NotConnected::User(reason)) => reason,
    };
    eprintln!("iOS connects nothing by itself. {reason}");
    remove(state).await;
}

async fn renew(state: &SharedState) -> Result<(), NotConnected> {
    let status = || {
        answer_without_controller(&Command::Status {})?
            .into_status()
            .ok_or(ClientError::InvalidResponse)
    };
    let request = automatic::request(state, status).await?;
    leave(state, request).await.map_err(NotConnected::User)
}

async fn leave(state: &SharedState, request: Command) -> Result<(), String> {
    let had_one = shared::has_request().map_err(words)?;
    let request = extension::text(request).map_err(|error| error.to_string())?;
    // First: a request without them is not used.
    automatic::keep_sign_ins(state).await?;
    shared::store_request(request.as_bytes()).map_err(words)?;
    // Off with a request is the user's own choice, which only they change.
    if !had_one {
        switch(true).await?;
    }
    Ok(())
}

/// The extension can use nothing, even if iOS goes on starting it.
async fn remove(state: &SharedState) {
    // A refusal is remembered for as long as its profile is chosen.
    let removed = match is_chosen(state).await {
        Ok(true) => shared::delete_request().map_err(words),
        Ok(false) => shared::clear().map_err(words),
        Err(reason) => shared::delete_request().map_err(words).and(Err(reason)),
    };
    if let Err(reason) = removed {
        eprintln!("{reason}");
    }
    if let Err(reason) = switch(false).await {
        eprintln!("{reason}");
    }
}

async fn is_chosen(state: &SharedState) -> Result<bool, String> {
    access(state.clone(), |state| {
        Ok(state.profiles.auto_connect()?.is_some())
    })
    .await
}

async fn switch(enabled: bool) -> Result<(), String> {
    tauri_plugin_mastervpn::set_on_demand(enabled)
        .await
        .map_err(|error| format!("\"Connect On Demand\" did not change: {error}"))
}

fn words(error: shared::StoreError) -> String {
    error.to_string()
}

/// Before the profile is deleted, so that nothing of it is left behind.
pub(crate) async fn forget(state: &SharedState, profile_id: &str) -> Result<(), String> {
    let _one = CHANGING.lock().await;
    let chosen = access(state.clone(), |state| state.profiles.auto_connect()).await?;
    if chosen.is_some_and(|chosen| chosen.profile_id == profile_id) {
        shared::clear().map_err(words)?;
        switch(false).await?;
    }
    Ok(())
}

/// The user disconnects. iOS would connect again at once, so it stops doing so
/// until they connect. The session ends even if iOS refuses.
pub(crate) async fn pause() {
    let _one = CHANGING.lock().await;
    if let Err(reason) = switch(false).await {
        eprintln!("{reason}");
    }
}

/// The user connected.
pub(crate) async fn resume() {
    let _one = CHANGING.lock().await;
    let resumed = match shared::has_request() {
        Ok(true) => switch(true).await,
        Ok(false) => Ok(()),
        Err(error) => Err(words(error)),
    };
    if let Err(reason) = resumed {
        eprintln!("{reason}");
    }
}

/// Whether a profile is chosen and iOS does not connect it.
pub(crate) async fn is_paused(state: &SharedState) -> Result<bool, String> {
    let _one = CHANGING.lock().await;
    Ok(is_chosen(state).await? && !tauri_plugin_mastervpn::is_on_demand().await)
}

//! Settings of the automatic connection. The window decides when to connect, on
//! a phone the system does; this side keeps the choice, its lookup approval and
//! the trusted networks.
use crate::{
    SharedState, access,
    network_identity::{self, Tracker},
    store::{CredentialStore, LoadError, ProfileStore},
};
use mastervpn_core::{
    import::ImportedProfile,
    model::{
        AutoConnectBlock, AutoConnectCandidate, AutoConnectInput, AutoConnectSettings, KnownVpn,
        NetworkState, ProfileRecord, Protocol, StorageMode,
    },
    remote_access::Platform,
};
use std::sync::Arc;
use tauri::State;

/// As many as the host reader reports (host_network.rs).
const MAX_SHOWN_VPNS: usize = 32;

pub(super) type SharedTracker = Arc<Tracker>;

/// Why this profile would need the user to connect.
pub(crate) fn block<V: CredentialStore>(
    profiles: &ProfileStore<V>,
    record: &ProfileRecord,
) -> Option<AutoConnectBlock> {
    if record.storage == StorageMode::Session {
        return Some(AutoConnectBlock::SessionOnly);
    }
    let mut proxy = None;
    let requires_password = match profiles.try_load(&record.id) {
        Ok(loaded) => match loaded.profile {
            // Its keys are part of the profile.
            ImportedProfile::WireGuard(_) => false,
            ImportedProfile::OpenVpn(profile) => {
                // Only the user opens a browser. The system starts a phone's
                // connection, without a window to ask for a code.
                let code = cfg!(mobile) && profile.has_static_challenge();
                if code || profile.summary().web_sign_in.is_some() {
                    return Some(AutoConnectBlock::SignInNeeded);
                }
                proxy = profile
                    .proxy()
                    .filter(|proxy| proxy.requires_password())
                    .map(|proxy| proxy.remote().endpoint().to_string());
                profile.requires_password()
            }
            ImportedProfile::RemoteAccess(profile) => {
                // A phone's own client is not the app's VPN service, which is
                // what the system starts and holds traffic for.
                let system_client = cfg!(mobile) && record.summary.protocol == Protocol::IKEv2;
                if system_client || profile.unsupported_on(Platform::current()).is_some() {
                    return Some(AutoConnectBlock::Unsupported);
                }
                // Only the user opens a browser or has the code of the moment.
                if profile.summary().web_sign_in.is_some() || profile.requires_code() {
                    return Some(AutoConnectBlock::SignInNeeded);
                }
                profile.requires_password()
            }
        },
        Err(LoadError::Damaged(_)) => return Some(AutoConnectBlock::Damaged),
        Err(LoadError::Unavailable(_)) => return Some(AutoConnectBlock::KeychainLocked),
    };
    let server = requires_password.then(|| profiles.saved_login(&record.id));
    let proxy = proxy.map(|endpoint| profiles.saved_proxy_login(&record.id, &endpoint));
    [server, proxy]
        .into_iter()
        .flatten()
        .find_map(|saved| match saved {
            Ok(Some(_)) => None,
            Ok(None) | Err(LoadError::Damaged(_)) => Some(AutoConnectBlock::PasswordNotSaved),
            Err(LoadError::Unavailable(_)) => Some(AutoConnectBlock::KeychainLocked),
        })
}

pub(crate) fn settings<V: CredentialStore>(
    profiles: &ProfileStore<V>,
) -> Result<Option<AutoConnectSettings>, String> {
    let Some(mut settings) = profiles.auto_connect()? else {
        return Ok(None);
    };
    settings.block = block(profiles, &profiles.record(&settings.profile_id)?);
    Ok(Some(settings))
}

/// Every saved profile, and what keeps it from connecting automatically.
#[tauri::command]
pub(super) async fn auto_connect_candidates(
    state: State<'_, SharedState>,
) -> Result<Vec<AutoConnectCandidate>, String> {
    access(state.inner().clone(), |s| {
        Ok(s.profiles
            .list()?
            .iter()
            .map(|record| AutoConnectCandidate {
                profile_id: record.id.clone(),
                block: block(&s.profiles, record),
            })
            .collect())
    })
    .await
}

#[tauri::command]
pub(super) async fn auto_connect_settings(
    state: State<'_, SharedState>,
) -> Result<Option<AutoConnectSettings>, String> {
    access(state.inner().clone(), |s| settings(&s.profiles)).await
}

/// Marks one profile with its choices; `null` turns auto-connect off.
#[tauri::command]
pub(super) async fn set_auto_connect(
    input: Option<AutoConnectInput>,
    state: State<'_, SharedState>,
) -> Result<Option<AutoConnectSettings>, String> {
    let settings = access(state.inner().clone(), move |s| {
        #[cfg(desktop)]
        s.profiles.set_auto_connect(input.as_ref())?;
        #[cfg(mobile)]
        crate::network::automatic::choose(&mut s.profiles, input.as_ref())?;
        settings(&s.profiles)
    })
    .await;
    // Also after an error, which can have ended the last choice.
    #[cfg(mobile)]
    crate::phone::system_start_changed(&state).await;
    settings
}

/// The standing approval to look up `names`, which the window showed.
#[tauri::command]
pub(super) async fn approve_auto_connect_lookup(
    profile_id: String,
    names: Vec<String>,
    state: State<'_, SharedState>,
) -> Result<Option<AutoConnectSettings>, String> {
    let settings = access(state.inner().clone(), move |s| {
        s.profiles.approve_lookup(&profile_id, &names)?;
        settings(&s.profiles)
    })
    .await?;
    #[cfg(mobile)]
    crate::phone::system_start_changed(&state).await;
    Ok(settings)
}

#[tauri::command]
pub(super) async fn set_stay_off_trusted(
    enabled: bool,
    state: State<'_, SharedState>,
) -> Result<Option<AutoConnectSettings>, String> {
    access(state.inner().clone(), move |s| {
        s.profiles.set_stay_off_trusted(enabled)?;
        settings(&s.profiles)
    })
    .await
}

#[tauri::command]
pub(super) async fn network_state(
    tracker: State<'_, SharedTracker>,
    state: State<'_, SharedState>,
) -> Result<NetworkState, String> {
    read_network(&tracker, &state, |_, _| Ok(())).await
}

/// Trusts the network this computer is on now.
#[tauri::command]
pub(super) async fn trust_current_network(
    tracker: State<'_, SharedTracker>,
    state: State<'_, SharedState>,
) -> Result<NetworkState, String> {
    read_network(&tracker, &state, |profiles, network| {
        profiles.trust_network(network.ok_or("This computer is not on a network.")?)
    })
    .await
}

#[tauri::command]
pub(super) async fn forget_network(
    id: u32,
    tracker: State<'_, SharedTracker>,
    state: State<'_, SharedState>,
) -> Result<NetworkState, String> {
    read_network(&tracker, &state, move |profiles, _| {
        profiles.forget_network(id)
    })
    .await
}

/// Records other VPNs the window shows; returns those new to the user.
#[tauri::command]
pub(super) async fn note_other_vpns(
    vpns: Vec<KnownVpn>,
    state: State<'_, SharedState>,
) -> Result<Vec<KnownVpn>, String> {
    if vpns.len() > MAX_SHOWN_VPNS {
        return Err("Too many VPNs.".into());
    }
    access(state.inner().clone(), move |s| s.profiles.note_vpns(vpns)).await
}

/// Whether automatic connections leave another VPN reachable.
#[tauri::command]
pub(super) async fn set_other_vpn(
    vpn: KnownVpn,
    state: State<'_, SharedState>,
) -> Result<(), String> {
    access(state.inner().clone(), move |s| s.profiles.set_vpn(&vpn)).await
}

/// Whether the window is hidden to the tray.
#[tauri::command]
pub(super) fn window_hidden(app: tauri::AppHandle) -> bool {
    use tauri::Manager;
    cfg!(desktop)
        && app
            .get_webview_window("main")
            .is_some_and(|window| !window.is_visible().unwrap_or(true))
}

/// Reads the network, outside the profile lock, then applies `change`.
async fn read_network(
    tracker: &SharedTracker,
    state: &SharedState,
    change: impl FnOnce(
        &mut ProfileStore<crate::store::SystemKeychain>,
        Option<&network_identity::Identity>,
    ) -> Result<(), String>
    + Send
    + 'static,
) -> Result<NetworkState, String> {
    let tracker = tracker.clone();
    let (identity, generation) = tauri::async_runtime::spawn_blocking(move || tracker.read())
        .await
        .map_err(|_| "The current network could not be read.")?;
    access(state.clone(), move |s| {
        change(&mut s.profiles, identity.as_ref())?;
        let trusted = match &identity {
            Some(identity) => s.profiles.is_trusted(identity)?,
            None => false,
        };
        Ok(network_identity::state(
            identity.as_ref(),
            generation,
            trusted,
            s.profiles.trusted_networks()?,
        ))
    })
    .await
}

/// Brings the window up for a prompt an automatic connection cannot answer.
#[tauri::command]
pub(super) fn surface_window(app: tauri::AppHandle) {
    crate::tray::show(&app);
}

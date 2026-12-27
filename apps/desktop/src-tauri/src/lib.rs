mod always_on;
mod apps;
mod auto_connect;
#[cfg_attr(mobile, path = "phone/background.rs")]
mod background;
mod controller_watch;
mod diagnostics;
mod direct;
#[cfg(test)]
mod edit_tests;
#[cfg_attr(mobile, allow(dead_code))]
mod host_edit;
#[cfg_attr(mobile, allow(dead_code))]
mod host_network;
#[cfg(test)]
mod import_tests;
mod links;
mod network;
#[cfg_attr(mobile, allow(dead_code))]
mod network_identity;
#[cfg(mobile)]
mod phone;
mod photos;
#[cfg_attr(mobile, path = "phone/quit.rs")]
mod quit;
#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod routing_socket;
mod saved_settings;
mod store;
#[cfg(target_os = "linux")]
mod system_bus;
mod system_start;
mod text;
#[cfg_attr(mobile, path = "phone/tray.rs")]
mod tray;

#[cfg(test)]
use mastervpn_core::import::parse_import;
use mastervpn_core::{
    import::{
        ImportDraft, ImportMaterial, ImportedProfile, ProfileSource, legacy_requirement,
        start_import_with,
    },
    model::{
        CheckState, DirectNetwork, DirectStatistics, EditRefusal, EditableSettings, ImportPreview,
        ImportStep, ProfileEditPreview, ProfileRecord, ProfileSettings, RuntimeStatus,
    },
    readiness::{check, host_checks},
};
#[cfg(test)]
use rusqlite::Connection;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use store::{ProfileStore, SystemKeychain};
use tauri::{Manager, State};
use uuid::Uuid;
use zeroize::Zeroizing;

struct PendingImport {
    token: String,
    created: Instant,
    profile: ImportDraft,
    edit: Option<(String, u32)>,
}
struct DesktopState {
    profiles: ProfileStore<SystemKeychain>,
    pending: Option<PendingImport>,
}
type SharedState = Arc<Mutex<DesktopState>>;

async fn access<T: Send + 'static>(
    state: SharedState,
    work: impl FnOnce(&mut DesktopState) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut guard = state
            .lock()
            .map_err(|_| "Profile storage is unavailable. Restart MasterVPN.".to_string())?;
        if guard
            .pending
            .as_ref()
            .is_some_and(|p| p.created.elapsed() > Duration::from_secs(600))
        {
            guard.pending = None;
        }
        work(&mut guard)
    })
    .await
    .map_err(|_| "The profile operation could not finish. Restart MasterVPN.".to_string())?
}

#[tauri::command]
async fn preview_import(
    content: String,
    allow_legacy_crypto: Option<bool>,
    state: State<'_, SharedState>,
) -> Result<ImportStep, String> {
    let content = Zeroizing::new(content);
    let allow_legacy = allow_legacy_crypto.unwrap_or(false);
    access(state.inner().clone(), move |s| {
        s.pending = None;
        let draft = match start_import_with(content.clone(), allow_legacy) {
            Ok(draft) => draft,
            // Offer consent only when it is the one remaining obstacle.
            Err(refused) if !allow_legacy => {
                let algorithms = legacy_requirement(content).map_err(|e| e.to_string())?;
                if algorithms.is_empty() {
                    return Err(refused.to_string());
                }
                return Ok(ImportStep::NeedsLegacyCrypto { algorithms });
            }
            Err(refused) => return Err(refused.to_string()),
        };
        match draft {
            ImportDraft::Ready(profile) => {
                review_import(s, profile).map(|preview| ImportStep::Ready {
                    preview: Box::new(preview),
                })
            }
            ImportDraft::NeedsMaterial(draft) => {
                let token = Uuid::new_v4().to_string();
                let step = ImportStep::NeedsMaterial {
                    token: token.clone(),
                    required: draft.required(),
                };
                s.pending = Some(PendingImport {
                    token,
                    created: Instant::now(),
                    profile: ImportDraft::NeedsMaterial(draft),
                    edit: None,
                });
                Ok(step)
            }
        }
    })
    .await
}

fn review_import(
    state: &mut DesktopState,
    profile: ImportedProfile,
) -> Result<ImportPreview, String> {
    profile
        .validate_at(std::time::SystemTime::now())
        .map_err(|e| e.to_string())?;
    let token = Uuid::new_v4().to_string();
    let mut summary = profile.summary().clone();
    summary.warnings.extend(profile.import_notes());
    let preview = ImportPreview {
        token: token.clone(),
        summary,
        server_checks: profile.server_checks(),
        ignored: profile.ignored_options(),
        proxy_sign_in: profile.proxy_sign_in(),
    };
    state.pending = Some(PendingImport {
        token,
        created: Instant::now(),
        profile: ImportDraft::Ready(profile),
        edit: None,
    });
    Ok(preview)
}

#[tauri::command]
async fn complete_import(
    token: String,
    materials: Vec<ImportMaterial>,
    state: State<'_, SharedState>,
) -> Result<ImportPreview, String> {
    access(state.inner().clone(), move |s| {
        let pending = s
            .pending
            .as_ref()
            .filter(|p| p.token == token && p.edit.is_none())
            .ok_or("This file selection expired. Select the configuration file again.")?;
        let ImportDraft::NeedsMaterial(draft) = &pending.profile else {
            return Err("This import no longer needs certificate/key files.".into());
        };
        let profile = draft.complete(materials).map_err(|e| e.to_string())?;
        review_import(s, ImportedProfile::OpenVpn(profile))
    })
    .await
}

/// Accepts every selected certificate/key file at once; Rust assigns roles from
/// content. Filenames are not sent, and files for roles already present are dropped.
#[tauri::command]
async fn complete_import_files(
    token: String,
    contents: Vec<String>,
    state: State<'_, SharedState>,
) -> Result<ImportPreview, String> {
    let contents: Vec<Zeroizing<String>> = contents.into_iter().map(Zeroizing::new).collect();
    access(state.inner().clone(), move |s| {
        let pending = s
            .pending
            .as_ref()
            .filter(|p| p.token == token && p.edit.is_none())
            .ok_or("This file selection expired. Select the configuration file again.")?;
        let ImportDraft::NeedsMaterial(draft) = &pending.profile else {
            return Err("This import no longer needs certificate/key files.".into());
        };
        let profile = draft
            .complete_unlabeled(contents)
            .map_err(|e| e.to_string())?;
        review_import(s, ImportedProfile::OpenVpn(profile))
    })
    .await
}

#[tauri::command]
async fn discard_import(token: String, state: State<'_, SharedState>) -> Result<(), String> {
    access(state.inner().clone(), move |s| {
        if s.pending.as_ref().is_some_and(|p| p.token == token) {
            s.pending = None;
        }
        Ok(())
    })
    .await
}

#[tauri::command]
async fn save_import(
    token: String,
    name: String,
    remember: bool,
    state: State<'_, SharedState>,
) -> Result<ProfileRecord, String> {
    access(state.inner().clone(), move |s| {
        let pending = s
            .pending
            .as_ref()
            .filter(|p| p.token == token && p.edit.is_none())
            .ok_or("This import expired. Select the configuration file again.")?;
        let ImportDraft::Ready(profile) = &pending.profile else {
            return Err("Select the required files and review the profile before saving.".into());
        };
        profile
            .validate_at(std::time::SystemTime::now())
            .map_err(|e| e.to_string())?;
        let record = s.profiles.save(&name, profile, remember)?;
        s.pending = None;
        Ok(record)
    })
    .await
}

#[tauri::command]
async fn list_profiles(state: State<'_, SharedState>) -> Result<Vec<ProfileRecord>, String> {
    access(state.inner().clone(), |s| s.profiles.list()).await
}

#[tauri::command]
async fn profile_settings(
    id: String,
    state: State<'_, SharedState>,
) -> Result<ProfileSettings, String> {
    access(state.inner().clone(), move |s| {
        let loaded = s.profiles.load(&id)?;
        Ok(ProfileSettings {
            settings: loaded.profile.settings(),
            profile: loaded.record,
        })
    })
    .await
}

#[tauri::command]
async fn preview_profile_edit(
    id: String,
    expected_revision: u32,
    settings: EditableSettings,
    state: State<'_, SharedState>,
) -> Result<ProfileEditPreview, EditRefusal> {
    access(state.inner().clone(), move |s| {
        Ok(review_edit(s, &id, expected_revision, &settings))
    })
    .await?
}

fn review_edit(
    s: &mut DesktopState,
    id: &str,
    expected_revision: u32,
    settings: &EditableSettings,
) -> Result<ProfileEditPreview, EditRefusal> {
    s.pending = None;
    let record = s.profiles.record(id)?;
    if record.revision != expected_revision {
        return Err(EditRefusal::from(
            "This profile changed. Reopen its settings before editing.".to_string(),
        ));
    }
    let loaded = s.profiles.load(&record.id)?;
    let profile = loaded.profile.with_settings(settings)?;
    profile.validate_at(std::time::SystemTime::now())?;
    let token = Uuid::new_v4().to_string();
    let preview = ProfileEditPreview {
        settings: profile.settings(),
        token: token.clone(),
        summary: profile.summary().clone(),
    };
    s.pending = Some(PendingImport {
        token,
        profile: ImportDraft::Ready(profile),
        created: Instant::now(),
        edit: Some((record.id, expected_revision)),
    });
    Ok(preview)
}

#[tauri::command]
async fn save_profile_edit(
    token: String,
    state: State<'_, SharedState>,
) -> Result<ProfileRecord, String> {
    let updated = access(state.inner().clone(), move |s| {
        let pending = s
            .pending
            .as_ref()
            .filter(|p| p.token == token && p.edit.is_some())
            .ok_or("This edit preview expired. Review the settings again before saving.")?;
        let (id, revision) = pending.edit.as_ref().unwrap();
        let ImportDraft::Ready(profile) = &pending.profile else {
            return Err("Review the profile settings before saving.".into());
        };
        profile
            .validate_at(std::time::SystemTime::now())
            .map_err(|e| e.to_string())?;
        let updated = s.profiles.update(id, *revision, profile)?;
        s.pending = None;
        Ok(updated)
    })
    .await?;
    #[cfg(mobile)]
    phone::system_start_changed(&state).await;
    Ok(updated)
}

#[tauri::command]
async fn profile_storage_status(state: State<'_, SharedState>) -> Result<bool, String> {
    access(state.inner().clone(), |s| s.profiles.cleanup_required()).await
}

#[tauri::command]
async fn cleanup_profile_credentials(state: State<'_, SharedState>) -> Result<(), String> {
    access(state.inner().clone(), |s| s.profiles.cleanup()).await
}

#[tauri::command]
async fn delete_profile(id: String, state: State<'_, SharedState>) -> Result<(), String> {
    #[cfg(target_os = "ios")]
    phone::forget_on_demand(&state, &id).await?;
    #[cfg(target_os = "android")]
    network::forget_system_session(&state, &id).await?;
    access(state.inner().clone(), move |s| s.profiles.delete(&id)).await?;
    #[cfg(mobile)]
    phone::system_start_changed(&state).await;
    Ok(())
}

#[tauri::command]
async fn rename_profile(
    id: String,
    name: String,
    state: State<'_, SharedState>,
) -> Result<(), String> {
    access(state.inner().clone(), move |s| {
        s.profiles.rename(&id, &name)
    })
    .await
}

#[tauri::command]
fn direct_network() -> Option<DirectNetwork> {
    direct::read()
}

#[tauri::command]
fn direct_statistics(meter: State<'_, direct::SharedMeter>) -> Option<DirectStatistics> {
    direct::statistics(meter.inner())
}

#[tauri::command]
async fn runtime_status(app: tauri::AppHandle) -> RuntimeStatus {
    let result = mastervpn_ipc::client::status().await;
    let mut status = controller_status(result);
    status.checks.extend(tray::readiness(&app));
    status
}

#[tauri::command]
async fn connect_profile(
    id: String,
    input: Option<mastervpn_core::model::WireGuardConnectInput>,
    state: State<'_, SharedState>,
) -> Result<RuntimeStatus, String> {
    let status = if let Some(input) = input {
        apps::prepare(input.app_rules).await?;
        network::connect_reviewed(state.inner().clone(), id, input).await
    } else {
        network::connect(state.inner().clone(), id).await
    }?;
    #[cfg(target_os = "ios")]
    phone::resume_on_demand().await;
    Ok(status)
}

#[tauri::command]
async fn wireguard_connection_options(
    id: String,
    expected_revision: u32,
    state: State<'_, SharedState>,
) -> Result<mastervpn_core::model::WireGuardConnectionOptions, String> {
    network::wireguard_options(state.inner().clone(), id, expected_revision).await
}

#[tauri::command]
async fn openvpn_connection_options(
    id: String,
    expected_revision: u32,
    state: State<'_, SharedState>,
) -> Result<mastervpn_core::model::OpenVpnConnectionOptions, String> {
    network::openvpn::options(state.inner().clone(), id, expected_revision).await
}

#[tauri::command]
async fn connect_openvpn_profile(
    id: String,
    input: mastervpn_core::model::OpenVpnConnectInput,
    state: State<'_, SharedState>,
) -> Result<RuntimeStatus, String> {
    apps::prepare(input.app_rules).await?;
    network::openvpn::connect(state.inner().clone(), id, input).await
}

#[tauri::command]
async fn remote_access_connection_options(
    id: String,
    expected_revision: u32,
    state: State<'_, SharedState>,
) -> Result<mastervpn_core::model::RemoteAccessConnectionOptions, String> {
    network::remote_access::options(state.inner().clone(), id, expected_revision).await
}

#[tauri::command]
async fn connect_remote_access_profile(
    id: String,
    input: mastervpn_core::model::RemoteAccessConnectInput,
    state: State<'_, SharedState>,
) -> Result<RuntimeStatus, String> {
    apps::prepare(input.app_rules).await?;
    let result = network::remote_access::connect(state.inner().clone(), id, input).await;
    // It may have saved a sign-in either way.
    #[cfg(mobile)]
    phone::system_start_changed(&state).await;
    let status = result?;
    #[cfg(target_os = "ios")]
    phone::resume_on_demand().await;
    Ok(status)
}

#[tauri::command]
async fn disconnect_session(session_id: String) -> Result<RuntimeStatus, String> {
    #[cfg(target_os = "ios")]
    phone::pause_on_demand().await;
    network::disconnect(session_id).await
}

/// "Block traffic without VPN" on or off.
#[tauri::command]
async fn set_lockdown(enabled: bool, allow_lan: bool) -> Result<RuntimeStatus, String> {
    network::lockdown::set(enabled, allow_lan).await
}

/// Lets traffic through for `seconds` (at most 300); 0 blocks again.
#[tauri::command]
async fn pause_lockdown(seconds: u32) -> Result<RuntimeStatus, String> {
    network::lockdown::pause(seconds).await
}

/// The controller's log after the cursor `after`, a decimal sequence.
#[tauri::command]
async fn controller_logs(after: Option<String>) -> Result<mastervpn_core::logs::LogBatch, String> {
    let after = after
        .map(|after| {
            after
                .parse::<u64>()
                .map_err(|_| "Invalid log cursor.".to_string())
        })
        .transpose()?;
    mastervpn_ipc::client::logs(after)
        .await
        .map_err(|error| match error {
            mastervpn_ipc::client::ClientError::PermissionDenied => {
                "Only users allowed to connect can read the controller log.".to_string()
            }
            error => error.to_string(),
        })
}

#[tauri::command]
async fn authentication_prompt(
    session_id: String,
) -> Result<mastervpn_core::model::AuthenticationPrompt, String> {
    network::authentication::prompt(session_id).await
}

#[tauri::command]
async fn answer_authentication(
    input: mastervpn_core::model::AuthenticationResponse,
) -> Result<RuntimeStatus, String> {
    network::authentication::answer(input).await
}

/// Opens the sign-in page a VPN server waits for in the default browser.
#[tauri::command]
async fn open_sign_in(
    session_id: String,
    host: String,
    approve: bool,
    state: State<'_, SharedState>,
) -> Result<(), String> {
    network::web_sign_in::open(state.inner().clone(), session_id, host, approve).await
}

/// A phone's controller is part of the app.
const CONTROLLER: &str = if cfg!(mobile) {
    "controller"
} else {
    "system controller"
};

fn controller_status(
    result: Result<mastervpn_ipc::ControllerStatus, mastervpn_ipc::client::ClientError>,
) -> RuntimeStatus {
    use mastervpn_ipc::client::ClientError;
    let available = network::ENABLED && result.as_ref().is_ok_and(|status| status.tunnel_available);
    let supported_protocols = result
        .as_ref()
        .map(|status| status.supported_protocols.clone())
        .unwrap_or_default();
    let unavailable_protocols = result
        .as_ref()
        .map(|status| status.unavailable_protocols.clone())
        .unwrap_or_default();
    let supported_features = result
        .as_ref()
        .map(|status| status.supported_features.clone())
        .unwrap_or_default();
    let lockdown = result
        .as_ref()
        .ok()
        .and_then(|status| status.lockdown.clone());
    let app_rules = result.as_ref().ok().and_then(|status| status.app_rules);
    let (connection, mut checks, controller_check) = match result {
        Ok(status) => (
            Some(status.connection),
            status.checks,
            check(
                "controller",
                "VPN controller",
                CheckState::Detected,
                format!(
                    "Connected to {CONTROLLER} {}. {}",
                    status.version,
                    if available {
                        "Connection controls are enabled."
                    } else {
                        "Connection controls are unavailable."
                    }
                ),
            ),
        ),
        Err(error) => {
            let state = match error {
                ClientError::NotRunning => CheckState::Missing,
                ClientError::PermissionDenied | ClientError::UntrustedController => {
                    CheckState::Denied
                }
                _ => CheckState::Unverified,
            };
            (
                None,
                host_checks(),
                check("controller", "VPN controller", state, error.to_string()),
            )
        }
    };
    checks.insert(0, controller_check);
    RuntimeStatus {
        platform: std::env::consts::OS.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        // Availability permits commands; only the connection snapshot verifies a tunnel.
        controller_available: available,
        controller_reachable: connection.is_some(),
        supported_protocols,
        unavailable_protocols,
        supported_features,
        connection,
        lockdown,
        app_rules,
        checks,
        message: if available {
            format!("MasterVPN can connect through the {CONTROLLER}.")
        } else {
            "VPN connections are not available from this controller. You can securely prepare your profiles.".into()
        },
    }
}

/// What only a desktop has: one instance, opening at login, notifications, a
/// tray and a window that asks before it quits.
#[cfg(desktop)]
fn system_parts(app: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    app
        // First, so a second launch exits before opening the profile store; it
        // brings back the running window instead, even one hidden to the tray.
        .plugin(tauri_plugin_single_instance::init(|app, arguments, _| {
            if !background::starts_hidden(arguments) {
                tray::show(app)
            }
        }))
        .plugin(
            tauri_plugin_autostart::Builder::new()
                .arg(background::HIDDEN)
                .build(),
        )
        .plugin(tauri_plugin_notification::init())
        .manage(quit::QuitState::default())
        .manage(background::BackgroundState::default())
        .manage(tray::TrayState::default())
}

/// The system's own question before the first VPN.
#[cfg(mobile)]
fn system_parts(app: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    app.plugin(tauri_plugin_mastervpn::init())
}

/// Opens the profiles in `directory`, which only this user can read.
fn open_state(directory: &std::path::Path) -> std::io::Result<SharedState> {
    std::fs::create_dir_all(directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(target_os = "ios")]
    if let Err(error) = phone::exclude_from_backups(directory) {
        eprintln!("Profiles' details stay in backups: {error}");
    }
    let profiles = ProfileStore::open(directory, SystemKeychain::new(directory))
        .map_err(std::io::Error::other)?;
    Ok(Arc::new(Mutex::new(DesktopState {
        profiles,
        pending: None,
    })))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    system_parts(tauri::Builder::default())
        .manage(direct::SharedMeter::default())
        .manage(auto_connect::SharedTracker::default())
        .setup(|app| {
            let directory = app.path().app_data_dir()?;
            #[cfg(desktop)]
            let state = open_state(&directory)?;
            #[cfg(mobile)]
            let state = phone::state(&directory)?;
            app.manage(state);
            #[cfg(desktop)]
            {
                background::load(&app.state(), &directory);
                let _ = tray::install(app.handle());
            }
            #[cfg(mobile)]
            phone::start(app.handle());
            controller_watch::start(app.handle().clone());
            #[cfg(desktop)]
            background::reveal(app.handle(), std::env::args());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            tray::take_tray_action,
            tray::notify_auto_connect,
            background::close_to_tray,
            background::set_close_to_tray,
            background::open_at_login,
            background::set_open_at_login,
            always_on::always_on_vpn,
            always_on::open_vpn_settings,
            system_start::system_start,
            system_start::prepare_system_start,
            saved_settings::saved_settings,
            saved_settings::save_settings,
            photos::discard_photos,
            auto_connect::auto_connect_candidates,
            auto_connect::auto_connect_settings,
            auto_connect::set_auto_connect,
            auto_connect::approve_auto_connect_lookup,
            auto_connect::set_stay_off_trusted,
            auto_connect::network_state,
            auto_connect::trust_current_network,
            auto_connect::forget_network,
            auto_connect::surface_window,
            auto_connect::window_hidden,
            auto_connect::note_other_vpns,
            auto_connect::set_other_vpn,
            quit::request_desktop_quit,
            quit::pending_desktop_quit,
            quit::cancel_desktop_quit,
            quit::confirm_desktop_quit,
            diagnostics::diagnostics_report,
            links::open_project_page,
            preview_import,
            complete_import,
            complete_import_files,
            discard_import,
            save_import,
            list_profiles,
            profile_settings,
            preview_profile_edit,
            save_profile_edit,
            profile_storage_status,
            cleanup_profile_credentials,
            delete_profile,
            rename_profile,
            runtime_status,
            direct_network,
            direct_statistics,
            host_network::host_network,
            host_edit::unlock_host_network,
            host_edit::lock_host_network,
            host_edit::host_network_state,
            host_edit::preview_host_network,
            host_edit::apply_host_network,
            host_edit::keep_host_network,
            host_edit::revert_host_network,
            host_edit::restore_host_network,
            controller_logs,
            connect_profile,
            wireguard_connection_options,
            openvpn_connection_options,
            connect_openvpn_profile,
            remote_access_connection_options,
            connect_remote_access_profile,
            disconnect_session,
            set_lockdown,
            pause_lockdown,
            authentication_prompt,
            answer_authentication,
            open_sign_in,
            apps::list_apps,
            apps::app_icon,
            apps::apps_outside,
            apps::place_apps,
            apps::hold_apps,
            apps::open_app
        ])
        .build(tauri::generate_context!())
        .expect("MasterVPN could not start")
        .run(quit::handle);
}

#[cfg(test)]
mod tests {
    // Existing inline-only tests exercise the same command and require Ready.
    async fn preview_import(
        content: String,
        state: tauri::State<'_, super::SharedState>,
    ) -> Result<mastervpn_core::model::ImportPreview, String> {
        match super::preview_import(content, None, state).await? {
            mastervpn_core::model::ImportStep::Ready { preview } => Ok(*preview),
            mastervpn_core::model::ImportStep::NeedsMaterial { .. } => {
                Err("Select missing certificate/key files.".into())
            }
            mastervpn_core::model::ImportStep::NeedsLegacyCrypto { .. } => {
                Err("Allow legacy encryption for this profile.".into())
            }
        }
    }
    use super::*;

    #[test]
    fn diagnostics_distinguish_controller_access_from_tunnel_support() {
        use mastervpn_core::connection::model::{
            ConnectionPhase, ConnectionSnapshot, FailureCode, ProtectionState, SessionIdentity,
        };
        let reported = ConnectionSnapshot {
            web_sign_in: None,
            interface_luid: None,
            routing: Some(mastervpn_core::connection::model::SessionRouting {
                other_vpns: Vec::new(),
                dns: None,
                mode: mastervpn_core::model::RoutingMode::Split,
                destination_count: 2,
                local_networks_excluded: false,
                domains: None,
            }),
            history: Default::default(),
            statistics: None,
            session: Some(SessionIdentity {
                id: Uuid::new_v4().to_string(),
                profile_id: Uuid::new_v4().to_string(),
                profile_revision: 1,
            }),
            phase: ConnectionPhase::Failed,
            protection: ProtectionState::Blocking,
            sequence: "23".into(),
            cleanup_required: true,
            retry_count: 1,
            failure: Some(FailureCode::CleanupIncomplete),
        };
        let status = controller_status(Ok(mastervpn_ipc::ControllerStatus {
            network_changes: 0,
            version: "test".into(),
            tunnel_available: true,
            supported_protocols: vec![mastervpn_core::model::Protocol::WireGuard],
            unavailable_protocols: Vec::new(),
            supported_features: vec![mastervpn_core::model::ControllerFeature::SplitDns],
            checks: vec![],
            connection: reported.clone(),
            lockdown: None,
            app_rules: None,
        }));
        assert!(status.controller_reachable);
        assert_eq!(
            status.supported_features,
            [mastervpn_core::model::ControllerFeature::SplitDns]
        );
        assert_eq!(status.connection, Some(reported));
        assert_eq!(status.controller_available, network::ENABLED);
        assert_eq!(status.checks[0].state, CheckState::Detected);
        let status =
            controller_status(Err(mastervpn_ipc::client::ClientError::UntrustedController));
        assert!(!status.controller_reachable);
        assert!(status.supported_features.is_empty());
        assert!(status.connection.is_none());
        assert!(!status.controller_available);
        assert_eq!(status.checks[0].state, CheckState::Denied);
    }

    pub(super) fn app() -> tauri::App<tauri::test::MockRuntime> {
        let app = tauri::test::mock_app();
        let profiles = ProfileStore::new(
            Connection::open_in_memory().unwrap(),
            SystemKeychain::for_tests(),
        )
        .unwrap();
        app.manage(Arc::new(Mutex::new(DesktopState {
            profiles,
            pending: None,
        })));
        app
    }

    #[test]
    fn openvpn_import_can_be_reviewed_saved_and_listed_but_not_edited_as_wireguard() {
        let app = app();
        tauri::async_runtime::block_on(async {
            let preview = preview_import(
                include_str!("../../../../experiments/openvpn/fixture.ovpn").into(),
                app.state(),
            )
            .await
            .unwrap();
            assert_eq!(
                preview.summary.protocol,
                mastervpn_core::model::Protocol::OpenVPN
            );
            let token = preview.token;
            let record = save_import(token.clone(), "OpenVPN".into(), false, app.state())
                .await
                .unwrap();
            assert!(
                save_import(token, "Replay".into(), false, app.state())
                    .await
                    .is_err()
            );
            assert_eq!(list_profiles(app.state()).await.unwrap()[0].id, record.id);
            assert!(matches!(
                profile_settings(record.id.clone(), app.state())
                    .await
                    .unwrap()
                    .settings,
                EditableSettings::OpenVPN(_)
            ));
            let source = access(app.state::<SharedState>().inner().clone(), move |state| {
                let loaded = state.profiles.load(&record.id)?;
                Ok(loaded.profile.source().clone())
            })
            .await
            .unwrap();
            assert!(source.contains("BEGIN CERTIFICATE"));
        });
    }

    #[test]
    fn certificate_dates_are_checked_at_preview_and_again_before_save() {
        let app = app();
        tauri::async_runtime::block_on(async {
            let source = format!(
                "{}<cert>\n{}</cert>\n<key>\n{}</key>\n",
                include_str!("../../../../experiments/openvpn/fixture.ovpn"),
                include_str!("../../../../tests/fixtures/openvpn/expired.crt"),
                include_str!("../../../../tests/fixtures/openvpn/ed25519.key")
            );
            assert!(
                preview_import(source.clone(), app.state())
                    .await
                    .unwrap_err()
                    .contains("expired")
            );
            let token = Uuid::new_v4().to_string();
            let save_token = token.clone();
            // Model a certificate that was valid at preview but expired before save.
            access(app.state::<SharedState>().inner().clone(), move |state| {
                state.pending = Some(PendingImport {
                    token,
                    created: Instant::now(),
                    profile: ImportDraft::Ready(parse_import(source.into()).unwrap()),
                    edit: None,
                });
                Ok(())
            })
            .await
            .unwrap();
            assert!(
                save_import(save_token.clone(), "Expired".into(), false, app.state())
                    .await
                    .unwrap_err()
                    .contains("expired")
            );
            assert!(list_profiles(app.state()).await.unwrap().is_empty());
            discard_import(save_token, app.state()).await.unwrap();
        });
    }

    #[test]
    fn editing_previews_preserve_keys_enforce_revision_and_cannot_be_replayed_as_imports() {
        let app = app();
        tauri::async_runtime::block_on(async {
            let imported = preview_import(
                include_str!("../../../../tests/fixtures/wireguard-test.conf").into(),
                app.state(),
            )
            .await
            .unwrap();
            let record = save_import(imported.token, "Office".into(), false, app.state())
                .await
                .unwrap();
            let mut draft = profile_settings(record.id.clone(), app.state())
                .await
                .unwrap();
            let serialized = serde_json::to_string(&draft).unwrap();
            assert!(!serialized.contains("AQEBA") && !serialized.contains("PrivateKey"));
            let EditableSettings::WireGuard(settings) = &mut draft.settings else {
                panic!("WireGuard settings");
            };
            settings.mtu = Some(1360);
            settings.dns_servers = vec!["10.8.0.53".into()];
            let preview =
                preview_profile_edit(record.id.clone(), 1, draft.settings.clone(), app.state())
                    .await
                    .unwrap();
            assert!(
                matches!(&preview.settings, EditableSettings::WireGuard(settings) if settings.mtu == Some(1360))
            );
            assert!(
                save_import(preview.token.clone(), "Copy".into(), false, app.state())
                    .await
                    .is_err()
            );
            let updated = save_profile_edit(preview.token.clone(), app.state())
                .await
                .unwrap();
            assert_eq!(updated.revision, 2);
            assert!(save_profile_edit(preview.token, app.state()).await.is_err());
            assert!(
                preview_profile_edit(record.id.clone(), 1, draft.settings.clone(), app.state())
                    .await
                    .is_err()
            );
            let preview = preview_profile_edit(record.id.clone(), 2, draft.settings, app.state())
                .await
                .unwrap();
            {
                let state = app.state::<SharedState>();
                let mut guard = state.lock().unwrap();
                let loaded = guard.profiles.load(&record.id).unwrap();
                guard
                    .profiles
                    .update(&record.id, 2, &loaded.profile)
                    .unwrap();
            }
            assert!(
                save_profile_edit(preview.token, app.state())
                    .await
                    .unwrap_err()
                    .contains("changed")
            );
            assert_eq!(
                profile_settings(record.id, app.state())
                    .await
                    .unwrap()
                    .profile
                    .revision,
                3
            );
        });
    }

    #[test]
    fn native_import_save_rename_delete_flow_rejects_replayed_tokens() {
        let app = app();
        tauri::async_runtime::block_on(async {
            let preview = preview_import(
                include_str!("../../../../tests/fixtures/wireguard-test.conf").into(),
                app.state(),
            )
            .await
            .unwrap();
            assert!(!serde_json::to_string(&preview).unwrap().contains("AQEBA"));
            assert!(
                save_import("wrong-token".into(), "Office".into(), false, app.state())
                    .await
                    .is_err()
            );
            assert!(
                save_import(preview.token.clone(), "".into(), false, app.state())
                    .await
                    .is_err()
            );
            let record = save_import(preview.token.clone(), "Office".into(), false, app.state())
                .await
                .unwrap();
            assert!(
                save_import(preview.token, "Duplicate".into(), false, app.state())
                    .await
                    .is_err()
            );
            rename_profile(record.id.clone(), "Work".into(), app.state())
                .await
                .unwrap();
            assert_eq!(list_profiles(app.state()).await.unwrap()[0].name, "Work");
            delete_profile(record.id, app.state()).await.unwrap();
            assert!(list_profiles(app.state()).await.unwrap().is_empty());
        });
    }

    #[test]
    fn expired_or_discarded_imports_cannot_be_saved() {
        let app = app();
        tauri::async_runtime::block_on(async {
            let preview = preview_import(
                include_str!("../../../../tests/fixtures/wireguard-test.conf").into(),
                app.state(),
            )
            .await
            .unwrap();
            app.state::<SharedState>()
                .lock()
                .unwrap()
                .pending
                .as_mut()
                .unwrap()
                .created = Instant::now() - Duration::from_secs(601);
            assert!(
                save_import(preview.token, "Expired".into(), false, app.state())
                    .await
                    .is_err()
            );
            let preview = preview_import(
                include_str!("../../../../tests/fixtures/wireguard-test.conf").into(),
                app.state(),
            )
            .await
            .unwrap();
            discard_import(preview.token.clone(), app.state())
                .await
                .unwrap();
            assert!(
                save_import(preview.token, "Discarded".into(), false, app.state())
                    .await
                    .is_err()
            );
        });
    }
}

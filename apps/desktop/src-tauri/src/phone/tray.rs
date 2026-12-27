//! A phone has no tray. The VPN's notification tells its state.
use mastervpn_core::model::{AutoConnectNotice, ReadinessCheck, RuntimeStatus, TrayAction};
use std::time::Instant;

/// The system brings the window up.
pub(crate) fn show(_: &tauri::AppHandle) {}

/// Shows a newly read status, and keeps what it says for the system's next
/// start.
#[cfg(target_os = "android")]
pub(crate) async fn update(
    app: &tauri::AppHandle,
    status: RuntimeStatus,
    _observed: Instant,
) -> tauri::Result<()> {
    use crate::{SharedState, network::automatic};
    use tauri::Manager;
    let Some(connection) = status.connection else {
        return Ok(());
    };
    if let Some(notice) = automatic::runner::Notice::of(&connection) {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            mastervpn_mobile::android::show(notice as i32)
        })
        .await;
    }
    if let Err(reason) = automatic::observe(&app.state::<SharedState>(), &connection).await {
        eprintln!("{reason}");
    }
    Ok(())
}

/// iOS shows its own, and the tunnel extension keeps what a session came to.
#[cfg(target_os = "ios")]
pub(crate) async fn update(
    _: &tauri::AppHandle,
    _: RuntimeStatus,
    _observed: Instant,
) -> tauri::Result<()> {
    Ok(())
}

pub(crate) fn readiness(_: &tauri::AppHandle) -> Option<ReadinessCheck> {
    None
}

/// The window connects nothing by itself on a phone.
#[tauri::command]
pub(crate) fn notify_auto_connect(_notice: AutoConnectNotice) {}

#[tauri::command]
pub(crate) fn take_tray_action() -> Result<Option<TrayAction>, String> {
    Ok(None)
}

//! A phone has no tray. The VPN's notification tells its state.
use mastervpn_core::{
    connection::model::ConnectionPhase,
    model::{AutoConnectNotice, ReadinessCheck, RuntimeStatus, TrayAction},
};
use std::time::Instant;

/// The system brings the window up.
pub(crate) fn show(_: &tauri::AppHandle) {}

/// Shows a newly read status.
pub(crate) async fn update(
    _: &tauri::AppHandle,
    status: RuntimeStatus,
    _observed: Instant,
) -> tauri::Result<()> {
    let connected = status
        .connection
        .is_some_and(|connection| connection.phase == ConnectionPhase::Connected);
    #[cfg(target_os = "android")]
    let _ = tauri::async_runtime::spawn_blocking(move || {
        mastervpn_mobile::android::show_connected(connected)
    })
    .await;
    #[cfg(not(target_os = "android"))]
    let _ = connected;
    Ok(())
}

pub(crate) fn readiness(_: &tauri::AppHandle) -> Option<ReadinessCheck> {
    None
}

/// Nothing connects by itself on a phone.
#[tauri::command]
pub(crate) fn notify_auto_connect(_notice: AutoConnectNotice) {}

#[tauri::command]
pub(crate) fn take_tray_action() -> Result<Option<TrayAction>, String> {
    Ok(None)
}

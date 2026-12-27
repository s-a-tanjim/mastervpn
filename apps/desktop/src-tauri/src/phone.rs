//! What the app does on a phone in place of a desktop. On Android the
//! controller runs in its process, and the process outlives its window; on iOS
//! it runs in the tunnel extension ([`extension`]). The other modules under
//! `phone` stand in for a desktop's of the same names. UNVERIFIED on a device.
#[cfg(target_os = "ios")]
mod backups;
#[cfg(target_os = "ios")]
mod extension;
#[cfg(target_os = "ios")]
mod on_demand;
#[cfg(target_os = "android")]
mod system_start;

use crate::SharedState;
#[cfg(target_os = "ios")]
pub(super) use backups::exclude_from_backups;
#[cfg(target_os = "ios")]
pub(super) use on_demand::{
    forget as forget_on_demand, is_paused as is_on_demand_paused, pause as pause_on_demand,
    resume as resume_on_demand,
};
use std::{
    path::Path,
    sync::{Mutex, PoisonError},
};

/// The profiles, opened once in a process: the window and a start by the system
/// share them.
pub(super) fn state(directory: &Path) -> std::io::Result<SharedState> {
    static STATE: Mutex<Option<SharedState>> = Mutex::new(None);
    let mut opened = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(state) = opened.as_ref() {
        return Ok(state.clone());
    }
    Ok(opened.insert(crate::open_state(directory)?).clone())
}

/// What the system's start would connect with, or whether it may, changed.
pub(super) async fn system_start_changed(state: &SharedState) {
    #[cfg(target_os = "ios")]
    on_demand::refresh(state).await;
    #[cfg(target_os = "android")]
    {
        let _ = state;
        mastervpn_mobile::android::system_start::wake();
    }
}

/// Lets the window reach the controller, which starts here on Android. Without
/// one the app still opens its profiles and says that it has no controller.
pub(super) fn start(app: &tauri::AppHandle) {
    #[cfg(target_os = "android")]
    {
        if let Err(error) = start_controller() {
            eprintln!("{error}");
        }
        let app = app.clone();
        mastervpn_mobile::android::on_activity_start(move || {
            let main_thread = app.clone();
            let _ = app.run_on_main_thread(move || open_window(&main_thread));
        });
    }
    #[cfg(target_os = "ios")]
    {
        use tauri::Manager;
        // A desktop does this in `main`.
        mastervpn_ipc::crash::disable_dumps();
        // An error means that this process has a handler already.
        let _ = mastervpn_ipc::in_process::install(extension::handler());
        // The keychain outlives an app that was removed.
        let state = app.state::<SharedState>().inner().clone();
        tauri::async_runtime::spawn(async move { on_demand::refresh(&state).await });
    }
}

/// The controller of this process, with or without a window.
#[cfg(target_os = "android")]
fn start_controller() -> Result<(), mastervpn_mobile::controller::StartError> {
    use mastervpn_mobile::{android::AndroidHost, controller};
    // A desktop does this in `main`.
    mastervpn_ipc::crash::disable_dumps();
    let controller = controller::start(AndroidHost)?;
    // An error means that this process has one already.
    let _ = mastervpn_ipc::in_process::install(controller.handler());
    Ok(())
}

/// Opens the main window unless there is one. Tauri opens it once per process,
/// but Android can destroy it with its activity and start another.
#[cfg(target_os = "android")]
pub(super) fn open_window(app: &tauri::AppHandle) {
    use tauri::Manager;
    if app.get_webview_window("main").is_some() {
        return;
    }
    let Some(main) = app.config().app.windows.first() else {
        return;
    };
    match tauri::WebviewWindowBuilder::from_config(app, main).and_then(|window| window.build()) {
        Ok(_) => crate::controller_watch::wake(),
        Err(error) => eprintln!("The window did not open: {error}"),
    }
}

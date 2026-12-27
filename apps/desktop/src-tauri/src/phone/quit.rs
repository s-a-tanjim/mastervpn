//! A phone's user does not quit an app. Its process stays when the window is
//! gone, because the VPN runs in it; the system ends it when it wants.
const UNSUPPORTED: &str = "The system closes this app.";

pub(crate) fn handle(app: &tauri::AppHandle, event: tauri::RunEvent) {
    // The last window is gone. Tauri would end the process, and so the VPN.
    if let tauri::RunEvent::ExitRequested {
        code: None, api, ..
    } = event
    {
        api.prevent_exit();
        // Another activity may have started before this one was destroyed.
        #[cfg(target_os = "android")]
        if mastervpn_mobile::android::has_activity() {
            crate::phone::open_window(app);
        }
        #[cfg(not(target_os = "android"))]
        let _ = app;
    }
}

#[tauri::command]
pub(crate) fn request_desktop_quit() -> Result<Option<String>, String> {
    Err(UNSUPPORTED.into())
}

#[tauri::command]
pub(crate) fn pending_desktop_quit() -> Result<Option<String>, String> {
    Ok(None)
}

#[tauri::command]
pub(crate) fn cancel_desktop_quit(_token: String) -> Result<(), String> {
    Ok(())
}

#[tauri::command]
pub(crate) fn confirm_desktop_quit(_token: String) -> Result<(), String> {
    Err(UNSUPPORTED.into())
}

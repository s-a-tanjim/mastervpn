//! A phone's system decides what runs in the background: neither setting is
//! offered.
const UNSUPPORTED: &str = "This setting is not available on this system.";

#[tauri::command]
pub(crate) fn close_to_tray() -> Result<Option<bool>, String> {
    Ok(None)
}

#[tauri::command]
pub(crate) fn set_close_to_tray(_enabled: bool) -> Result<(), String> {
    Err(UNSUPPORTED.into())
}

#[tauri::command]
pub(crate) fn open_at_login() -> Result<Option<bool>, String> {
    Ok(None)
}

#[tauri::command]
pub(crate) fn set_open_at_login(_enabled: bool) -> Result<(), String> {
    Err(UNSUPPORTED.into())
}

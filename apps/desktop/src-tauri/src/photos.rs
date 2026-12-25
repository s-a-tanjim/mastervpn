//! A QR code is photographed by the system's camera app or screen, whose file
//! the web view does not delete. It can show a private key.

#[tauri::command]
pub(super) async fn discard_photos() -> Result<(), String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    tauri_plugin_mastervpn::discard_photos()
        .await
        .map_err(|_| "The photo could not be deleted.".to_string())?;
    Ok(())
}

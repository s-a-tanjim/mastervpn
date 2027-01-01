//! Android's page of this app, where the user gives back a permission that they
//! refused: after a second refusal Android asks no more.

#[tauri::command]
pub(super) async fn open_app_settings() -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        tauri_plugin_pyxis::open_app_settings()
            .await
            .map_err(|_| "The app's settings could not be opened.".to_string())
    }
    #[cfg(not(target_os = "android"))]
    Err("This setting is not available on this system.".into())
}

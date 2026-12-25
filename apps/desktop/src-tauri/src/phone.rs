//! What the app does on a phone in place of a desktop: the controller runs in
//! its process, and the process outlives its window. The modules under `phone`
//! stand in for a desktop's of the same names. UNVERIFIED on a device.

/// Starts the controller and lets the window reach it. Without one the app
/// still opens its profiles and says that it has no controller.
pub(super) fn start(app: &tauri::AppHandle) {
    // A desktop does this in `main`.
    mastervpn_ipc::crash::disable_dumps();
    #[cfg(target_os = "android")]
    {
        use mastervpn_mobile::{android, controller};
        match controller::start(android::AndroidHost) {
            // An error means that this process has one already.
            Ok(controller) => drop(mastervpn_ipc::in_process::install(controller.handler())),
            Err(error) => eprintln!("{error}"),
        }
        let app = app.clone();
        android::on_activity_start(move || {
            let main_thread = app.clone();
            let _ = app.run_on_main_thread(move || open_window(&main_thread));
        });
    }
    #[cfg(not(target_os = "android"))]
    let _ = app;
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

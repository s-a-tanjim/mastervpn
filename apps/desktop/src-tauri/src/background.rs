//! Opening at login, and hiding the main window while a tray icon can bring
//! it back.
use std::{
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tauri::{Manager, Runtime, State};

const FILE: &str = "desktop-settings.json";
const KEY: &str = "closeToTray";
/// Passed when the app opens at login: it starts hidden. It only hides.
pub(super) const HIDDEN: &str = "--hidden";
/// At login the desktop's tray may start after this app.
const TRAY_ATTEMPTS: u32 = 10;
const TRAY_WAIT: Duration = Duration::from_secs(1);

/// On by default; only an explicit opt-out is stored.
#[derive(Default)]
pub(super) struct BackgroundState {
    opted_out: AtomicBool,
    path: OnceLock<PathBuf>,
}

pub(super) fn load(state: &BackgroundState, directory: &Path) {
    let path = directory.join(FILE);
    state
        .opted_out
        .store(read(&path) == Some(false), Ordering::Relaxed);
    let _ = state.path.set(path);
}

fn read(path: &Path) -> Option<bool> {
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    value.get(KEY)?.as_bool()
}

fn write(path: &Path, enabled: bool) -> std::io::Result<()> {
    let staged = path.with_extension("json.tmp");
    std::fs::write(&staged, serde_json::json!({ KEY: enabled }).to_string())?;
    std::fs::rename(&staged, path)
}

/// A tray icon is registered and, on Linux, a desktop component shows it.
pub(super) fn available<R: Runtime>(app: &tauri::AppHandle<R>) -> bool {
    super::tray::registered(app) && host_present()
}

/// libappindicator registers with a StatusNotifierWatcher. Stock GNOME loads the
/// library but shows nothing without an extension, so ask for a registered host.
#[cfg(target_os = "linux")]
pub(super) fn host_present() -> bool {
    use gio::prelude::*;
    let Ok(bus) = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE) else {
        return false;
    };
    let Ok(reply_type) = gio::glib::VariantTy::new("(v)") else {
        return false;
    };
    bus.call_sync(
        Some("org.kde.StatusNotifierWatcher"),
        "/StatusNotifierWatcher",
        "org.freedesktop.DBus.Properties",
        "Get",
        Some(
            &(
                "org.kde.StatusNotifierWatcher",
                "IsStatusNotifierHostRegistered",
            )
                .to_variant(),
        ),
        Some(reply_type),
        gio::DBusCallFlags::NO_AUTO_START,
        500,
        gio::Cancellable::NONE,
    )
    .ok()
    .and_then(|reply| reply.child_value(0).as_variant())
    .and_then(|value| value.get::<bool>())
    .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn host_present() -> bool {
    true
}

/// Shows the window, which is created hidden. A start at login leaves it
/// hidden while a tray icon can open it.
pub(super) fn reveal(app: &tauri::AppHandle, arguments: impl IntoIterator<Item = String>) {
    if !starts_hidden(arguments) {
        super::tray::show(app);
        return;
    }
    #[cfg(target_os = "macos")]
    let _ = app.set_dock_visibility(false);
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        for _ in 0..TRAY_ATTEMPTS {
            let probe = app.clone();
            let found = tauri::async_runtime::spawn_blocking(move || available(&probe)).await;
            if found.unwrap_or(false) {
                return;
            }
            tokio::time::sleep(TRAY_WAIT).await;
        }
        super::tray::show(&app);
    });
}

pub(super) fn starts_hidden(arguments: impl IntoIterator<Item = String>) -> bool {
    arguments.into_iter().any(|argument| argument == HIDDEN)
}

/// Hides the main window instead of asking to quit, when that is possible.
pub(super) fn hide_on_close<R: Runtime>(app: &tauri::AppHandle<R>) -> bool {
    let enabled = app
        .try_state::<BackgroundState>()
        .is_some_and(|state| !state.opted_out.load(Ordering::Relaxed));
    if !enabled || !available(app) {
        return false;
    }
    let Some(window) = app.get_webview_window("main") else {
        return false;
    };
    let hidden = window.hide().is_ok();
    if hidden {
        super::host_edit::window_hidden();
    }
    #[cfg(target_os = "macos")]
    if hidden {
        let _ = app.set_dock_visibility(false);
    }
    hidden
}

/// `None` when no tray can bring the window back, so the setting is not offered.
/// Async, so the D-Bus probe does not run on the main thread.
#[tauri::command]
pub(super) async fn close_to_tray(app: tauri::AppHandle) -> Result<Option<bool>, String> {
    let opted_out = app
        .state::<BackgroundState>()
        .opted_out
        .load(Ordering::Relaxed);
    Ok(available(&app).then_some(!opted_out))
}

#[tauri::command]
pub(super) fn set_close_to_tray(
    enabled: bool,
    state: State<'_, BackgroundState>,
) -> Result<(), String> {
    let path = state.path.get().ok_or("The setting could not be saved.")?;
    write(path, enabled).map_err(|_| "The setting could not be saved.")?;
    state.opted_out.store(!enabled, Ordering::Relaxed);
    Ok(())
}

#[tauri::command]
pub(super) async fn open_at_login(app: tauri::AppHandle) -> Result<bool, String> {
    use tauri_plugin_autostart::ManagerExt;
    app.autolaunch()
        .is_enabled()
        .map_err(|_| "The login setting could not be read.".into())
}

#[tauri::command]
pub(super) async fn set_open_at_login(enabled: bool, app: tauri::AppHandle) -> Result<(), String> {
    use tauri_plugin_autostart::ManagerExt;
    let login = app.autolaunch();
    if enabled {
        login.enable()
    } else {
        login.disable()
    }
    .map_err(|_| "The login setting could not be changed.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_login_argument_starts_hidden() {
        let arguments = |list: &[&str]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert!(starts_hidden(arguments(&["mastervpn-desktop", HIDDEN])));
        assert!(!starts_hidden(arguments(&["mastervpn-desktop"])));
        assert!(!starts_hidden(arguments(&[
            "mastervpn-desktop",
            "--hidden=1"
        ])));
    }

    #[test]
    fn only_an_explicit_opt_out_disables_hiding() {
        let directory = std::env::temp_dir().join(format!("mastervpn-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let state = BackgroundState::default();
        load(&state, &directory);
        assert!(!state.opted_out.load(Ordering::Relaxed));

        write(&directory.join(FILE), false).unwrap();
        let state = BackgroundState::default();
        load(&state, &directory);
        assert!(state.opted_out.load(Ordering::Relaxed));

        std::fs::write(directory.join(FILE), "not json").unwrap();
        let state = BackgroundState::default();
        load(&state, &directory);
        assert!(!state.opted_out.load(Ordering::Relaxed));

        write(&directory.join(FILE), true).unwrap();
        assert_eq!(read(&directory.join(FILE)), Some(true));
        assert!(!directory.join("desktop-settings.json.tmp").exists());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn close_asks_to_quit_without_a_registered_tray() {
        let app = tauri::test::mock_builder()
            .manage(BackgroundState::default())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        assert!(!hide_on_close(app.handle()));
    }
}

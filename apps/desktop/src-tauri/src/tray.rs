//! Native menus hold metadata and one-use intents; the main window owns commands.
mod model;
mod notice;

use mastervpn_core::model::{
    AutoConnectNotice, CheckState, ReadinessCheck, RuntimeStatus, TrayAction,
};
use model::{Layout, Model};
use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tauri::{
    Emitter, Manager,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::TrayIconBuilder,
};

#[derive(Default)]
pub(super) struct TrayState {
    ready: AtomicBool,
    model: Mutex<Model>,
    menu: Mutex<Option<Menu<tauri::Wry>>>,
    notice: Mutex<notice::BlockingNotice>,
}

pub(super) fn show<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    #[cfg(target_os = "macos")]
    let _ = app.set_dock_visibility(true);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

pub(super) fn registered<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> bool {
    app.try_state::<TrayState>()
        .is_some_and(|state| state.ready.load(Ordering::Relaxed))
}

#[cfg(target_os = "linux")]
fn supported() -> bool {
    // Probe the same system libraries the upstream backend loads. That backend
    // panics if neither is present; a missing optional tray must not abort startup.
    ["libayatana-appindicator3.so.1", "libappindicator3.so.1"]
        .iter()
        .any(|name| {
            // SAFETY: these are the desktop backend's fixed, trusted system sonames.
            unsafe { libloading::Library::new(name).is_ok() }
        })
}

#[cfg(not(target_os = "linux"))]
fn supported() -> bool {
    true
}

fn render(app: &tauri::AppHandle, menu: &Menu<tauri::Wry>, layout: &Layout) -> tauri::Result<()> {
    // Retain the menu object on Linux; replace its contents only.
    while menu.remove_at(0)?.is_some() {}
    menu.append(&MenuItem::with_id(
        app,
        "mastervpn-open",
        "Open MasterVPN",
        true,
        None::<&str>,
    )?)?;
    menu.append(&MenuItem::with_id(
        app,
        "mastervpn-state",
        layout.connection,
        false,
        None::<&str>,
    )?)?;
    if let Some(protection) = layout.protection {
        menu.append(&MenuItem::with_id(
            app,
            "mastervpn-protection",
            protection,
            false,
            None::<&str>,
        )?)?;
    }
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    for entry in &layout.entries {
        menu.append(&MenuItem::with_id(
            app,
            &entry.id,
            &entry.label,
            entry.action.is_some(),
            None::<&str>,
        )?)?;
    }
    menu.append(&MenuItem::with_id(
        app,
        "mastervpn-open-profiles",
        "Open MasterVPN for more profiles…",
        true,
        None::<&str>,
    )?)?;
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    menu.append(&MenuItem::with_id(
        app,
        "mastervpn-quit",
        "Quit MasterVPN…",
        true,
        None::<&str>,
    )?)?;
    Ok(())
}

pub(super) fn install(app: &tauri::AppHandle) -> tauri::Result<()> {
    if !supported() {
        return Ok(());
    }
    // The menu bar expects a monochrome template image that follows its appearance.
    #[cfg(target_os = "macos")]
    let icon = Some(tauri::include_image!("icons/tray-template.png"));
    #[cfg(not(target_os = "macos"))]
    let icon = app.default_window_icon().cloned();
    let Some(icon) = icon else {
        return Ok(());
    };
    let menu = Menu::new(app)?;
    let initial = Model::default().layout(None, None);
    render(app, &menu, &initial)?;
    let builder = TrayIconBuilder::with_id("mastervpn-tray")
        .icon(icon)
        .icon_as_template(cfg!(target_os = "macos"))
        .tooltip("MasterVPN")
        .menu(&menu);
    // Windows: a left click opens the window and a right click the menu. Linux
    // reports no icon clicks, and the macOS menu bar opens menus on any click.
    #[cfg(target_os = "windows")]
    let builder = builder
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let tauri::tray::TrayIconEvent::Click {
                button: tauri::tray::MouseButton::Left,
                button_state: tauri::tray::MouseButtonState::Up,
                ..
            } = event
            {
                show(tray.app_handle());
            }
        });
    builder
        .on_menu_event(|app, event| match event.id().as_ref() {
            "mastervpn-open" | "mastervpn-open-profiles" => show(app),
            "mastervpn-quit" => {
                let _ = super::quit::request(app);
            }
            id if id.starts_with("mastervpn-") => {
                show(app);
                if app
                    .state::<TrayState>()
                    .model
                    .lock()
                    .is_ok_and(|mut model| model.select(id, Instant::now()))
                {
                    let _ = app.emit_to(
                        tauri::EventTarget::webview_window("main"),
                        "desktop-tray-action",
                        (),
                    );
                }
            }
            _ => {}
        })
        .build(app)?;
    let state = app.state::<TrayState>();
    if let Ok(mut installed) = state.menu.lock() {
        *installed = Some(menu);
    }
    state.ready.store(true, Ordering::Relaxed);
    Ok(())
}

/// Shows a newly read status. Fails once the app is shutting down.
pub(super) async fn update(
    app: &tauri::AppHandle,
    status: RuntimeStatus,
    observed: Instant,
) -> tauri::Result<()> {
    let state = app.state::<TrayState>();
    let Some(menu) = state.menu.lock().ok().and_then(|menu| menu.clone()) else {
        return Ok(());
    };
    if state
        .notice
        .lock()
        .is_ok_and(|mut notice| notice.observe(&status))
    {
        notify(app, notice::SESSION_ENDED);
    }
    let profiles = app.state::<super::SharedState>().inner().clone();
    let records = tauri::async_runtime::spawn_blocking(move || {
        profiles
            .try_lock()
            .ok()
            .and_then(|state| state.profiles.list().ok())
    })
    .await
    .unwrap_or_default();
    let app_for_update = app.clone();
    app.run_on_main_thread(move || {
        let state = app_for_update.state::<TrayState>();
        // All menu callbacks and updates run on the main thread. Do not
        // hold this lock while calling native menu APIs.
        let layout = match state.model.lock() {
            Ok(mut model) => model.layout(Some(&status), records.as_deref()),
            Err(_) => return,
        };
        let changed = state
            .model
            .lock()
            .is_ok_and(|model| model.layout.as_ref() != Some(&layout));
        let rendered = !changed || render(&app_for_update, &menu, &layout).is_ok();
        if let Ok(mut model) = state.model.lock() {
            model.layout = rendered.then_some(layout);
            model.updated = rendered.then_some(observed);
        }
    })
}

/// The window, when in front, already shows the state.
fn notify(app: &tauri::AppHandle, (title, body): notice::Text) {
    use tauri_plugin_notification::NotificationExt;
    let in_front = app.get_webview_window("main").is_some_and(|window| {
        window.is_visible().unwrap_or(false) && window.is_focused().unwrap_or(false)
    });
    if !in_front {
        let _ = app.notification().builder().title(title).body(body).show();
    }
}

/// The window calls this once for each thing auto-connect has to tell. Takes
/// no text from the window. Async, so D-Bus does not hold the main thread.
#[tauri::command]
pub(super) async fn notify_auto_connect(app: tauri::AppHandle, notice: AutoConnectNotice) {
    notify(&app, notice::auto_connect(notice));
}

pub(super) fn readiness(app: &tauri::AppHandle) -> Option<ReadinessCheck> {
    let ready = app.state::<TrayState>().ready.load(Ordering::Relaxed);
    Some(mastervpn_core::readiness::check(
        "desktop-tray",
        "Desktop tray",
        if ready {
            CheckState::Detected
        } else {
            CheckState::Unverified
        },
        if ready {
            "Tray icon registered. Visibility depends on your desktop's tray support; ordinary window controls remain available."
        } else {
            "The tray could not be registered. Use the main window for connection controls and Settings to quit."
        },
    ))
}

#[tauri::command]
pub(super) fn take_tray_action(
    state: tauri::State<'_, TrayState>,
) -> Result<Option<TrayAction>, String> {
    Ok(state
        .model
        .lock()
        .map_err(|_| "The tray action is unavailable. Use the main window.")?
        .take(Instant::now()))
}

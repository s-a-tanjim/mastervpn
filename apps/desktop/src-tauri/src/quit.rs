//! Closing the desktop never sends a network command to the controller.
use std::sync::{Mutex, MutexGuard, TryLockError};
use tauri::{Emitter, Manager, Runtime, State};
use uuid::Uuid;

const EVENT: &str = "desktop-quit-requested";

#[derive(Default)]
pub(super) struct QuitState(Mutex<Confirmation>);

#[derive(Default)]
struct Confirmation {
    pending: Option<String>,
    confirmed: bool,
}

impl Confirmation {
    fn request(&mut self) -> Option<String> {
        if self.confirmed {
            return None;
        }
        Some(
            self.pending
                .get_or_insert_with(|| Uuid::new_v4().to_string())
                .clone(),
        )
    }

    fn respond(&mut self, token: &str, confirm: bool) -> Result<(), String> {
        if !confirm && self.pending.is_none() && !self.confirmed {
            return Ok(());
        }
        if self.pending.as_deref() != Some(token) || self.confirmed {
            return Err("The quit request changed. Close the window again to review it.".into());
        }
        self.pending = None;
        self.confirmed = confirm;
        Ok(())
    }
}

pub(super) fn request<R: Runtime>(app: &tauri::AppHandle<R>) -> Result<Option<String>, String> {
    let token = app
        .state::<QuitState>()
        .0
        .lock()
        .map_err(|_| "The quit request is unavailable.")?
        .request();
    if let Some(token) = &token {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.show();
            let _ = window.set_focus();
        }
        // Retained state also covers a close before the WebView subscribes.
        let _ = app.emit_to(tauri::EventTarget::webview_window("main"), EVENT, token);
    }
    Ok(token)
}

pub(super) fn handle<R: Runtime>(app: &tauri::AppHandle<R>, event: tauri::RunEvent) {
    let confirmed = app
        .state::<QuitState>()
        .0
        .lock()
        .is_ok_and(|state| state.confirmed);
    if confirmed {
        return;
    }
    match event {
        tauri::RunEvent::WindowEvent {
            label,
            event: tauri::WindowEvent::CloseRequested { api, .. },
            ..
        } if label == "main" => {
            api.prevent_close();
            let _ = request(app);
        }
        tauri::RunEvent::ExitRequested { api, .. } => {
            api.prevent_exit();
            let _ = request(app);
        }
        _ => {}
    }
}

#[tauri::command]
pub(super) fn request_desktop_quit(app: tauri::AppHandle) -> Result<Option<String>, String> {
    request(&app)
}

#[tauri::command]
pub(super) fn pending_desktop_quit(state: State<'_, QuitState>) -> Result<Option<String>, String> {
    Ok(state
        .0
        .lock()
        .map_err(|_| "The quit request is unavailable.")?
        .pending
        .clone())
}

#[tauri::command]
pub(super) fn cancel_desktop_quit(
    token: String,
    state: State<'_, QuitState>,
) -> Result<(), String> {
    state
        .0
        .lock()
        .map_err(|_| "The quit request is unavailable.")?
        .respond(&token, false)
}

#[tauri::command]
pub(super) fn confirm_desktop_quit(
    token: String,
    app: tauri::AppHandle,
    state: State<'_, QuitState>,
    profiles: State<'_, super::SharedState>,
    exports: State<'_, super::diagnostics::ExportState>,
) -> Result<(), String> {
    authorize(&token, &state, &profiles, &exports)?;
    app.exit(0);
    Ok(())
}

fn authorize(
    token: &str,
    state: &QuitState,
    profiles: &super::SharedState,
    exports: &super::diagnostics::ExportState,
) -> Result<(), String> {
    // Do not terminate a profile/keychain transaction or an in-flight export.
    let _profiles = idle(profiles).map_err(
        |_| "A profile operation is still running. Wait for it to finish, then try quitting again.",
    )?;
    let _exports = idle(exports).map_err(
        |_| "A support export is still running. Wait for it to finish, then try quitting again.",
    )?;
    state
        .0
        .lock()
        .map_err(|_| "The quit request is unavailable.")?
        .respond(token, true)
}

fn idle<T>(state: &Mutex<T>) -> Result<MutexGuard<'_, T>, ()> {
    match state.try_lock() {
        Ok(guard) => Ok(guard),
        // A poisoned but unlocked store must still allow the requested restart.
        // Nothing in its possibly damaged contents is read or changed here.
        Err(TryLockError::Poisoned(error)) => Ok(error.into_inner()),
        Err(TryLockError::WouldBlock) => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_close_requires_one_current_confirmation_and_stay_invalidates_it() {
        let mut state = Confirmation::default();
        assert!(state.respond("unsolicited", true).is_err());
        let first = state.request().unwrap();
        assert_eq!(state.request().as_deref(), Some(first.as_str()));
        assert!(state.respond("foreign", true).is_err());
        assert!(!state.confirmed);
        state.respond(&first, false).unwrap();
        state.respond(&first, false).unwrap(); // Lost cancellation acknowledgement.
        assert!(state.pending.is_none());
        let next = state.request().unwrap();
        assert_ne!(first, next);
        assert!(state.respond(&first, true).is_err());
        assert_eq!(state.pending.as_deref(), Some(next.as_str()));
        state.respond(&next, true).unwrap();
        assert!(state.confirmed);
        assert!(state.pending.is_none());
        assert!(state.request().is_none());
        assert!(state.respond(&next, true).is_err());
    }

    #[test]
    fn pending_request_survives_without_a_frontend_listener() {
        let app = tauri::test::mock_builder()
            .manage(QuitState::default())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let token = request(app.handle()).unwrap().unwrap();
        assert_eq!(
            pending_desktop_quit(app.state()).unwrap(),
            Some(token.clone())
        );
        cancel_desktop_quit(token, app.state()).unwrap();
        assert_eq!(pending_desktop_quit(app.state()).unwrap(), None);
    }

    #[test]
    fn quit_requires_idle_storage_without_trapping_a_poisoned_store() {
        let profiles = std::sync::Arc::new(Mutex::new(super::super::DesktopState {
            profiles: super::super::store::ProfileStore::new(
                rusqlite::Connection::open_in_memory().unwrap(),
                super::super::store::SystemKeychain,
            )
            .unwrap(),
            pending: None,
        }));
        let exports = super::super::diagnostics::ExportState::default();
        let state = QuitState::default();
        let token = state.0.lock().unwrap().request().unwrap();
        let operation = profiles.lock().unwrap();
        assert!(
            authorize(&token, &state, &profiles, &exports)
                .unwrap_err()
                .contains("profile operation")
        );
        drop(operation);
        let export = exports.lock().unwrap();
        assert!(
            authorize(&token, &state, &profiles, &exports)
                .unwrap_err()
                .contains("support export")
        );
        drop(export);
        assert!(!state.0.lock().unwrap().confirmed);
        assert!(authorize("stale", &state, &profiles, &exports).is_err());
        authorize(&token, &state, &profiles, &exports).unwrap();
        assert!(state.0.lock().unwrap().confirmed);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _profile = profiles.lock().unwrap();
            let _export = exports.lock().unwrap();
            panic!("synthetic interrupted storage operation");
        }));
        assert!(panic.is_err());
        let state = QuitState::default();
        let token = state.0.lock().unwrap().request().unwrap();
        authorize(&token, &state, &profiles, &exports).unwrap();
        assert!(state.0.lock().unwrap().confirmed);
    }
}

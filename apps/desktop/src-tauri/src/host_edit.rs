//! Edits of this computer's own connections, which the controller checks,
//! applies and reverts (docs/host-network.md). This side asks for an
//! administrator's password and passes requests on.
use mastervpn_core::host_edit::{HostConnectionChange, HostEditPreview, HostEditState};
use mastervpn_ipc::{
    HostNetworkRequest,
    client::{self, ClientError},
};
use std::sync::{
    Mutex, PoisonError,
    atomic::{AtomicBool, Ordering},
};
use tauri::Manager;

/// The password entry the last unlock rests on, for polkit to forget.
static AUTHORIZATION: Mutex<Option<String>> = Mutex::new(None);

/// Whether this process may hold an unlock.
static UNLOCKED: AtomicBool = AtomicBool::new(false);

fn authorization() -> std::sync::MutexGuard<'static, Option<String>> {
    AUTHORIZATION.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `None` for "editing is locked", which is not a failure.
fn unless_locked<T>(result: Result<T, ClientError>) -> Result<Option<T>, String> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(ClientError::Locked) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

async fn send(request: HostNetworkRequest) -> Result<Option<HostEditState>, String> {
    unless_locked(client::host_network(request).await)
}

/// Asks for an administrator's password. `None` when that is dismissed.
#[tauri::command]
pub(super) async fn unlock_host_network(
    app: tauri::AppHandle,
) -> Result<Option<HostEditState>, String> {
    // The controller takes one password entry once.
    forget().await;
    let answer = tauri::async_runtime::spawn_blocking(password::ask)
        .await
        .map_err(|error| error.to_string())??;
    let Some(entry) = answer else {
        return Ok(None);
    };
    *authorization() = entry;
    UNLOCKED.store(true, Ordering::SeqCst);
    let state = send(HostNetworkRequest::Unlock {}).await?;
    let hidden = app
        .get_webview_window("main")
        .is_none_or(|window| !window.is_visible().unwrap_or(true));
    if hidden {
        lock().await?;
        return Ok(None);
    }
    Ok(state)
}

async fn forget() {
    let entry = authorization().take();
    if let Some(entry) = entry {
        let _ = tauri::async_runtime::spawn_blocking(move || password::forget(&entry)).await;
    }
}

async fn lock() -> Result<(), String> {
    UNLOCKED.store(false, Ordering::SeqCst);
    let locked = send(HostNetworkRequest::Lock {}).await;
    forget().await;
    locked.map(drop)
}

/// The window was hidden: nobody sees what an unlock would allow.
pub(super) fn window_hidden() {
    if UNLOCKED.load(Ordering::SeqCst) {
        tauri::async_runtime::spawn(lock());
    }
}

#[tauri::command]
pub(super) async fn lock_host_network() -> Result<(), String> {
    lock().await
}

#[tauri::command]
pub(super) async fn host_network_state() -> Result<Option<HostEditState>, String> {
    send(HostNetworkRequest::State {}).await
}

#[tauri::command]
pub(super) async fn preview_host_network(
    connections: Vec<HostConnectionChange>,
) -> Result<Option<HostEditPreview>, String> {
    unless_locked(client::preview_host_network(connections).await)
}

#[tauri::command]
pub(super) async fn apply_host_network(review: String) -> Result<Option<HostEditState>, String> {
    send(HostNetworkRequest::Apply { review }).await
}

#[tauri::command]
pub(super) async fn keep_host_network(change: String) -> Result<Option<HostEditState>, String> {
    send(HostNetworkRequest::Keep { change }).await
}

#[tauri::command]
pub(super) async fn revert_host_network(change: String) -> Result<Option<HostEditState>, String> {
    send(HostNetworkRequest::Revert { change }).await
}

#[tauri::command]
pub(super) async fn restore_host_network() -> Result<Option<HostEditState>, String> {
    send(HostNetworkRequest::RestoreOriginal {}).await
}

/// polkit's dialog. Its answer only decides what is asked next: the
/// controller asks polkit itself.
#[cfg(target_os = "linux")]
mod password {
    use crate::system_bus;
    use gio::{glib::Variant, prelude::*};
    use std::collections::HashMap;

    /// As in packaging/linux/app.mastervpn.network-control.policy.
    const ACTION: &str = "app.mastervpn.host-network";
    const SERVICE: &str = "org.freedesktop.PolicyKit1";
    const PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
    const INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";
    const ALLOW_INTERACTION: u32 = 1;
    /// Someone types a password.
    const PATIENCE_MILLIS: i32 = 5 * 60 * 1000;
    const UNAVAILABLE: &str = "The password could not be asked for.";

    /// The password entry polkit's yes rests on, if it rests on one; `None`
    /// when the dialog was dismissed.
    pub(super) fn ask() -> Result<Option<Option<String>>, String> {
        let started = std::fs::read_to_string("/proc/self/stat")
            .ok()
            .and_then(|stat| start_time(&stat))
            .ok_or(UNAVAILABLE)?;
        // SAFETY: geteuid has no arguments or pointer access.
        let uid = unsafe { libc::geteuid() };
        let subject = HashMap::from([
            ("pid", std::process::id().to_variant()),
            ("start-time", started.to_variant()),
            ("uid", (uid as i32).to_variant()),
        ]);
        let request = (
            ("unix-process", subject),
            ACTION,
            HashMap::<String, String>::new(),
            ALLOW_INTERACTION,
            "",
        );
        let reply = system_bus::connect()
            .ok_or(UNAVAILABLE)?
            .call_sync(
                Some(SERVICE),
                PATH,
                INTERFACE,
                "CheckAuthorization",
                Some(&request.to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                PATIENCE_MILLIS,
                gio::Cancellable::NONE,
            )
            .map_err(|_| UNAVAILABLE)?;
        answer(&reply)
    }

    fn answer(reply: &Variant) -> Result<Option<Option<String>>, String> {
        let ((allowed, _, mut details),): ((bool, bool, HashMap<String, String>),) =
            reply.get().ok_or(UNAVAILABLE)?;
        if allowed {
            Ok(Some(details.remove("polkit.temporary_authorization_id")))
        } else if details.contains_key("polkit.dismissed") {
            Ok(None)
        } else {
            Err("Only an administrator at this computer can edit its connections.".into())
        }
    }

    pub(super) fn forget(entry: &str) {
        if let Some(bus) = system_bus::connect() {
            let _ = system_bus::call(
                &bus,
                SERVICE,
                PATH,
                INTERFACE,
                "RevokeTemporaryAuthorizationById",
                &(entry,).to_variant(),
            );
        }
    }

    /// Field 22 of /proc/self/stat; the name before it may contain spaces.
    fn start_time(stat: &str) -> Option<u64> {
        let rest = &stat[stat.rfind(')')? + 1..];
        rest.split_whitespace().nth(19)?.parse().ok()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn reply(allowed: bool, details: &[(&str, &str)]) -> Variant {
            let details: HashMap<String, String> = details
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect();
            ((allowed, false, details),).to_variant()
        }

        #[test]
        fn tells_a_password_from_a_dismissed_dialog_and_a_refusal() {
            let entry = ("polkit.temporary_authorization_id", "tmpauthz7");
            assert_eq!(
                answer(&reply(true, &[entry])),
                Ok(Some(Some("tmpauthz7".into())))
            );
            assert_eq!(answer(&reply(true, &[])), Ok(Some(None)));
            assert_eq!(
                answer(&reply(false, &[("polkit.dismissed", "true")])),
                Ok(None)
            );
            assert!(answer(&reply(false, &[])).is_err());
            assert!(answer(&().to_variant()).is_err());
        }

        #[test]
        fn reads_this_process_start_time() {
            let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
            assert!(start_time(&stat).is_some());
            assert_eq!(start_time("42 (cut) S 1"), None);
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod password {
    pub(super) fn ask() -> Result<Option<Option<String>>, String> {
        Err("This computer's connections can only be edited on Linux.".into())
    }

    pub(super) fn forget(_: &str) {}
}

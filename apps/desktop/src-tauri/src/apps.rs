//! The user's installed apps, and on Linux starting one in the systemd slice
//! whose apps a session sets apart (docs/routing-map.md). Everything there runs
//! as the user, in the user's own systemd manager; the controller finds the
//! slice by itself and learns no app. Android needs no start: it goes by the
//! packages that Connect names.
#[cfg(target_os = "android")]
mod android;
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod entry;
#[cfg(target_os = "linux")]
mod linux;

use pyxis_core::app_rules::{AppMode, InstalledApp};
#[cfg(target_os = "linux")]
use pyxis_ipc::Command;

/// More apps than one map sets apart.
const MAX_APPS: usize = 64;
const MAX_ID: usize = 255;

fn check(ids: &[String]) -> Result<(), String> {
    let fits = |id: &String| {
        !id.is_empty() && id.len() <= MAX_ID && !id.contains(['/', '\0']) && !id.starts_with('.')
    };
    if ids.len() <= MAX_APPS && ids.iter().all(fits) {
        Ok(())
    } else {
        Err("Choose at most 64 installed apps.".into())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn work<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|_| "The app could not be started.".to_string())?
}

#[cfg(not(target_os = "linux"))]
const UNSUPPORTED: &str = "Apps cannot have their own exit on this system.";

/// The apps a map can name, by name.
#[tauri::command]
pub(super) async fn list_apps() -> Result<Vec<InstalledApp>, String> {
    #[cfg(target_os = "linux")]
    return work(|| Ok(linux::installed())).await;
    #[cfg(target_os = "android")]
    return work(android::installed).await;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    Ok(Vec::new())
}

/// An app's icon as a data URL.
#[tauri::command]
pub(super) async fn app_icon(id: String) -> Result<Option<String>, String> {
    check(std::slice::from_ref(&id))?;
    #[cfg(target_os = "linux")]
    return work(move || Ok(linux::icon(&id))).await;
    #[cfg(target_os = "android")]
    return work(move || android::icon(&id)).await;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    Ok(None)
}

/// Those of `ids` that run outside `mode`'s slice, and so as any other app.
#[tauri::command]
pub(super) async fn apps_outside(ids: Vec<String>, mode: AppMode) -> Result<Vec<String>, String> {
    check(&ids)?;
    #[cfg(target_os = "linux")]
    return work(move || linux::outside(&ids, mode)).await;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mode;
        Ok(Vec::new())
    }
}

/// The Flatpak and Snap apps among `ids`, and only those, start in `mode`'s
/// slice from now on, whoever starts them.
#[tauri::command]
pub(super) async fn place_apps(ids: Vec<String>, mode: AppMode) -> Result<(), String> {
    check(&ids)?;
    #[cfg(target_os = "linux")]
    return work(move || linux::place(&ids, mode)).await;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mode;
        Ok(())
    }
}

/// Before a connection that sets apps apart: their slice exists. Android has
/// none, and tells its apps apart itself.
pub(super) async fn prepare(mode: Option<AppMode>) -> Result<(), String> {
    let Some(mode) = mode else { return Ok(()) };
    #[cfg(target_os = "linux")]
    return work(move || linux::start_slice(mode)).await;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mode;
        if cfg!(target_os = "android") {
            Ok(())
        } else {
            Err(UNSUPPORTED.into())
        }
    }
}

/// The slice exists, and the controller marks what starts in it if a session
/// sets apps apart.
#[tauri::command]
pub(super) async fn hold_apps(mode: AppMode) -> Result<(), String> {
    prepare(Some(mode)).await?;
    #[cfg(target_os = "linux")]
    pyxis_ipc::client::request(Command::EnsureAppRules {})
        .await
        .map_err(|error| error.to_string())?;
    Ok(())
}

/// Starts an app in `mode`'s slice, never before the controller has it.
#[tauri::command]
pub(super) async fn open_app(id: String, mode: AppMode) -> Result<(), String> {
    check(std::slice::from_ref(&id))?;
    hold_apps(mode).await?;
    #[cfg(target_os = "linux")]
    return work(move || linux::open(&id, mode)).await;
    #[cfg(not(target_os = "linux"))]
    Err(UNSUPPORTED.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_names_never_paths() {
        let id = |text: &str| vec![text.to_string()];
        assert!(check(&id("org.example.App")).is_ok());
        for bad in ["", "../app", "/usr/bin/app", ".hidden", "a\0b"] {
            assert!(check(&id(bad)).is_err(), "{bad:?}");
        }
        assert!(check(&id(&"a".repeat(MAX_ID + 1))).is_err());
        assert!(check(&vec!["app".to_string(); MAX_APPS + 1]).is_err());
    }
}

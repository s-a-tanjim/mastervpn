//! Opens the project's GitHub pages in the default browser. The window names a
//! page, never a URL, so it cannot open anything else. The one other page is a
//! VPN server's sign-in, checked by `network::web_sign_in`.
use serde::Deserialize;

const REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum ProjectPage {
    Repository,
    NewIssue,
}

fn url(page: ProjectPage) -> String {
    match page {
        ProjectPage::Repository => REPOSITORY.to_string(),
        ProjectPage::NewIssue => format!("{REPOSITORY}/issues/new"),
    }
}

#[tauri::command]
pub(super) fn open_project_page(page: ProjectPage) -> Result<(), String> {
    open(&url(page)).map_err(|_| "The browser could not be opened.".to_string())
}

#[cfg(target_os = "linux")]
pub(super) fn open(url: &str) -> Result<(), ()> {
    gio::AppInfo::launch_default_for_uri(url, None::<&gio::AppLaunchContext>).map_err(|_| ())
}

#[cfg(target_os = "macos")]
pub(super) fn open(url: &str) -> Result<(), ()> {
    std::process::Command::new("/usr/bin/open")
        .arg(url)
        .spawn()
        .map(drop)
        .map_err(|_| ())
}

#[cfg(target_os = "windows")]
pub(super) fn open(url: &str) -> Result<(), ()> {
    use std::{ffi::OsStr, os::windows::ffi::OsStrExt};
    use windows_sys::{
        Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
        w,
    };
    let wide: Vec<u16> = OsStr::new(url).encode_wide().chain(Some(0)).collect();
    // SAFETY: both strings are NUL-terminated and outlive the call.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            w!("open"),
            wide.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    // Values above 32 mean success.
    if result as usize > 32 {
        Ok(())
    } else {
        Err(())
    }
}

#[cfg(target_os = "android")]
pub(super) fn open(url: &str) -> Result<(), ()> {
    mastervpn_mobile::android::open_in_browser(url).map_err(|_| ())
}

/// Returns before iOS has opened it: iOS does that on the main thread, which
/// can be the caller's.
#[cfg(target_os = "ios")]
pub(super) fn open(url: &str) -> Result<(), ()> {
    if !url.starts_with("https://") {
        return Err(());
    }
    let url = url.to_owned();
    tauri::async_runtime::spawn(async move {
        // The address can be a sign-in page: not logged.
        if tauri_plugin_mastervpn::open_url(&url).await.is_err() {
            eprintln!("The browser could not be opened.");
        }
    });
    Ok(())
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "windows",
    target_os = "android",
    target_os = "ios"
)))]
pub(super) fn open(_url: &str) -> Result<(), ()> {
    Err(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_stay_on_the_project_repository() {
        assert_eq!(
            url(ProjectPage::Repository),
            "https://github.com/s-a-tanjim/mastervpn"
        );
        assert_eq!(
            url(ProjectPage::NewIssue),
            "https://github.com/s-a-tanjim/mastervpn/issues/new"
        );
    }

    #[test]
    fn only_named_pages_are_accepted() {
        let page: ProjectPage = serde_json::from_str("\"newIssue\"").unwrap();
        assert_eq!(page, ProjectPage::NewIssue);
        assert!(serde_json::from_str::<ProjectPage>("\"https://example.com\"").is_err());
    }
}

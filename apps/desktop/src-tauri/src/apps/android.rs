//! The apps in Android's launcher.
use mastervpn_core::app_rules::{AppKind, InstalledApp, is_package_name};
use mastervpn_mobile::android::{LauncherApp, launcher_apps};

/// As the routing map keeps it (`readApps` in routing-plan.ts).
const MAX_NAME: usize = 255;

/// By name.
pub(super) fn installed() -> Result<Vec<InstalledApp>, String> {
    let found = launcher_apps().map_err(|_| "The apps could not be read.".to_string())?;
    let mut apps: Vec<_> = found
        .into_iter()
        .filter(|app| is_package_name(&app.id))
        .map(|LauncherApp { id, name }| InstalledApp {
            name: crate::text::printable(&name, MAX_NAME),
            id,
            kind: AppKind::Native,
            refusal: None,
        })
        .collect();
    apps.sort_by_cached_key(|app| (app.name.to_lowercase(), app.id.clone()));
    Ok(apps)
}

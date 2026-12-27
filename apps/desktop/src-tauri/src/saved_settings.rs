//! A phone's copy of the window's settings (`saved-settings.ts`). Its webview
//! writes them to disk only after a moment, and loses them if the app is swiped
//! away before.
use crate::SharedState;
use std::collections::BTreeMap;
use tauri::State;

#[derive(Debug, PartialEq, serde::Serialize)]
pub(super) struct SavedSettings {
    /// Rises with every change, so that the window knows the newer of the two.
    pub revision: u32,
    pub values: BTreeMap<String, String>,
}

/// `None` on a desktop, and before the first change.
#[tauri::command]
pub(super) async fn saved_settings(
    state: State<'_, SharedState>,
) -> Result<Option<SavedSettings>, String> {
    #[cfg(mobile)]
    {
        crate::access(state.inner().clone(), |state| {
            state.profiles.saved_settings()
        })
        .await
    }
    #[cfg(desktop)]
    {
        let _ = state;
        Ok(None)
    }
}

/// Replaces the whole copy.
#[tauri::command]
pub(super) async fn save_settings(
    revision: u32,
    values: BTreeMap<String, String>,
    state: State<'_, SharedState>,
) -> Result<(), String> {
    #[cfg(mobile)]
    {
        crate::access(state.inner().clone(), move |state| {
            state
                .profiles
                .save_settings(&SavedSettings { revision, values })
        })
        .await
    }
    #[cfg(desktop)]
    {
        let _ = (revision, values, state);
        Err("This system keeps no copy of the settings.".into())
    }
}

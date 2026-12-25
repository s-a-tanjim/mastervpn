//! Connections that a phone's system starts: Android's "Always-on VPN" and iOS's
//! "Connect On Demand". Neither has a window, so the window leaves what they
//! connect with. A desktop's window connects by itself.
use crate::SharedState;
use mastervpn_core::connection::model::FailureCode;
use tauri::State;

/// Why the system does not connect the chosen profile, besides what the
/// settings show.
#[derive(serde::Serialize)]
pub(super) struct SystemStart {
    /// The server refused its sign-in. It is not asked again until the user
    /// connects, or changes the profile or the choice.
    refused: Option<FailureCode>,
    /// iOS: "Connect On Demand" is off. The user disconnected, turned it off in
    /// the settings or refused the VPN.
    paused: bool,
}

/// `None` where the system starts nothing.
#[tauri::command]
pub(super) async fn system_start(
    state: State<'_, SharedState>,
) -> Result<Option<SystemStart>, String> {
    #[cfg(mobile)]
    {
        Ok(Some(SystemStart {
            refused: crate::network::automatic::refused(&state).await?,
            #[cfg(target_os = "ios")]
            paused: crate::phone::is_on_demand_paused(&state).await?,
            #[cfg(not(target_os = "ios"))]
            paused: false,
        }))
    }
    #[cfg(desktop)]
    {
        let _ = state;
        Ok(None)
    }
}

/// Leaves the request that the window would send for the chosen profile, without
/// its sign-in; `null` if its routing has none.
#[tauri::command]
pub(super) async fn prepare_system_start(
    profile_id: String,
    input: Option<serde_json::Value>,
    state: State<'_, SharedState>,
) -> Result<(), String> {
    #[cfg(mobile)]
    {
        crate::access(state.inner().clone(), move |state| {
            let input = input.map(|input| input.to_string());
            crate::network::automatic::store_input(
                &mut state.profiles,
                &profile_id,
                input.as_deref(),
            )
        })
        .await?;
        crate::phone::system_start_changed(&state).await;
        Ok(())
    }
    #[cfg(desktop)]
    {
        let _ = (profile_id, input, state);
        Err("This system starts no VPN by itself.".into())
    }
}

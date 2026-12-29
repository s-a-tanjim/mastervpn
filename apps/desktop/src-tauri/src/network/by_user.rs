//! The user's own Connect. The commands of every protocol go through here, so
//! that none forgets what a phone's system has to know of it.
use super::{
    ControllerClient, SharedState, SystemController, connect_with_input, openvpn, remote_access,
};
use mastervpn_core::{
    app_rules::AppMode,
    model::{OpenVpnConnectInput, RemoteAccessConnectInput, RuntimeStatus, WireGuardConnectInput},
};

/// What the user reviewed for a profile. WireGuard also connects without.
pub(crate) enum Review {
    WireGuard(Option<Box<WireGuardConnectInput>>),
    OpenVpn(Box<OpenVpnConnectInput>),
    RemoteAccess(Box<RemoteAccessConnectInput>),
}

impl Review {
    fn app_rules(&self) -> Option<AppMode> {
        match self {
            Self::WireGuard(input) => input.as_ref().and_then(|input| input.app_rules),
            Self::OpenVpn(input) => input.app_rules,
            Self::RemoteAccess(input) => input.app_rules,
        }
    }
}

/// The connections that this device's system starts by itself.
trait SystemStart: Sync {
    /// What it would connect with may have changed.
    fn changed(&self) -> impl Future<Output = ()> + Send;
    /// The user wants the VPN again.
    fn resume(&self) -> impl Future<Output = ()> + Send;
}

struct ThisDevice(SharedState);

impl SystemStart for ThisDevice {
    async fn changed(&self) {
        #[cfg(mobile)]
        crate::phone::system_start_changed(&self.0).await;
        #[cfg(not(mobile))]
        let _ = &self.0;
    }
    async fn resume(&self) {
        #[cfg(target_os = "ios")]
        crate::phone::resume_on_demand().await;
    }
}

pub(crate) async fn connect(
    state: SharedState,
    id: String,
    review: Review,
) -> Result<RuntimeStatus, String> {
    crate::apps::prepare(review.app_rules()).await?;
    let device = ThisDevice(state.clone());
    connect_using(state, id, review, &SystemController, &device).await
}

async fn connect_using(
    state: SharedState,
    id: String,
    review: Review,
    client: &impl ControllerClient,
    system: &impl SystemStart,
) -> Result<RuntimeStatus, String> {
    let result = match review {
        Review::WireGuard(input) => {
            connect_with_input(state, id, input.map(|input| *input), client).await
        }
        Review::OpenVpn(input) => openvpn::connect_using(state, id, *input, client).await,
        Review::RemoteAccess(input) => {
            remote_access::connect_using(state, id, *input, client).await
        }
    };
    // It may have saved or forgotten a sign-in either way.
    system.changed().await;
    let status = result?;
    system.resume().await;
    Ok(status)
}

#[cfg(test)]
mod tests;

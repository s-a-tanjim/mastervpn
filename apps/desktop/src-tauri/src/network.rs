use super::{SharedState, access, controller_status};
#[cfg(any(target_os = "android", test))]
use mastervpn_core::model::{ProfileRecord, Protocol};
use mastervpn_core::{
    connection::{ProfileRef, model::ConnectionPhase},
    domain::{DomainPattern, DomainRules},
    model::{DomainRulesInput, RuntimeStatus, WireGuardConnectInput, WireGuardConnectionOptions},
    policy::{RoutePlan, RouteSelection},
};
use mastervpn_ipc::{Command, ControllerStatus, DomainSelection, client::ClientError};
use std::future::Future;
#[cfg(any(target_os = "android", test))]
use std::time::Duration;
use uuid::Uuid;
pub(super) mod authentication;
#[cfg(any(mobile, test))]
pub(super) mod automatic;
pub(super) mod lockdown;
pub(super) mod openvpn;
pub(super) mod remote_access;
pub(super) mod web_sign_in;

pub(super) const ENABLED: bool = cfg!(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
));

const DISABLED: &str = "VPN controls are disabled in this build.";

pub(super) trait ControllerClient: Sync {
    fn request(
        &self,
        command: Command,
    ) -> impl Future<Output = Result<ControllerStatus, ClientError>> + Send;
    fn authentication(
        &self,
        _: String,
    ) -> impl Future<Output = Result<mastervpn_core::model::AuthenticationPrompt, ClientError>> + Send
    {
        async { Err(ClientError::NetworkingUnavailable) }
    }
    /// Lets the browser reach a waiting sign-in, and returns its address.
    fn open_sign_in(
        &self,
        _session: String,
        _host: String,
        _approve: bool,
    ) -> impl Future<Output = Result<zeroize::Zeroizing<String>, ClientError>> + Send {
        async { Err(ClientError::NetworkingUnavailable) }
    }
}

struct SystemController;
impl ControllerClient for SystemController {
    async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
        #[cfg(mobile)]
        if needs_consent(&command) && !tauri_plugin_mastervpn::ask_to_connect().await {
            return Err(ClientError::PermissionDenied);
        }
        #[cfg(mobile)]
        let connects = needs_consent(&command);
        let answer = mastervpn_ipc::client::request(command).await;
        #[cfg(mobile)]
        if connects {
            crate::controller_watch::wake();
            #[cfg(target_os = "android")]
            mastervpn_mobile::android::system_start::wake();
        }
        answer
    }
    async fn authentication(
        &self,
        session: String,
    ) -> Result<mastervpn_core::model::AuthenticationPrompt, ClientError> {
        mastervpn_ipc::client::authentication(session).await
    }
    async fn open_sign_in(
        &self,
        session: String,
        host: String,
        approve: bool,
    ) -> Result<zeroize::Zeroizing<String>, ClientError> {
        mastervpn_ipc::client::open_sign_in(session, host, approve).await
    }
}

/// A phone's system asks its user before an app sets up a VPN. Only the window
/// can show the question, so it comes before the command.
#[cfg(mobile)]
fn needs_consent(command: &Command) -> bool {
    matches!(
        command,
        Command::Connect { .. }
            | Command::ConnectOpenVpn { .. }
            | Command::ConnectRemoteAccess { .. }
    )
}

async fn available(client: &impl ControllerClient) -> Result<ControllerStatus, String> {
    if !ENABLED {
        return Err(DISABLED.into());
    }
    let status = client
        .request(Command::Status {})
        .await
        .map_err(|error| error.to_string())?;
    if !status.tunnel_available {
        return Err(
            "This controller supports diagnostics only. Connection commands are unavailable."
                .into(),
        );
    }
    Ok(status)
}

pub(super) async fn connect(state: SharedState, id: String) -> Result<RuntimeStatus, String> {
    connect_using(state, id, &SystemController).await
}

pub(super) async fn wireguard_options(
    state: SharedState,
    id: String,
    revision: u32,
) -> Result<WireGuardConnectionOptions, String> {
    options_using(state, id, revision, &SystemController).await
}

async fn options_using(
    state: SharedState,
    id: String,
    revision: u32,
    client: &impl ControllerClient,
) -> Result<WireGuardConnectionOptions, String> {
    let status = available(client).await?;
    if status.connection.session.is_some()
        || !status
            .supported_protocols
            .contains(&mastervpn_core::model::Protocol::WireGuard)
    {
        return Err(
            "Use an available WireGuard controller and finish the current session first.".into(),
        );
    }
    let loaded = access(state, move |state| state.profiles.load(&id)).await?;
    if loaded.record.revision != revision {
        return Err("This profile changed. Reopen its connection options.".into());
    }
    let requires_bootstrap_dns = loaded
        .profile
        .wireguard()?
        .wireguard
        .peers()
        .iter()
        .any(|peer| peer.endpoint().socket_addr().is_none());
    Ok(WireGuardConnectionOptions {
        profile: loaded.record,
        requires_bootstrap_dns,
    })
}

pub(super) async fn connect_reviewed(
    state: SharedState,
    id: String,
    input: WireGuardConnectInput,
) -> Result<RuntimeStatus, String> {
    connect_with_input(state, id, Some(input), &SystemController).await
}

async fn connect_using(
    state: SharedState,
    id: String,
    client: &impl ControllerClient,
) -> Result<RuntimeStatus, String> {
    connect_with_input(state, id, None, client).await
}

async fn connect_with_input(
    state: SharedState,
    id: String,
    input: Option<WireGuardConnectInput>,
    client: &impl ControllerClient,
) -> Result<RuntimeStatus, String> {
    let status = available(client).await?;
    if !status
        .supported_protocols
        .contains(&mastervpn_core::model::Protocol::WireGuard)
    {
        return Err("This connection requires a WireGuard controller. The active controller supports another protocol.".into());
    }
    let id = Uuid::parse_str(&id)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or("Select a saved profile before connecting.")?
        .to_string();
    if same_session(&status, &id)? {
        return Ok(controller_status(Ok(status)));
    }
    let loaded = access(state, move |state| state.profiles.load(&id)).await?;
    if input
        .as_ref()
        .is_some_and(|input| input.expected_revision != loaded.record.revision)
    {
        return Err("This profile changed. Reopen its connection options.".into());
    }
    let allow_bootstrap_dns = input
        .as_ref()
        .is_some_and(|input| input.allow_bootstrap_dns);
    let allow_lan = input.as_ref().is_some_and(|input| input.allow_lan);
    let (destinations, domains, dns, other_vpns, app_rules, apps) = input
        .map(|input| {
            (
                input.destinations,
                input.domains,
                input.dns,
                input.other_vpns,
                input.app_rules,
                input.apps,
            )
        })
        .unwrap_or_default();
    if domains.is_some() && destinations.is_none() {
        return Err("Domain rules need the destinations of the same routing map.".into());
    }
    let domains = domain_selection(domains)?;
    let profile =
        ProfileRef::new(&loaded.record.id, loaded.record.revision).map_err(|e| e.to_string())?;
    let loaded = loaded.profile;
    let loaded = loaded.wireguard()?;
    if !allow_bootstrap_dns
        && loaded
            .wireguard
            .peers()
            .iter()
            .any(|peer| peer.endpoint().socket_addr().is_none())
    {
        return Err(
            "Review and allow system DNS lookup before connecting to a hostname endpoint.".into(),
        );
    }
    let selection = RouteSelection::from_request(
        destinations.as_deref(),
        DomainSelection::has_tunnel_names(domains.as_ref()),
    )
    .map_err(|error| error.to_string())?;
    RoutePlan::compile(&loaded.wireguard, selection)
        .and_then(|routes| routes.with_profile_resolvers(&loaded.wireguard))
        .map_err(|error| error.to_string())?;
    let result = client
        .request(Command::Connect {
            profile_id: profile.id(),
            profile_revision: profile.revision(),
            source: loaded.source.clone(),
            allow_bootstrap_dns,
            destinations,
            allow_lan,
            other_vpns,
            app_rules,
            apps,
            domains,
            dns,
        })
        .await
        .map_err(|error| error.to_string())?;
    Ok(controller_status(Ok(result)))
}

/// Normalized rules for the controller, which validates them again.
fn domain_selection(input: Option<DomainRulesInput>) -> Result<Option<DomainSelection>, String> {
    let Some(input) = input else { return Ok(None) };
    let rules = DomainRules::compile(&input.tunnel, &input.direct, &input.fixed)
        .map_err(|error| error.to_string())?;
    let text = |values: &[DomainPattern]| values.iter().map(ToString::to_string).collect();
    Ok(Some(DomainSelection {
        tunnel: text(rules.tunnel()),
        direct: text(rules.direct()),
        fixed: rules.fixed().iter().map(ToString::to_string).collect(),
    }))
}

fn same_session(status: &ControllerStatus, id: &str) -> Result<bool, String> {
    if let Some(session) = &status.connection.session {
        if session.profile_id == id
            && !matches!(
                status.connection.phase,
                ConnectionPhase::Failed | ConnectionPhase::Disconnecting
            )
        {
            return Ok(true);
        }
        return Err("Disconnect or restore the current session before connecting again.".into());
    }
    Ok(false)
}

pub(super) async fn disconnect(session_id: String) -> Result<RuntimeStatus, String> {
    disconnect_using(session_id, &SystemController).await
}

async fn disconnect_using(
    session_id: String,
    client: &impl ControllerClient,
) -> Result<RuntimeStatus, String> {
    if !ENABLED {
        return Err(DISABLED.into());
    }
    let id = Uuid::parse_str(&session_id)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or("The session identity is invalid. Refresh controller status.")?
        .to_string();
    // Recovery needs only the controller-owned identity, even if a local profile was deleted.
    // Nothing is read first: an unreadable status must not keep a session up.
    let result = match client.request(Command::Disconnect { session_id: id }).await {
        Err(ClientError::StaleSession) => {
            let status = available(client).await?;
            if status.connection.session.is_some() {
                return Err(ClientError::StaleSession.to_string());
            }
            // It had already ended.
            Ok(status)
        }
        result => result,
    };
    result
        .map(|status| controller_status(Ok(status)))
        .map_err(|error| error.to_string())
}

/// Longer than the controller waits for the system to end a session.
#[cfg(any(target_os = "android", test))]
const SYSTEM_SESSION_END: Duration = Duration::from_secs(15);

/// Ends the session of a profile that is about to be deleted if the phone's
/// system runs it, and waits until it is gone: the system holds its sign-in as
/// long. An error keeps the profile, whose session can be disconnected again.
#[cfg(any(target_os = "android", test))]
async fn end_system_session(
    record: &ProfileRecord,
    client: &impl ControllerClient,
) -> Result<(), String> {
    if record.summary.protocol != Protocol::IKEv2 {
        return Ok(());
    }
    let status = available(client).await?;
    let Some(session) = status.connection.session else {
        return Ok(());
    };
    if session.profile_id != record.id {
        return Ok(());
    }
    // It answers once the session is to end, before the system was told.
    disconnect_using(session.id.clone(), client).await?;
    let gone = async {
        loop {
            let connection = available(client).await?.connection;
            if connection.session.is_none_or(|left| left.id != session.id) {
                return Ok(());
            }
            if connection.phase == ConnectionPhase::Failed {
                return Err(STILL_RUNS.to_string());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(SYSTEM_SESSION_END, gone)
        .await
        .unwrap_or_else(|_| Err(STILL_RUNS.into()))
}

#[cfg(any(target_os = "android", test))]
const STILL_RUNS: &str =
    "Android still runs this connection. Disconnect it, then delete the profile.";

#[cfg(target_os = "android")]
pub(super) async fn forget_system_session(state: &SharedState, id: &str) -> Result<(), String> {
    let id = id.to_owned();
    let record = access(state.clone(), move |state| state.profiles.record(&id)).await?;
    end_system_session(&record, &SystemController).await
}

#[cfg(test)]
mod tests;

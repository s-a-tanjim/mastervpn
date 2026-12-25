use super::*;
use crate::store::SavedLogin;
use mastervpn_core::{
    import::ImportedProfile,
    model::{
        OpenVpnConnectInput, OpenVpnConnectionOptions, OpenVpnProxyOptions, OpenVpnRemoteChoice,
        Protocol, StaticChallengePrompt, StorageMode,
    },
    openvpn::{profile::OpenVpnProfile, proxy::HttpProxy},
    policy::MAX_DESTINATIONS,
};
use mastervpn_ipc::OpenVpnInput;
use zeroize::Zeroizing;

/// Every platform's controller can have an OpenVPN engine; each reports
/// whether it is available (`supported_protocols`).
pub(super) async fn capable(client: &impl ControllerClient) -> Result<ControllerStatus, String> {
    let status = available(client).await?;
    if !status.supported_protocols.contains(&Protocol::OpenVPN) {
        return Err(
            "This controller does not support OpenVPN. Use a matching OpenVPN lab controller."
                .into(),
        );
    }
    Ok(status)
}

async fn load(
    state: SharedState,
    id: String,
    revision: u32,
) -> Result<(mastervpn_core::model::ProfileRecord, OpenVpnProfile), String> {
    access(state, move |state| {
        let record = state.profiles.record(&id)?;
        if record.revision != revision {
            return Err("This profile changed. Reopen the connection options and review the latest revision.".into());
        }
        if record.summary.protocol != Protocol::OpenVPN {
            return Err("Select an OpenVPN profile for these connection options.".into());
        }
        let loaded = state.profiles.load(&record.id)?;
        let ImportedProfile::OpenVpn(profile) = loaded.profile else { return Err("Select an OpenVPN profile.".into()); };
        profile.validate_at(std::time::SystemTime::now()).map_err(|e| e.to_string())?;
        Ok((loaded.record, profile))
    }).await
}

pub(crate) async fn options(
    state: SharedState,
    id: String,
    revision: u32,
) -> Result<OpenVpnConnectionOptions, String> {
    options_using(state, id, revision, &SystemController).await
}

async fn options_using(
    state: SharedState,
    id: String,
    revision: u32,
    client: &impl ControllerClient,
) -> Result<OpenVpnConnectionOptions, String> {
    let status = capable(client).await?;
    if status.connection.session.is_some() {
        return Err("Disconnect or restore the current session before connecting again.".into());
    }
    let (record, profile) = load(state.clone(), id, revision).await?;
    // A locked keychain only means the dialog asks for the password.
    let saved_username = |login: Result<Option<SavedLogin>, String>| {
        login.ok().flatten().map(|login| login.username.to_string())
    };
    let server_username = saved_username(saved(state.clone(), &record, &profile).await);
    let proxy_username = saved_username(saved_proxy(state, &record, &profile).await);
    let remotes: Vec<_> = profile
        .remotes()
        .iter()
        .map(|remote| OpenVpnRemoteChoice {
            endpoint: remote.endpoint().to_string(),
            transport: remote.transport().into(),
            // A proxy looks the server up itself.
            requires_bootstrap_dns: profile.proxy().is_none() && remote.numeric_target().is_none(),
        })
        .collect();
    Ok(OpenVpnConnectionOptions {
        profile: record,
        remotes,
        proxy: profile.proxy().map(|proxy| OpenVpnProxyOptions {
            endpoint: proxy.remote().endpoint().to_string(),
            requires_bootstrap_dns: proxy.remote().numeric_target().is_none(),
            requires_password: proxy.requires_password(),
            saved_username: proxy_username,
        }),
        requires_password: profile.requires_password(),
        static_challenge: profile
            .static_challenge()
            .map(|challenge| StaticChallengePrompt {
                prompt: challenge.prompt().to_owned().into(),
                echo: challenge.echo(),
            }),
        saved_username: server_username,
    })
}

/// The sign-in remembered for a keychain profile that asks for one.
async fn saved(
    state: SharedState,
    record: &mastervpn_core::model::ProfileRecord,
    profile: &OpenVpnProfile,
) -> Result<Option<SavedLogin>, String> {
    if !profile.requires_password() || record.storage != StorageMode::Keychain {
        return Ok(None);
    }
    let id = record.id.clone();
    access(state, move |state| Ok(state.profiles.saved_login(&id)?)).await
}

/// As [`saved`], for the profile's HTTP proxy.
async fn saved_proxy(
    state: SharedState,
    record: &mastervpn_core::model::ProfileRecord,
    profile: &OpenVpnProfile,
) -> Result<Option<SavedLogin>, String> {
    let Some(proxy) = profile.proxy().filter(|proxy| proxy.requires_password()) else {
        return Ok(None);
    };
    if record.storage != StorageMode::Keychain {
        return Ok(None);
    }
    let (id, endpoint) = (record.id.clone(), proxy.remote().endpoint().to_string());
    access(state, move |state| {
        Ok(state.profiles.saved_proxy_login(&id, &endpoint)?)
    })
    .await
}

/// Fills a blank password from the saved sign-in, unless another username was
/// entered. Returns whether it did.
fn fill(
    username: &mut Zeroizing<String>,
    password: &mut Zeroizing<String>,
    saved: Option<&SavedLogin>,
) -> bool {
    let Some(login) = saved else {
        return false;
    };
    if !password.is_empty() || (!username.is_empty() && *username != login.username) {
        return false;
    }
    username.clone_from(&login.username);
    password.clone_from(&login.password);
    true
}

pub(crate) async fn connect(
    state: SharedState,
    id: String,
    input: OpenVpnConnectInput,
) -> Result<RuntimeStatus, String> {
    connect_using(state, id, input, &SystemController).await
}

pub(super) async fn connect_using(
    state: SharedState,
    id: String,
    input: OpenVpnConnectInput,
    client: &impl ControllerClient,
) -> Result<RuntimeStatus, String> {
    let status = capable(client).await?;
    let id = Uuid::parse_str(&id)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or("Select a saved profile before connecting.")?
        .to_string();
    if same_session(&status, &id)? {
        return Ok(controller_status(Ok(status)));
    }
    let (record, profile) = load(state.clone(), id, input.expected_revision).await?;
    let mut input = input;
    let proxy = profile.proxy();
    let proxy_password = proxy.is_some_and(HttpProxy::requires_password);
    if input.remember_credentials
        && ((!profile.requires_password() && !proxy_password)
            || record.storage != StorageMode::Keychain)
    {
        return Err(crate::store::NOT_KEPT.into());
    }
    // Read only when it matters: to fill a blank password or to forget it.
    let saved = if profile.requires_password()
        && record.storage == StorageMode::Keychain
        && (input.password.is_empty() || !input.remember_credentials)
    {
        saved(state.clone(), &record, &profile).await?
    } else {
        None
    };
    let saved_proxy = if input.proxy_password.is_empty() || !input.remember_credentials {
        saved_proxy(state.clone(), &record, &profile).await?
    } else {
        None
    };
    let from_saved = fill(&mut input.username, &mut input.password, saved.as_ref());
    let proxy_from_saved = fill(
        &mut input.proxy_username,
        &mut input.proxy_password,
        saved_proxy.as_ref(),
    );
    let servers = match input.remote {
        Some(index) => profile.remotes().get(index as usize..=index as usize),
        None => record.summary.random_server.then(|| profile.remotes()),
    }
    .ok_or("Choose a server from the reviewed profile.")?;
    // Through a proxy, only the proxy's own name is looked up here.
    let contacted = proxy.map_or(servers, |proxy| std::slice::from_ref(proxy.remote()));
    if contacted
        .iter()
        .any(|remote| remote.numeric_target().is_none())
        && !input.allow_bootstrap_dns
    {
        return Err(
            "Approve system DNS lookup for this connection before using a server name.".into(),
        );
    }
    let domains = domain_selection(input.domains)?;
    let names_only = input.destinations.is_empty();
    if (names_only && !DomainSelection::has_tunnel_names(domains.as_ref()))
        || input.destinations.len() > MAX_DESTINATIONS
        || input.destinations.iter().any(|v| v.len() > 64)
    {
        return Err(
            "Wire at least one destination to the tunnel, and at most 256 networks.".into(),
        );
    }
    let destinations = input
        .destinations
        .iter()
        .map(|value| value.trim().parse())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "Use valid IPv4 or IPv6 CIDRs for protected destinations.")?;
    let routes = if names_only {
        RoutePlan::names_only()
    } else {
        RoutePlan::from_destinations(&destinations).map_err(|e| e.to_string())?
    };
    if [&input.username, &input.password, &input.response]
        .iter()
        .any(|v| v.len() > 4096 || v.contains('\0'))
    {
        return Err(
            "Credentials must be at most 4096 UTF-8 bytes and contain no null characters.".into(),
        );
    }
    if profile.requires_password() && (input.username.is_empty() || input.password.is_empty()) {
        return Err("Enter the username and password required by this profile.".into());
    }
    if !profile.requires_password() && (!input.username.is_empty() || !input.password.is_empty()) {
        return Err(
            "This certificate-only profile does not accept username/password credentials.".into(),
        );
    }
    match proxy {
        Some(proxy) if proxy.accepts(&input.proxy_username, &input.proxy_password) => {}
        None if input.proxy_username.is_empty() && input.proxy_password.is_empty() => {}
        Some(proxy) if proxy.requires_password() => {
            return Err("Enter the proxy's username and password, at most 255 bytes each. The username cannot contain a colon, quote or backslash.".into());
        }
        _ => return Err("This profile's proxy does not use a password.".into()),
    }
    if profile.has_static_challenge() == input.response.is_empty() {
        return Err("Enter a response only when this profile requests a challenge, and do not leave a requested response empty.".into());
    }
    if input.remember_credentials && profile.requires_password() && !from_saved {
        let (id, username, password) = (
            record.id.clone(),
            input.username.clone(),
            input.password.clone(),
        );
        access(state.clone(), move |state| {
            state.profiles.remember_login(&id, &username, &password)?;
            #[cfg(any(mobile, test))]
            automatic::new_login(&mut state.profiles, &id);
            Ok(())
        })
        .await?;
    } else if !input.remember_credentials && saved.is_some() {
        let id = record.id.clone();
        access(state.clone(), move |state| state.profiles.forget_login(&id)).await?;
    }
    if input.remember_credentials
        && !proxy_from_saved
        && let Some(proxy) = proxy
        && proxy_password
    {
        let id = record.id.clone();
        let endpoint = proxy.remote().endpoint().to_string();
        let (username, password) = (input.proxy_username.clone(), input.proxy_password.clone());
        access(state, move |state| {
            state
                .profiles
                .remember_proxy_login(&id, &endpoint, &username, &password)?;
            #[cfg(any(mobile, test))]
            automatic::new_login(&mut state.profiles, &id);
            Ok(())
        })
        .await?;
    } else if !input.remember_credentials && saved_proxy.is_some() {
        let id = record.id.clone();
        access(state, move |state| state.profiles.forget_proxy_login(&id)).await?;
    }
    // The controller independently reparses and validates every field.
    let result = client
        .request(Command::ConnectOpenVpn {
            profile_id: record.id,
            profile_revision: record.revision,
            configuration: OpenVpnInput {
                source: profile.source().clone(),
                remote: input.remote,
                allow_bootstrap_dns: input.allow_bootstrap_dns,
                allow_legacy_crypto: record.summary.legacy_crypto,
                allow_proxy_basic: record
                    .summary
                    .proxy
                    .as_ref()
                    .is_some_and(|proxy| proxy.basic_auth),
                web_sign_in: record.summary.web_sign_in,
                allow_lan: input.allow_lan,
                other_vpns: input.other_vpns,
                app_rules: input.app_rules,
                apps: input.apps,
                destinations: routes
                    .destinations()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                domains,
                dns: input.dns,
                username: input.username,
                password: input.password,
                response: input.response,
                proxy_username: input.proxy_username,
                proxy_password: input.proxy_password,
            },
        })
        .await
        .map_err(|e| e.to_string())?;
    Ok(controller_status(Ok(result)))
}

#[cfg(test)]
mod tests;

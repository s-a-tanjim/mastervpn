//! The remote-access protocols: connection options and Connect.
use super::*;
use crate::store::SavedLogin;
use mastervpn_core::{
    import::ImportedProfile,
    model::{ProfileRecord, RemoteAccessConnectInput, RemoteAccessConnectionOptions, StorageMode},
    policy::MAX_DESTINATIONS,
    remote_access::{Platform, RemoteAccessProfile, credential_ok, openconnect::username_ok},
};
use mastervpn_ipc::RemoteAccessInput;

async fn capable(
    client: &impl ControllerClient,
    profile: &RemoteAccessProfile,
) -> Result<ControllerStatus, String> {
    let status = available(client).await?;
    let protocol = profile.protocol();
    if !status.supported_protocols.contains(&protocol.model()) {
        return Err(format!(
            "This controller cannot run {} connections.",
            protocol.label()
        ));
    }
    Ok(status)
}

async fn load(
    state: SharedState,
    id: String,
    revision: u32,
) -> Result<(ProfileRecord, RemoteAccessProfile), String> {
    access(state, move |state| {
        let record = state.profiles.record(&id)?;
        if record.revision != revision {
            return Err("This profile changed. Reopen the connection options and review the latest revision.".into());
        }
        if !record.summary.protocol.is_remote_access() {
            return Err("These connection options are not for this profile's protocol.".into());
        }
        let loaded = state.profiles.load(&record.id)?;
        let ImportedProfile::RemoteAccess(profile) = loaded.profile else {
            return Err("These connection options are not for this profile's protocol.".into());
        };
        profile
            .validate_at(std::time::SystemTime::now())
            .map_err(|e| e.to_string())?;
        Ok((loaded.record, *profile))
    })
    .await
}

pub(crate) async fn options(
    state: SharedState,
    id: String,
    revision: u32,
) -> Result<RemoteAccessConnectionOptions, String> {
    options_using(state, id, revision, &SystemController).await
}

async fn options_using(
    state: SharedState,
    id: String,
    revision: u32,
    client: &impl ControllerClient,
) -> Result<RemoteAccessConnectionOptions, String> {
    let (record, profile) = load(state.clone(), id, revision).await?;
    let unavailable = profile
        .unsupported_on(Platform::current())
        .map(str::to_owned);
    if unavailable.is_none() {
        let status = capable(client, &profile).await?;
        if status.connection.session.is_some() {
            return Err(
                "Disconnect or restore the current session before connecting again.".into(),
            );
        }
    }
    // A locked keychain only means the dialog asks for the password.
    let saved_username = saved(state, &record, &profile)
        .await
        .ok()
        .flatten()
        .map(|login| login.username.to_string());
    Ok(RemoteAccessConnectionOptions {
        requires_bootstrap_dns: profile.server().address().is_none(),
        requires_password: profile.requires_password(),
        requires_code: profile.requires_code(),
        saved_username,
        unavailable,
        profile: record,
    })
}

async fn saved(
    state: SharedState,
    record: &ProfileRecord,
    profile: &RemoteAccessProfile,
) -> Result<Option<SavedLogin>, String> {
    if !profile.requires_password() || record.storage != StorageMode::Keychain {
        return Ok(None);
    }
    let id = record.id.clone();
    access(state, move |state| Ok(state.profiles.saved_login(&id)?)).await
}

pub(crate) async fn connect(
    state: SharedState,
    id: String,
    input: RemoteAccessConnectInput,
) -> Result<RuntimeStatus, String> {
    connect_using(state, id, input, &SystemController).await
}

pub(super) async fn connect_using(
    state: SharedState,
    id: String,
    input: RemoteAccessConnectInput,
    client: &impl ControllerClient,
) -> Result<RuntimeStatus, String> {
    let id = Uuid::parse_str(&id)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or("Select a saved profile before connecting.")?
        .to_string();
    let (record, profile) = load(state.clone(), id.clone(), input.expected_revision).await?;
    if let Some(reason) = profile.unsupported_on(Platform::current()) {
        return Err(reason.into());
    }
    let status = capable(client, &profile).await?;
    if same_session(&status, &id)? {
        return Ok(controller_status(Ok(status)));
    }
    let mut input = input;
    if input.remember_credentials
        && (!profile.requires_password() || record.storage != StorageMode::Keychain)
    {
        return Err(crate::store::NOT_KEPT.into());
    }
    let saved = if profile.requires_password()
        && record.storage == StorageMode::Keychain
        && (input.password.is_empty() || !input.remember_credentials)
    {
        saved(state.clone(), &record, &profile).await?
    } else {
        None
    };
    let mut from_saved = false;
    if let Some(login) = &saved
        && input.password.is_empty()
        && (input.username.is_empty() || input.username == login.username)
    {
        input.username = login.username.clone();
        input.password = login.password.clone();
        from_saved = true;
    }
    if profile.server().address().is_none() && !input.allow_bootstrap_dns {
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
    if profile.requires_password() {
        if input.username.is_empty() || input.password.is_empty() {
            return Err("Enter the username and password for this profile.".into());
        }
        if !credential_ok(&input.username) || !credential_ok(&input.password) {
            return Err(
                "Usernames and passwords must be at most 255 bytes, without quotes, backslashes or control characters."
                    .into(),
            );
        }
    } else if !input.username.is_empty() || !input.password.is_empty() {
        return Err("This profile signs in without a username or password.".into());
    }
    if profile.requires_code() {
        if !credential_ok(&input.code) {
            return Err("Enter the one-time code.".into());
        }
    } else if !input.code.is_empty() {
        return Err("This profile signs in without a one-time code.".into());
    }
    if profile.protocol().is_openconnect()
        && !(input.username.is_empty() || username_ok(&input.username))
    {
        return Err("The username must not begin or end with a space.".into());
    }
    if input.remember_credentials && !from_saved {
        let (id, username, password) = (
            record.id.clone(),
            input.username.clone(),
            input.password.clone(),
        );
        access(state, move |state| {
            state.profiles.remember_login(&id, &username, &password)?;
            #[cfg(any(mobile, test))]
            automatic::new_login(&mut state.profiles, &id)?;
            Ok(())
        })
        .await?;
    } else if !input.remember_credentials && saved.is_some() {
        let id = record.id.clone();
        access(state, move |state| state.profiles.forget_login(&id)).await?;
    }
    // The controller independently reparses and validates every field.
    let result = client
        .request(Command::ConnectRemoteAccess {
            profile_id: record.id,
            profile_revision: record.revision,
            configuration: RemoteAccessInput {
                source: profile.source().clone(),
                allow_bootstrap_dns: input.allow_bootstrap_dns,
                allow_legacy_crypto: record.summary.legacy_crypto,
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
                code: input.code,
            },
        })
        .await
        .map_err(|e| e.to_string())?;
    Ok(controller_status(Ok(result)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::app;
    use mastervpn_core::model::Protocol;
    use std::sync::Mutex;
    use tauri::Manager;

    struct Recording {
        protocols: Vec<Protocol>,
        sent: Mutex<Vec<(String, String, bool)>>,
    }

    impl ControllerClient for Recording {
        async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
            if let Command::ConnectRemoteAccess { configuration, .. } = &command {
                self.sent.lock().unwrap().push((
                    configuration.username.to_string(),
                    configuration.destinations.join(","),
                    configuration.allow_bootstrap_dns,
                ));
            }
            Ok(ControllerStatus {
                network_changes: 0,
                version: "test".into(),
                tunnel_available: true,
                supported_protocols: self.protocols.clone(),
                unavailable_protocols: Vec::new(),
                supported_features: vec![],
                checks: vec![],
                connection: Default::default(),
                lockdown: None,
                app_rules: None,
            })
        }
    }

    fn document(protocol: &str, server: &str) -> String {
        let mut value = serde_json::json!({
            "format": "mastervpn-remote-access",
            "version": 1,
            "protocol": protocol,
            "server": server,
        });
        if protocol == "L2TP" {
            value["l2tp"] = serde_json::json!({ "psk": "shared" });
        }
        value.to_string()
    }

    async fn save(app: &tauri::App<tauri::test::MockRuntime>, source: String) -> ProfileRecord {
        use mastervpn_core::model::ImportStep;
        let preview = match crate::preview_import(source.clone(), None, app.state())
            .await
            .unwrap()
        {
            ImportStep::Ready { preview } => preview,
            // PPTP imports only with the user's consent.
            ImportStep::NeedsLegacyCrypto { algorithms } if algorithms == ["mppe"] => {
                match crate::preview_import(source, Some(true), app.state())
                    .await
                    .unwrap()
                {
                    ImportStep::Ready { preview } => preview,
                    _ => panic!("expected a ready import"),
                }
            }
            _ => panic!("expected a ready import"),
        };
        crate::save_import(preview.token, "Office".into(), false, app.state())
            .await
            .unwrap()
    }

    fn input(revision: u32) -> RemoteAccessConnectInput {
        RemoteAccessConnectInput {
            expected_revision: revision,
            allow_bootstrap_dns: false,
            destinations: vec!["0.0.0.0/0".into()],
            allow_lan: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
            domains: None,
            dns: None,
            username: "alice".to_owned().into(),
            password: "secret".to_owned().into(),
            code: String::new().into(),
            remember_credentials: false,
        }
    }

    #[test]
    fn connects_with_credentials_when_the_controller_offers_the_protocol() {
        let app = app();
        tauri::async_runtime::block_on(async {
            let record = save(&app, document("L2TP", "192.0.2.1")).await;
            let state = app.state::<SharedState>().inner().clone();
            let client = Recording {
                protocols: vec![Protocol::L2TP],
                sent: Mutex::new(vec![]),
            };
            let options = options_using(state.clone(), record.id.clone(), record.revision, &client)
                .await
                .unwrap();
            assert!(options.requires_password);
            assert!(!options.requires_bootstrap_dns);
            connect_using(
                state.clone(),
                record.id.clone(),
                input(record.revision),
                &client,
            )
            .await
            .unwrap();
            assert_eq!(
                client.sent.lock().unwrap().as_slice(),
                [("alice".into(), "0.0.0.0/0".into(), false)]
            );

            let other = Recording {
                protocols: vec![Protocol::IKEv2],
                sent: Mutex::new(vec![]),
            };
            assert!(
                connect_using(state, record.id, input(record.revision), &other)
                    .await
                    .unwrap_err()
                    .contains("cannot run L2TP")
            );
        });
    }

    #[test]
    fn a_one_time_code_is_sent_exactly_when_the_profile_needs_one() {
        let app = app();
        tauri::async_runtime::block_on(async {
            let client = Recording {
                protocols: vec![Protocol::AnyConnect],
                sent: Mutex::new(vec![]),
            };
            for (sign_in, code, sent) in [
                ("password", "", true),
                ("password", "123456", false),
                ("passwordAndCode", "", false),
                ("passwordAndCode", "12\n34", false),
                ("passwordAndCode", "123456", true),
            ] {
                let source = serde_json::json!({
                    "format": "mastervpn-remote-access",
                    "version": 1,
                    "protocol": "AnyConnect",
                    "server": "192.0.2.1",
                    "openconnect": { "port": 443, "signIn": sign_in },
                });
                let record = save(&app, source.to_string()).await;
                let state = app.state::<SharedState>().inner().clone();
                let options =
                    options_using(state.clone(), record.id.clone(), record.revision, &client)
                        .await
                        .unwrap();
                assert_eq!(options.requires_code, sign_in == "passwordAndCode");
                let input = RemoteAccessConnectInput {
                    code: code.to_owned().into(),
                    ..input(record.revision)
                };
                client.sent.lock().unwrap().clear();
                let answer = connect_using(state, record.id, input, &client).await;
                assert_eq!(answer.is_ok(), sent, "{sign_in} with {code:?}");
                assert_eq!(client.sent.lock().unwrap().len(), usize::from(sent));
            }
        });
    }

    #[test]
    #[cfg(windows)]
    fn an_sstp_profile_with_its_own_authority_is_kept_but_not_connected() {
        let app = app();
        tauri::async_runtime::block_on(async {
            let mut pinned: serde_json::Value =
                serde_json::from_str(&document("SSTP", "192.0.2.1")).unwrap();
            pinned["sstp"] = serde_json::json!({
                "port": 443, "certificateSha256": "0a".repeat(32),
            });
            let record = save(&app, pinned.to_string()).await;
            let state = app.state::<SharedState>().inner().clone();
            // Even a controller that claims the protocol gets no request.
            let client = Recording {
                protocols: vec![Protocol::SSTP],
                sent: Mutex::new(vec![]),
            };
            let options = options_using(state.clone(), record.id.clone(), record.revision, &client)
                .await
                .unwrap();
            let reason = options.unavailable.expect("a reason");
            assert_eq!(
                connect_using(state, record.id, input(record.revision), &client)
                    .await
                    .unwrap_err(),
                reason
            );
            assert!(client.sent.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn refuses_unsafe_credentials_and_unapproved_lookups() {
        let app = app();
        tauri::async_runtime::block_on(async {
            // L2TP runs on every platform, so the refusals come from the checks
            // under test rather than from the platform.
            let record = save(&app, document("L2TP", "vpn.example.com")).await;
            let state = app.state::<SharedState>().inner().clone();
            let client = Recording {
                protocols: vec![Protocol::L2TP],
                sent: Mutex::new(vec![]),
            };
            let error = connect_using(
                state.clone(),
                record.id.clone(),
                input(record.revision),
                &client,
            )
            .await
            .unwrap_err();
            assert!(error.contains("DNS lookup"), "{error}");
            let mut quoted = input(record.revision);
            quoted.allow_bootstrap_dns = true;
            quoted.password = "a\"b".to_owned().into();
            assert!(
                connect_using(state, record.id, quoted, &client)
                    .await
                    .unwrap_err()
                    .contains("quotes")
            );
            assert!(client.sent.lock().unwrap().is_empty());
        });
    }
}

use super::*;
use crate::{
    DesktopState,
    store::{ProfileStore, SystemKeychain},
};
use mastervpn_core::{
    connection::model::{ConnectionSnapshot, SessionIdentity},
    import::parse_import,
};
use std::sync::{Arc, Mutex};

const FIXTURE: &str = include_str!("../../../../../../experiments/openvpn/fixture.ovpn");
struct Fake {
    state: Mutex<ConnectionSnapshot>,
    calls: Mutex<Vec<&'static str>>,
    received: Mutex<Vec<OpenVpnInput>>,
    protocols: Vec<Protocol>,
    available: bool,
    lost_reply: bool,
}
impl Fake {
    fn new() -> Self {
        Self {
            state: Mutex::new(ConnectionSnapshot::default()),
            calls: Mutex::new(vec![]),
            received: Mutex::new(vec![]),
            protocols: vec![Protocol::OpenVPN],
            available: true,
            lost_reply: false,
        }
    }
}
impl ControllerClient for Fake {
    async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
        let mut snapshot = self.state.lock().unwrap();
        match command {
            Command::Status {} => self.calls.lock().unwrap().push("status"),
            Command::Logs { .. } => panic!("log reads do not go through request"),
            Command::HostNetwork { .. } => panic!("edits do not go through request"),
            Command::EnsureAppRules {} => panic!("connecting names the apps' mode itself"),
            Command::SetLockdown { .. } | Command::PauseLockdown { .. } => {
                panic!("lockdown is not part of connecting")
            }
            Command::ConnectRemoteAccess { .. } => {
                panic!("remote-access input reached the OpenVPN test controller")
            }
            Command::ConnectOpenVpn {
                profile_id,
                profile_revision,
                configuration,
            } => {
                self.calls.lock().unwrap().push("connect");
                assert_eq!(profile_revision, 1);
                snapshot.session = Some(SessionIdentity {
                    id: Uuid::new_v4().to_string(),
                    profile_id,
                    profile_revision,
                });
                snapshot.phase = ConnectionPhase::Preparing;
                self.received.lock().unwrap().push(configuration);
                if self.lost_reply {
                    return Err(ClientError::Timeout);
                }
            }
            Command::Disconnect { session_id } => {
                assert_eq!(snapshot.session.as_ref().unwrap().id, session_id);
                *snapshot = ConnectionSnapshot::default();
                self.calls.lock().unwrap().push("disconnect");
            }
            Command::Connect { .. } => panic!("WireGuard input sent to OpenVPN controller"),
            Command::Authentication { .. }
            | Command::AnswerAuthentication { .. }
            | Command::OpenSignIn { .. } => {
                panic!("authentication must use its own command path")
            }
        }
        Ok(ControllerStatus {
            network_changes: 0,
            version: "test".into(),
            tunnel_available: self.available,
            supported_protocols: self.protocols.clone(),
            unavailable_protocols: Vec::new(),
            supported_features: Vec::new(),
            checks: vec![],
            connection: snapshot.clone(),
            lockdown: None,
            app_rules: None,
        })
    }
}
fn profile(source: &str) -> (SharedState, String) {
    let mut profiles = ProfileStore::new(
        rusqlite::Connection::open_in_memory().unwrap(),
        SystemKeychain::for_tests(),
    )
    .unwrap();
    let record = profiles
        .save(
            "OpenVPN test",
            &parse_import(source.to_owned().into()).unwrap(),
            false,
        )
        .unwrap();
    (
        Arc::new(Mutex::new(DesktopState {
            profiles,
            pending: None,
        })),
        record.id,
    )
}
fn input() -> OpenVpnConnectInput {
    OpenVpnConnectInput {
        dns: None,
        expected_revision: 1,
        remote: Some(0),
        allow_bootstrap_dns: false,
        destinations: vec!["0.0.0.0/0".into(), "::/0".into()],
        allow_lan: false,
        allow_incoming: false,
        other_vpns: Vec::new(),
        app_rules: None,
        apps: Vec::new(),
        domains: None,
        username: "synthetic-user".to_owned().into(),
        password: "synthetic-password".to_owned().into(),
        response: Default::default(),
        proxy_username: Default::default(),
        proxy_password: Default::default(),
        remember_credentials: false,
    }
}

#[test]
fn connection_entry_accepts_only_declared_fields_without_profile_text_or_native_challenge_cookies()
{
    for field in ["source", "dynamicChallengeCookie", "owner", "mark"] {
        let text = format!(
            r#"{{"expectedRevision":1,"remote":0,"destinations":["::/0"],"{field}":"secret"}}"#
        );
        assert!(serde_json::from_str::<OpenVpnConnectInput>(&text).is_err());
    }
}

#[cfg(not(feature = "network"))]
#[test]
fn build_without_network_refuses_options_and_connect_without_contacting_a_controller() {
    tauri::async_runtime::block_on(async {
        let (state, id) = profile(FIXTURE);
        let client = Fake::new();
        assert!(
            options_using(state.clone(), id.clone(), 1, &client)
                .await
                .err()
                .unwrap()
                .contains("disabled")
        );
        assert!(
            connect_using(state, id, input(), &client)
                .await
                .err()
                .unwrap()
                .contains("disabled")
        );
        assert!(client.calls.lock().unwrap().is_empty());
    });
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
))]
mod lab {
    use super::*;

    #[test]
    fn capabilities_gate_profile_access_and_options_expose_only_reviewable_choices() {
        tauri::async_runtime::block_on(async {
            let (state, id) = profile(&FIXTURE.replace(
                "remote 198.51.100.1 1194",
                "remote vpn.example.com 1194\nremote 2001:db8::4 443 tcp6-client",
            ));
            let mut client = Fake::new();
            client.protocols = vec![Protocol::WireGuard];
            assert!(
                options_using(state.clone(), Uuid::new_v4().to_string(), 1, &client)
                    .await
                    .err()
                    .unwrap()
                    .contains("does not support OpenVPN")
            );
            assert!(
                connect_using(state.clone(), Uuid::new_v4().to_string(), input(), &client)
                    .await
                    .err()
                    .unwrap()
                    .contains("does not support OpenVPN")
            );
            client.protocols = vec![Protocol::OpenVPN];
            client.available = false;
            assert!(
                options_using(state.clone(), id.clone(), 1, &client)
                    .await
                    .err()
                    .unwrap()
                    .contains("diagnostics only")
            );
            client.available = true;
            let options = options_using(state.clone(), id.clone(), 1, &client)
                .await
                .unwrap();
            assert!(options.requires_password);
            assert_eq!(
                options.saved_username, None,
                "a session profile never remembers"
            );
            assert!(
                options.remotes[0].requires_bootstrap_dns
                    && !options.remotes[1].requires_bootstrap_dns
            );
            let public = serde_json::to_string(&options).unwrap();
            assert!(
                !public.contains("BEGIN")
                    && !public.contains("MIIB")
                    && !public.contains("synthetic-password")
            );
            assert!(
                options_using(state, id, 2, &client)
                    .await
                    .err()
                    .unwrap()
                    .contains("changed")
            );
            assert!(client.received.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn connection_uses_current_native_material_and_preserves_the_pinned_session_after_reply_loss() {
        tauri::async_runtime::block_on(async {
            let (state, id) = profile(FIXTURE);
            let mut client = Fake::new();
            client.lost_reply = true;
            let error = connect_using(state.clone(), id.clone(), input(), &client)
                .await
                .err()
                .unwrap();
            assert!(error.contains("time") && !error.contains("synthetic"));
            {
                let requests = client.received.lock().unwrap();
                assert_eq!(requests.len(), 1);
                assert!(requests[0].source.contains("BEGIN CERTIFICATE"));
                assert_eq!(&*requests[0].username, "synthetic-user");
                assert_eq!(&*requests[0].password, "synthetic-password");
                assert_eq!(requests[0].destinations, ["0.0.0.0/0", "::/0"]);
            }
            state.lock().unwrap().profiles.delete(&id).unwrap();
            let mut replacement = input();
            replacement.password.clear();
            replacement.expected_revision = 99;
            let resumed = connect_using(state.clone(), id.clone(), replacement, &client)
                .await
                .unwrap();
            assert_eq!(resumed.supported_protocols, [Protocol::OpenVPN]);
            assert_eq!(
                resumed
                    .connection
                    .as_ref()
                    .unwrap()
                    .session
                    .as_ref()
                    .unwrap()
                    .profile_revision,
                1
            );
            assert_eq!(client.received.lock().unwrap().len(), 1);
            assert!(
                options_using(state.clone(), id.clone(), 1, &client)
                    .await
                    .err()
                    .unwrap()
                    .contains("Disconnect")
            );
            client.state.lock().unwrap().phase = ConnectionPhase::Failed;
            assert!(
                connect_using(state, id, input(), &client)
                    .await
                    .err()
                    .unwrap()
                    .contains("restore")
            );
            super::super::super::disconnect_using(
                resumed.connection.unwrap().session.unwrap().id,
                &client,
            )
            .await
            .unwrap();
            assert!(client.state.lock().unwrap().session.is_none());
        });
    }

    #[test]
    fn static_challenge_options_and_response_are_transient_and_validated_before_submission() {
        tauri::async_runtime::block_on(async {
            let (state, id) = profile(&format!(
                "{FIXTURE}static-challenge '<b>Provider code</b>' 1\n"
            ));
            let client = Fake::new();
            let options = options_using(state.clone(), id.clone(), 1, &client)
                .await
                .unwrap();
            let challenge = options.static_challenge.unwrap();
            assert_eq!(&*challenge.prompt, "<b>Provider code</b>");
            assert!(challenge.echo);
            assert!(
                !serde_json::to_string(&options.profile)
                    .unwrap()
                    .contains("Provider code")
            );
            for response in [String::new(), "synthetic\0code".into(), "x".repeat(4097)] {
                let mut value = input();
                value.response = response.into();
                assert!(
                    connect_using(state.clone(), id.clone(), value, &client)
                        .await
                        .is_err()
                );
            }
            assert!(client.received.lock().unwrap().is_empty());
            let mut value = input();
            value.response = "synthetic-code".to_owned().into();
            let status = connect_using(state, id, value, &client).await.unwrap();
            assert!(
                !serde_json::to_string(&status)
                    .unwrap()
                    .contains("synthetic-code")
            );
            assert_eq!(
                client.received.lock().unwrap()[0].response.as_str(),
                "synthetic-code"
            );
        });
    }

    #[test]
    fn invalid_routes_server_credentials_revision_or_challenges_never_send_connect() {
        tauri::async_runtime::block_on(async {
            let (state, id) = profile(FIXTURE);
            let client = Fake::new();
            for mode in 0..10 {
                let mut value = input();
                match mode {
                    0 => value.remote = Some(8),
                    1 => value.expected_revision = 2,
                    2 => value.destinations.clear(),
                    3 => value.destinations = vec!["private-sentinel".into()],
                    4 => value.destinations = vec!["10.0.0.0/8".into(); 257],
                    5 => value.username.clear(),
                    6 => value.password = "private-sentinel\0".to_owned().into(),
                    7 => value.password = "x".repeat(4097).into(),
                    // Only a keychain profile can remember its sign-in.
                    8 => value.remember_credentials = true,
                    _ => value.response = "synthetic-code".to_owned().into(),
                }
                let error = connect_using(state.clone(), id.clone(), value, &client)
                    .await
                    .err()
                    .unwrap();
                assert!(!error.contains("private-sentinel"));
            }
            assert!(client.received.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn domain_rules_are_validated_before_submission_and_sent_normalized() {
        tauri::async_runtime::block_on(async {
            let (state, id) = profile(FIXTURE);
            let client = Fake::new();
            let rules = |tunnel: &str, direct: &str| {
                Some(mastervpn_core::model::DomainRulesInput {
                    tunnel: vec![tunnel.into()],
                    direct: vec![direct.into()],
                    fixed: vec!["192.0.2.7/24".into()],
                })
            };
            for (domains, expected) in [
                (rules("www.*.example.com", "a.test"), "whole first label"),
                (
                    rules("example.com", "example.com"),
                    "both the tunnel and Direct",
                ),
            ] {
                let mut value = input();
                value.domains = domains;
                let error = connect_using(state.clone(), id.clone(), value, &client)
                    .await
                    .unwrap_err();
                assert!(error.contains(expected), "{error}");
            }
            assert!(client.received.lock().unwrap().is_empty());
            let mut value = input();
            value.domains = rules("*.Example.COM", "video.test.");
            connect_using(state, id, value, &client).await.unwrap();
            assert_eq!(
                client.received.lock().unwrap()[0].domains,
                Some(mastervpn_ipc::DomainSelection {
                    tunnel: vec!["*.example.com".into()],
                    direct: vec!["video.test".into()],
                    fixed: vec!["192.0.2.0/24".into()],
                })
            );
        });
    }

    #[test]
    fn hostname_review_requires_fresh_approval_and_current_revision_before_submission() {
        tauri::async_runtime::block_on(async {
            let (state, id) = profile(&FIXTURE.replace("198.51.100.1", "vpn.example.com"));
            let client = Fake::new();
            let options = options_using(state.clone(), id.clone(), 1, &client)
                .await
                .unwrap();
            assert!(options.remotes[0].requires_bootstrap_dns);
            assert!(client.received.lock().unwrap().is_empty());
            let error = connect_using(state.clone(), id.clone(), input(), &client)
                .await
                .err()
                .unwrap();
            assert!(error.contains("Approve system DNS"));
            let mut approved = input();
            approved.allow_bootstrap_dns = true;
            approved.expected_revision = 2;
            assert!(
                connect_using(state.clone(), id.clone(), approved, &client)
                    .await
                    .err()
                    .unwrap()
                    .contains("changed")
            );
            assert!(client.received.lock().unwrap().is_empty());
            let mut approved = input();
            approved.allow_bootstrap_dns = true;
            connect_using(state.clone(), id.clone(), approved, &client)
                .await
                .unwrap();
            {
                let requests = client.received.lock().unwrap();
                assert_eq!(requests.len(), 1);
                assert!(
                    requests[0].allow_bootstrap_dns
                        && requests[0].source.contains("vpn.example.com")
                );
                assert_eq!(requests[0].remote, Some(0));
            }
            *client.state.lock().unwrap() = ConnectionSnapshot::default();
            assert!(connect_using(state, id, input(), &client).await.is_err());
            assert_eq!(client.received.lock().unwrap().len(), 1);
        });
    }

    #[test]
    fn a_proxy_takes_its_own_sign_in_and_needs_no_lookup_of_the_servers_name() {
        tauri::async_runtime::block_on(async {
            let named = FIXTURE
                .replace("proto udp", "proto tcp")
                .replace("198.51.100.1", "vpn.example.com");
            let (state, id) = profile(&format!("http-proxy 192.0.2.8 3128 auto-nct\n{named}"));
            let client = Fake::new();
            let options = options_using(state.clone(), id.clone(), 1, &client)
                .await
                .unwrap();
            let proxy = options.proxy.unwrap();
            assert_eq!(proxy.endpoint, "192.0.2.8:3128");
            assert!(proxy.requires_password && proxy.saved_username.is_none());
            assert!(!proxy.requires_bootstrap_dns && !options.remotes[0].requires_bootstrap_dns);
            for (username, password) in [("", ""), ("proxy:user", "p"), ("proxy-user", "")] {
                let mut value = input();
                value.proxy_username = username.to_owned().into();
                value.proxy_password = password.to_owned().into();
                let error = connect_using(state.clone(), id.clone(), value, &client)
                    .await
                    .unwrap_err();
                assert!(error.contains("proxy's username"), "{error}");
            }
            let mut value = input();
            value.proxy_username = "proxy-user".to_owned().into();
            value.proxy_password = "proxy-secret".to_owned().into();
            let status = connect_using(state, id, value, &client).await.unwrap();
            assert!(!serde_json::to_string(&status).unwrap().contains("proxy-"));
            {
                let requests = client.received.lock().unwrap();
                assert_eq!(&*requests[0].username, "synthetic-user");
                assert_eq!(&*requests[0].proxy_username, "proxy-user");
                assert_eq!(&*requests[0].proxy_password, "proxy-secret");
                assert!(!requests[0].allow_proxy_basic && !requests[0].allow_bootstrap_dns);
            }

            // A proxy's own name does need approval, and credentials without a
            // proxy that takes them are refused.
            *client.state.lock().unwrap() = ConnectionSnapshot::default();
            let (state, id) = profile(&format!("http-proxy proxy.example.com 3128\n{named}"));
            let error = connect_using(state.clone(), id.clone(), input(), &client)
                .await
                .unwrap_err();
            assert!(error.contains("Approve system DNS"));
            let mut value = input();
            value.allow_bootstrap_dns = true;
            value.proxy_password = "proxy-secret".to_owned().into();
            let error = connect_using(state, id, value, &client).await.unwrap_err();
            assert!(error.contains("does not use a password"));
        });
    }

    #[test]
    fn a_random_server_is_chosen_only_where_the_profile_asks_for_one() {
        tauri::async_runtime::block_on(async {
            let client = Fake::new();
            let (state, id) = profile(FIXTURE);
            let random = || {
                let mut value = input();
                value.remote = None;
                value
            };
            assert!(connect_using(state, id, random(), &client).await.is_err());
            let (state, id) = profile(&format!(
                "remote-random\n{FIXTURE}\nremote vpn.example.com 1194\n"
            ));
            // Any of the servers can come up, so the named one needs approval.
            let error = connect_using(state.clone(), id.clone(), random(), &client)
                .await
                .unwrap_err();
            assert!(error.contains("Approve system DNS"));
            let mut value = random();
            value.allow_bootstrap_dns = true;
            connect_using(state, id, value, &client).await.unwrap();
            assert_eq!(client.received.lock().unwrap()[0].remote, None);
        });
    }

    #[test]
    fn certificate_only_connection_refuses_unused_passwords_and_rechecks_expiry() {
        tauri::async_runtime::block_on(async {
            let client = Fake::new();
            for expired in [false, true] {
                let cert = if expired {
                    include_str!("../../../../../../tests/fixtures/openvpn/expired.crt")
                } else {
                    include_str!("../../../../../../tests/fixtures/openvpn/ed25519.crt")
                };
                let source = format!(
                    "{}<cert>\n{cert}</cert>\n<key>\n{}</key>\n",
                    FIXTURE.replace("auth-user-pass\n", ""),
                    include_str!("../../../../../../tests/fixtures/openvpn/ed25519.key")
                );
                let (state, id) = profile(&source);
                if expired {
                    assert!(
                        options_using(state.clone(), id.clone(), 1, &client)
                            .await
                            .err()
                            .unwrap()
                            .contains("expired")
                    );
                } else {
                    assert!(
                        !options_using(state.clone(), id.clone(), 1, &client)
                            .await
                            .unwrap()
                            .requires_password
                    );
                }
                assert!(
                    connect_using(state.clone(), id.clone(), input(), &client)
                        .await
                        .is_err()
                );
                let mut value = input();
                value.username.clear();
                value.password.clear();
                let result = connect_using(state, id, value, &client).await;
                if expired {
                    assert!(result.err().unwrap().contains("expired"));
                } else {
                    let session = result.unwrap().connection.unwrap().session.unwrap().id;
                    super::super::super::disconnect_using(session, &client)
                        .await
                        .unwrap();
                }
            }
            assert_eq!(client.received.lock().unwrap().len(), 1);
        });
    }
}

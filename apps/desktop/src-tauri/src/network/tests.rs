use super::*;
use crate::{
    DesktopState,
    store::{ProfileStore, SystemKeychain},
};
#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
))]
use mastervpn_core::app_rules::AppMode;
use mastervpn_core::import::ProfileSource;
use mastervpn_core::{
    config::parse_profile,
    connection::model::{ConnectionSnapshot, FailureCode, SessionIdentity},
};
use std::sync::{Arc, Mutex};

struct Fake {
    snapshot: Mutex<ConnectionSnapshot>,
    calls: Mutex<Vec<&'static str>>,
    /// Its replies to Status cannot be read.
    unreadable: bool,
    available: bool,
    protocols: Vec<mastervpn_core::model::Protocol>,
    destinations: Mutex<Option<Vec<String>>>,
    other_vpns: Mutex<Vec<String>>,
    app_rules: Mutex<Option<AppMode>>,
    apps: Mutex<Vec<String>>,
    domains: Mutex<Option<mastervpn_ipc::DomainSelection>>,
}

impl Fake {
    fn new(available: bool) -> Self {
        Self {
            snapshot: Mutex::new(ConnectionSnapshot::default()),
            calls: Mutex::new(vec![]),
            unreadable: false,
            available,
            destinations: Mutex::new(None),
            other_vpns: Mutex::default(),
            app_rules: Mutex::default(),
            apps: Mutex::default(),
            domains: Mutex::new(None),
            protocols: if available {
                vec![mastervpn_core::model::Protocol::WireGuard]
            } else {
                vec![]
            },
        }
    }
}

impl ControllerClient for Fake {
    async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
        if self.unreadable && matches!(command, Command::Status {}) {
            return Err(ClientError::InvalidResponse);
        }
        let mut snapshot = self.snapshot.lock().unwrap();
        self.calls.lock().unwrap().push(match command {
            Command::Authentication { .. } | Command::AnswerAuthentication { .. } => {
                panic!("authentication sent to WireGuard controller")
            }
            Command::ConnectOpenVpn { .. } | Command::ConnectRemoteAccess { .. } => {
                panic!("non-WireGuard input reached the WireGuard-only test controller")
            }
            Command::OpenSignIn { .. } => panic!("WireGuard has no web sign-in"),
            Command::Logs { .. } => panic!("log reads do not go through request"),
            Command::HostNetwork { .. } => panic!("edits do not go through request"),
            Command::EnsureAppRules {} => panic!("connecting names the apps' mode itself"),
            Command::SetLockdown { .. } | Command::PauseLockdown { .. } => {
                panic!("lockdown is not part of connecting")
            }
            Command::Status {} => "status",
            Command::Connect {
                profile_id,
                profile_revision,
                source,
                allow_bootstrap_dns,
                destinations,
                allow_lan: _,
                allow_incoming: _,
                other_vpns,
                domains,
                dns: _,
                app_rules,
                apps,
            } => {
                assert!(profile_revision > 0);
                *self.destinations.lock().unwrap() = destinations;
                *self.other_vpns.lock().unwrap() = other_vpns;
                *self.app_rules.lock().unwrap() = app_rules;
                *self.apps.lock().unwrap() = apps;
                *self.domains.lock().unwrap() = domains;
                assert!(source.contains("PrivateKey = AQEBA"));
                snapshot.session = Some(SessionIdentity {
                    id: Uuid::new_v4().to_string(),
                    profile_id,
                    profile_revision,
                });
                snapshot.phase = ConnectionPhase::Preparing;
                if allow_bootstrap_dns {
                    "connect-bootstrap"
                } else {
                    "connect"
                }
            }
            Command::Disconnect { session_id } => {
                if snapshot.session.as_ref().map(|session| &session.id) != Some(&session_id) {
                    return Err(ClientError::StaleSession);
                }
                *snapshot = ConnectionSnapshot::default();
                "disconnect"
            }
        });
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

fn profile() -> (SharedState, String) {
    let mut profiles = ProfileStore::new(
        rusqlite::Connection::open_in_memory().unwrap(),
        SystemKeychain::for_tests(),
    )
    .unwrap();
    let parsed = parse_profile(zeroize::Zeroizing::new(
        include_str!("../../../../../tests/fixtures/wireguard-test.conf")
            .replace("vpn.example.com", "192.0.2.2"),
    ))
    .unwrap();
    let record = profiles.save("Test", &parsed, false).unwrap();
    (
        Arc::new(Mutex::new(DesktopState {
            profiles,
            pending: None,
        })),
        record.id,
    )
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
))]
#[test]
fn reviewed_wireguard_routes_preserve_stored_authorization_and_pin_an_active_selection() {
    tauri::async_runtime::block_on(async {
        let (state, id) = profile();
        let source = state
            .lock()
            .unwrap()
            .profiles
            .load(&id)
            .unwrap()
            .profile
            .source()
            .clone();
        let client = Fake::new(true);
        for (revision, destinations) in [
            (2, vec!["10.8.0.0/24".into()]),
            // No tunnel names, so nothing is wired to the tunnel.
            (1, vec![]),
            (1, vec!["bad-cidr".into()]),
        ] {
            assert!(
                connect_with_input(
                    state.clone(),
                    id.clone(),
                    Some(WireGuardConnectInput {
                        dns: None,
                        expected_revision: revision,
                        allow_bootstrap_dns: false,
                        destinations: Some(destinations),
                        allow_lan: false,
                        allow_incoming: false,
                        other_vpns: Vec::new(),
                        app_rules: None,
                        apps: Vec::new(),
                        domains: None,
                    }),
                    &client
                )
                .await
                .is_err()
            );
        }
        assert!(
            client
                .calls
                .lock()
                .unwrap()
                .iter()
                .all(|call| *call == "status")
        );
        let selected = vec!["10.8.0.0/24".into(), "fd00::/64".into()];
        let input = WireGuardConnectInput {
            dns: None,
            expected_revision: 1,
            allow_bootstrap_dns: false,
            destinations: Some(selected.clone()),
            allow_lan: false,
            allow_incoming: false,
            other_vpns: vec!["wg0".into()],
            app_rules: Some(AppMode::TunnelOnly),
            apps: vec!["org.example.browser".into()],
            domains: None,
        };
        connect_with_input(state.clone(), id.clone(), Some(input), &client)
            .await
            .unwrap();
        assert_eq!(*client.destinations.lock().unwrap(), Some(selected.clone()));
        assert_eq!(*client.other_vpns.lock().unwrap(), ["wg0"]);
        assert_eq!(*client.app_rules.lock().unwrap(), Some(AppMode::TunnelOnly));
        assert_eq!(*client.apps.lock().unwrap(), ["org.example.browser"]);
        // A repeated Connect cannot replace a live session's reviewed choices.
        connect_with_input(
            state.clone(),
            id.clone(),
            Some(WireGuardConnectInput {
                dns: None,
                expected_revision: 1,
                allow_bootstrap_dns: false,
                destinations: None,
                allow_lan: false,
                allow_incoming: false,
                other_vpns: Vec::new(),
                app_rules: None,
                apps: Vec::new(),
                domains: None,
            }),
            &client,
        )
        .await
        .unwrap();
        assert_eq!(*client.destinations.lock().unwrap(), Some(selected));
        assert_eq!(
            client
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|call| **call == "connect")
                .count(),
            1
        );
        assert_eq!(
            state
                .lock()
                .unwrap()
                .profiles
                .load(&id)
                .unwrap()
                .profile
                .source()
                .as_str(),
            source.as_str()
        );
    });
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
))]
#[test]
fn domain_rules_are_checked_natively_and_sent_normalized_with_their_map() {
    tauri::async_runtime::block_on(async {
        let (state, id) = profile();
        let client = Fake::new(true);
        let strings = |values: &[&str]| values.iter().map(|value| value.to_string()).collect();
        let rules = |tunnel: &[&str], direct: &[&str], fixed: &[&str]| DomainRulesInput {
            tunnel: strings(tunnel),
            direct: strings(direct),
            fixed: strings(fixed),
        };
        let input = |destinations: Option<Vec<String>>, domains| WireGuardConnectInput {
            dns: None,
            expected_revision: 1,
            allow_bootstrap_dns: false,
            destinations,
            allow_lan: false,
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
            domains: Some(domains),
        };
        let map = || Some(strings(&["10.8.0.0/24"]));
        for (destinations, domains, expected) in [
            (
                map(),
                rules(&["a*.example.com"], &[], &[]),
                "whole first label",
            ),
            (map(), rules(&["com"], &[], &[]), "top-level domain"),
            (
                map(),
                rules(&["https://example.com/a"], &[], &[]),
                "hostname",
            ),
            (
                map(),
                rules(&["example.com"], &["*.example.com"], &[]),
                "both the tunnel and Direct",
            ),
            (map(), rules(&[], &[], &[]), "between one and 8192"),
            (
                map(),
                rules(&["example.com"], &[], &["example.org"]),
                "CIDR",
            ),
            (None, rules(&["example.com"], &[], &[]), "same routing map"),
        ] {
            let error = connect_with_input(
                state.clone(),
                id.clone(),
                Some(input(destinations, domains)),
                &client,
            )
            .await
            .unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
        let limit = mastervpn_core::domain::MAX_PATTERNS;
        let many: Vec<String> = (0..=limit)
            .map(|index| format!("host{index}.example.com"))
            .collect();
        let error = connect_with_input(
            state.clone(),
            id.clone(),
            Some(input(
                map(),
                DomainRulesInput {
                    tunnel: many,
                    ..Default::default()
                },
            )),
            &client,
        )
        .await
        .unwrap_err();
        assert!(error.contains(&limit.to_string()), "{error}");
        assert!(
            client
                .calls
                .lock()
                .unwrap()
                .iter()
                .all(|call| *call == "status")
        );

        connect_with_input(
            state,
            id,
            Some(input(
                map(),
                rules(
                    &["Bücher.Example.", "*.stream.test", "a.test", "A.test"],
                    &["cdn.a.test"],
                    &["10.8.0.9/24", "192.0.2.0/24"],
                ),
            )),
            &client,
        )
        .await
        .unwrap();
        assert_eq!(
            *client.domains.lock().unwrap(),
            Some(mastervpn_ipc::DomainSelection {
                tunnel: strings(&["a.test", "*.stream.test", "xn--bcher-kva.example"]),
                direct: strings(&["cdn.a.test"]),
                fixed: strings(&["10.8.0.0/24", "192.0.2.0/24"]),
            })
        );
    });
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
))]
#[test]
fn openvpn_never_reaches_the_wireguard_controller() {
    tauri::async_runtime::block_on(async {
        let (state, _) = profile();
        let parsed = mastervpn_core::import::parse_import(
            include_str!("../../../../../experiments/openvpn/fixture.ovpn")
                .to_owned()
                .into(),
        )
        .unwrap();
        let record = state
            .lock()
            .unwrap()
            .profiles
            .save("OpenVPN", &parsed, false)
            .unwrap();
        let client = Fake::new(true);
        let error = connect_using(state, record.id, &client).await.unwrap_err();
        assert!(error.contains("OpenVPN"));
        assert_eq!(*client.calls.lock().unwrap(), ["status"]);
    });
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
))]
#[test]
fn connects_the_saved_revision_and_keeps_an_active_revision_pinned_after_edits() {
    tauri::async_runtime::block_on(async {
        let (state, id) = profile();
        let update = || {
            let mut guard = state.lock().unwrap();
            let loaded = guard.profiles.load(&id).unwrap();
            let mut settings = loaded.profile.wireguard().unwrap().wireguard.settings();
            settings.mtu = Some(1380);
            let updated = loaded
                .profile
                .wireguard()
                .unwrap()
                .wireguard
                .with_settings(&settings)
                .unwrap();
            guard
                .profiles
                .update(&id, loaded.record.revision, &updated)
                .unwrap();
        };
        update();
        let client = Fake::new(true);
        let first = connect_using(state.clone(), id.clone(), &client)
            .await
            .unwrap()
            .connection
            .unwrap()
            .session
            .unwrap();
        assert_eq!(first.profile_revision, 2);
        update();
        let same = connect_using(state.clone(), id.clone(), &client)
            .await
            .unwrap()
            .connection
            .unwrap()
            .session
            .unwrap();
        assert_eq!(same, first);
        assert_eq!(
            client
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|c| **c == "connect")
                .count(),
            1
        );
        disconnect_using(first.id, &client).await.unwrap();
        let next = connect_using(state, id, &client)
            .await
            .unwrap()
            .connection
            .unwrap()
            .session
            .unwrap();
        assert_eq!(next.profile_revision, 3);
    });
}

#[cfg(not(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
)))]
#[test]
fn default_build_never_loads_or_sends_connection_input() {
    tauri::async_runtime::block_on(async {
        let (state, id) = profile();
        let client = Fake::new(true);
        assert!(
            connect_using(state, id, &client)
                .await
                .unwrap_err()
                .contains("disabled")
        );
        assert!(
            disconnect_using(Uuid::new_v4().to_string(), &client)
                .await
                .unwrap_err()
                .contains("disabled")
        );
        assert!(client.calls.lock().unwrap().is_empty());
    });
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
))]
#[test]
fn unsupported_lab_settings_have_actionable_errors_before_sending_credentials() {
    tauri::async_runtime::block_on(async {
        let original = include_str!("../../../../../tests/fixtures/wireguard-test.conf");
        for (source, expected) in [
            (original.to_string(), "allow system DNS lookup"),
            (
                original
                    .replace("vpn.example.com", "192.0.2.2")
                    .replace("DNS = 10.8.0.1\n", ""),
                "DNS servers",
            ),
        ] {
            let (state, _) = profile();
            let parsed = parse_profile(zeroize::Zeroizing::new(source)).unwrap();
            let id = state
                .lock()
                .unwrap()
                .profiles
                .save("Unsupported", &parsed, false)
                .unwrap()
                .id;
            let client = Fake::new(true);
            assert!(
                connect_using(state, id, &client)
                    .await
                    .unwrap_err()
                    .contains(expected)
            );
            assert_eq!(*client.calls.lock().unwrap(), ["status"]);
        }
    });
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
))]
#[test]
fn wireguard_dns_review_requires_fresh_explicit_approval_and_stays_read_only() {
    tauri::async_runtime::block_on(async {
        let (state, _) = profile();
        let parsed = parse_profile(
            include_str!("../../../../../tests/fixtures/wireguard-test.conf")
                .to_owned()
                .into(),
        )
        .unwrap();
        let record = state
            .lock()
            .unwrap()
            .profiles
            .save("Named endpoint", &parsed, false)
            .unwrap();
        let client = Fake::new(true);
        let options = options_using(state.clone(), record.id.clone(), record.revision, &client)
            .await
            .unwrap();
        assert!(options.requires_bootstrap_dns);
        assert_eq!(*client.calls.lock().unwrap(), ["status"]);
        for (revision, allow) in [(record.revision, false), (record.revision + 1, true)] {
            assert!(
                connect_with_input(
                    state.clone(),
                    record.id.clone(),
                    Some(WireGuardConnectInput {
                        dns: None,
                        expected_revision: revision,
                        allow_bootstrap_dns: allow,
                        destinations: None,
                        allow_lan: false,
                        allow_incoming: false,
                        other_vpns: Vec::new(),
                        app_rules: None,
                        apps: Vec::new(),
                        domains: None,
                    }),
                    &client
                )
                .await
                .is_err()
            );
        }
        assert!(
            client
                .calls
                .lock()
                .unwrap()
                .iter()
                .all(|call| *call == "status")
        );
        let status = connect_with_input(
            state,
            record.id,
            Some(WireGuardConnectInput {
                dns: None,
                expected_revision: record.revision,
                allow_bootstrap_dns: true,
                destinations: None,
                allow_lan: false,
                allow_incoming: false,
                other_vpns: Vec::new(),
                app_rules: None,
                apps: Vec::new(),
                domains: None,
            }),
            &client,
        )
        .await
        .unwrap();
        assert_eq!(status.connection.unwrap().phase, ConnectionPhase::Preparing);
        assert_eq!(
            client.calls.lock().unwrap().last(),
            Some(&"connect-bootstrap")
        );
    });
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
))]
#[test]
fn lab_connect_loads_secret_natively_and_recovery_needs_only_the_saved_session() {
    use mastervpn_core::connection::model::{FailureCode, ProtectionState};
    tauri::async_runtime::block_on(async {
        let (state, id) = profile();
        let client = Fake::new(true);
        let runtime = connect_using(state.clone(), id.clone(), &client)
            .await
            .unwrap();
        assert!(runtime.controller_available);
        assert_eq!(
            runtime.connection.as_ref().unwrap().phase,
            ConnectionPhase::Preparing
        );
        let serialized = serde_json::to_string(&runtime).unwrap();
        assert!(!serialized.contains("PrivateKey") && !serialized.contains("AQEBA"));
        let session = runtime.connection.unwrap().session.unwrap();
        state.lock().unwrap().profiles.delete(&id).unwrap();
        // Repeating an accepted request never needs another keychain unlock.
        assert_eq!(
            connect_using(state.clone(), id.clone(), &client)
                .await
                .unwrap()
                .connection
                .unwrap()
                .session
                .unwrap()
                .id,
            session.id
        );
        assert!(
            connect_using(state.clone(), Uuid::new_v4().to_string(), &client)
                .await
                .is_err()
        );
        {
            let mut snapshot = client.snapshot.lock().unwrap();
            snapshot.phase = ConnectionPhase::Failed;
            snapshot.protection = ProtectionState::Degraded;
            snapshot.cleanup_required = true;
            snapshot.failure = Some(FailureCode::CleanupIncomplete);
        }
        assert!(connect_using(state, id, &client).await.is_err());
        assert!(
            disconnect_using(Uuid::new_v4().to_string(), &client)
                .await
                .unwrap_err()
                .contains("changed")
        );
        let disconnected = disconnect_using(session.id.clone(), &client).await.unwrap();
        assert!(disconnected.connection.unwrap().session.is_none());
        assert!(disconnect_using(session.id, &client).await.is_ok());
        let calls = client.calls.lock().unwrap();
        assert_eq!(calls.iter().filter(|call| **call == "connect").count(), 1);
        assert_eq!(
            calls.iter().filter(|call| **call == "disconnect").count(),
            1
        );
    });
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
))]
#[test]
fn lab_build_still_refuses_readonly_controllers_and_unknown_profiles() {
    tauri::async_runtime::block_on(async {
        let (state, id) = profile();
        let readonly = Fake::new(false);
        assert!(
            connect_using(state.clone(), id, &readonly)
                .await
                .unwrap_err()
                .contains("diagnostics only")
        );
        let client = Fake::new(true);
        assert!(
            connect_using(state.clone(), "not-a-profile".into(), &client)
                .await
                .is_err()
        );
        assert!(
            connect_using(state, Uuid::new_v4().to_string(), &client)
                .await
                .is_err()
        );
        assert!(
            disconnect_using(Uuid::nil().to_string(), &client)
                .await
                .is_err()
        );
        assert!(
            client
                .calls
                .lock()
                .unwrap()
                .iter()
                .all(|call| *call == "status")
        );
    });
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
))]
#[test]
fn mismatched_controller_protocol_refuses_connect_before_loading_profile() {
    tauri::async_runtime::block_on(async {
        let (state, _) = profile();
        let mut client = Fake::new(true);
        client.protocols = vec![mastervpn_core::model::Protocol::OpenVPN];
        // A missing ID would fail profile loading if the capability gate were late.
        let error = connect_using(state, Uuid::new_v4().to_string(), &client)
            .await
            .unwrap_err();
        assert!(error.contains("requires a WireGuard controller"));
        assert_eq!(*client.calls.lock().unwrap(), ["status"]);
        // Cleanup remains protocol independent and does not load a local profile.
        let id = Uuid::new_v4().to_string();
        client.snapshot.lock().unwrap().session = Some(SessionIdentity {
            id: id.clone(),
            profile_id: Uuid::new_v4().to_string(),
            profile_revision: 1,
        });
        disconnect_using(id, &client).await.unwrap();
        assert_eq!(*client.calls.lock().unwrap(), ["status", "disconnect"]);
    });
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
))]
#[test]
fn an_unreadable_status_never_keeps_a_session_up() {
    tauri::async_runtime::block_on(async {
        let mut client = Fake::new(true);
        client.unreadable = true;
        let id = Uuid::new_v4().to_string();
        client.snapshot.lock().unwrap().session = Some(SessionIdentity {
            id: id.clone(),
            profile_id: Uuid::new_v4().to_string(),
            profile_revision: 1,
        });
        disconnect_using(id, &client).await.unwrap();
        assert_eq!(*client.calls.lock().unwrap(), ["disconnect"]);
        assert!(client.snapshot.lock().unwrap().session.is_none());
    });
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows, mobile),
    feature = "network"
))]
#[test]
fn deleting_a_profile_ends_the_session_that_the_phones_system_runs() {
    tauri::async_runtime::block_on(async {
        let (state, id) = profile();
        let mut record = state.lock().unwrap().profiles.record(&id).unwrap();
        let running = |profile_id: &str| {
            let client = Fake::new(true);
            *client.snapshot.lock().unwrap() = ConnectionSnapshot {
                phase: ConnectionPhase::Connected,
                session: Some(SessionIdentity {
                    id: Uuid::new_v4().to_string(),
                    profile_id: profile_id.into(),
                    profile_revision: 1,
                }),
                ..Default::default()
            };
            client
        };
        // The app's own tunnel holds nothing outside the app.
        let own = running(&id);
        end_system_session(&record, &own).await.unwrap();
        assert!(own.calls.lock().unwrap().is_empty());

        record.summary.protocol = Protocol::IKEv2;
        let system = running(&id);
        end_system_session(&record, &system).await.unwrap();
        assert_eq!(
            *system.calls.lock().unwrap(),
            ["status", "disconnect", "status"]
        );

        let other = running(&Uuid::new_v4().to_string());
        end_system_session(&record, &other).await.unwrap();
        assert_eq!(*other.calls.lock().unwrap(), ["status"]);

        let unreadable = Fake {
            unreadable: true,
            ..running(&id)
        };
        assert!(end_system_session(&record, &unreadable).await.is_err());
    });
}

/// A controller that takes its time to end a session.
#[cfg(feature = "network")]
struct Slow {
    inner: Fake,
    /// How many statuses still have the session.
    looks: Mutex<usize>,
    /// What the session comes to then.
    end: ConnectionSnapshot,
}

#[cfg(feature = "network")]
impl ControllerClient for Slow {
    async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
        let disconnects = matches!(command, Command::Disconnect { .. });
        let session = self.inner.snapshot.lock().unwrap().session.clone();
        if !disconnects && self.inner.calls.lock().unwrap().contains(&"disconnect") {
            let mut looks = self.looks.lock().unwrap();
            if *looks == 0 {
                *self.inner.snapshot.lock().unwrap() = self.end.clone();
            }
            *looks = looks.saturating_sub(1);
        }
        let status = self.inner.request(command).await?;
        if disconnects {
            *self.inner.snapshot.lock().unwrap() = ConnectionSnapshot {
                phase: ConnectionPhase::Disconnecting,
                session,
                ..Default::default()
            };
        }
        Ok(status)
    }
}

/// The phone's system has the sign-in until then.
#[cfg(feature = "network")]
#[tokio::test(start_paused = true)]
async fn a_profile_stays_until_the_system_has_let_go_of_its_session() {
    let (state, id) = profile();
    let mut record = state.lock().unwrap().profiles.record(&id).unwrap();
    record.summary.protocol = Protocol::IKEv2;
    let session = Some(SessionIdentity {
        id: Uuid::new_v4().to_string(),
        profile_id: id,
        profile_revision: 1,
    });
    let kept = ConnectionSnapshot {
        phase: ConnectionPhase::Failed,
        failure: Some(FailureCode::CleanupIncomplete),
        cleanup_required: true,
        session: session.clone(),
        ..Default::default()
    };
    for (looks, end, ends) in [
        (3, ConnectionSnapshot::default(), true),
        (3, kept, false),
        (usize::MAX, ConnectionSnapshot::default(), false),
    ] {
        let client = Slow {
            inner: Fake::new(true),
            looks: Mutex::new(looks),
            end,
        };
        *client.inner.snapshot.lock().unwrap() = ConnectionSnapshot {
            phase: ConnectionPhase::Connected,
            session: session.clone(),
            ..Default::default()
        };
        let result = end_system_session(&record, &client).await;
        assert_eq!(result.is_ok(), ends);
        let left = client.inner.snapshot.lock().unwrap().session.is_none();
        assert_eq!(left, ends);
        if ends {
            // Before it, three looks at a session that was still there.
            assert_eq!(*client.looks.lock().unwrap(), 0);
        }
    }
}

//! IKEv2 through the whole phone controller, with a client that says what the
//! test tells it to.
use super::*;
use crate::{
    Controller,
    mobile::{
        VpnRoute,
        tests::{
            FakeHost, OWNER, PROFILE, android, ask, assert_failed_cleanly, connected, controller,
            disconnect, failed, idle, pause_between_connects, snapshot, wait_for,
        },
    },
};
use mastervpn_core::{
    connection::model::{ConnectionPhase, ConnectionSnapshot},
    model::{DnsChoice, Protocol, UnavailableProtocol, UnavailableReason},
};
use mastervpn_ipc::{AppMode, Command, DomainSelection, ErrorCode, RemoteAccessInput, Reply};
use serde_json::{Value, json};
use std::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

const PASSWORD: &str = "correct horse";
const KEY: &str = "battery staple";
const ALL: &[&str] = &["0.0.0.0/0", "::/0"];

/// Android's client, as far as the controller sees it.
pub(crate) struct Client {
    pub(crate) state: SystemVpn,
    pub(crate) record: Option<SystemSession>,
    /// The settings of each start.
    settings: Vec<Value>,
    secrets: Vec<String>,
    calls: Vec<&'static str>,
    refuses: Option<HostFailure>,
    /// The system goes on with the session after it was told to stop.
    keeps_session: bool,
    refuses_to_stop: bool,
    /// Something is on record, and not what it is.
    unreadable_record: bool,
}

pub(crate) struct FakeClient(Mutex<Client>);

fn nothing() -> SystemVpn {
    SystemVpn {
        state: SystemVpnState::Disconnected,
        always_on: false,
        event: None,
        network: None,
    }
}

impl Default for FakeClient {
    fn default() -> Self {
        Self(Mutex::new(Client {
            state: nothing(),
            record: None,
            settings: Vec::new(),
            secrets: Vec::new(),
            calls: Vec::new(),
            refuses: None,
            keeps_session: false,
            refuses_to_stop: false,
            unreadable_record: false,
        }))
    }
}

impl FakeClient {
    pub(crate) fn told(&self) -> MutexGuard<'_, Client> {
        self.0.lock().unwrap()
    }
}

impl SystemIkev2 for FakeClient {
    fn start(&self, session: &SystemSession, settings: &Ikev2Settings) -> Result<(), HostFailure> {
        let mut client = self.told();
        client.calls.push("start");
        client.record = Some(session.clone());
        let json = settings.to_json()?;
        client.settings.push(serde_json::from_str(&json).unwrap());
        client.secrets.push(settings.secret().to_owned());
        if let Some(refusal) = client.refuses.clone() {
            return Err(refusal);
        }
        client.state.state = SystemVpnState::Connecting;
        Ok(())
    }
    fn state(&self) -> Result<SystemVpn, HostFailure> {
        Ok(self.told().state.clone())
    }
    fn stop(&self) -> Result<(), HostFailure> {
        let mut client = self.told();
        client.calls.push("stop");
        if client.refuses_to_stop {
            return Err(HostFailure::System("still there".into()));
        }
        if !client.keeps_session {
            client.state = nothing();
            client.record = None;
            client.unreadable_record = false;
        }
        Ok(())
    }
    fn left_behind(&self) -> Result<Option<SystemSession>, HostFailure> {
        let client = self.told();
        if client.unreadable_record {
            return Err(HostFailure::System("no session".into()));
        }
        Ok(client.record.clone())
    }
}

fn phone() -> Arc<FakeHost> {
    let host = android();
    host.system().no_ikev2 = None;
    host
}

fn document(ikev2: Value) -> Value {
    json!({
        "format": "mastervpn-remote-access", "version": 1, "protocol": "IKEv2",
        "server": "192.0.2.1", "ikev2": ikev2,
    })
}

fn with_password() -> Value {
    document(json!({ "auth": "eapMschapv2", "remoteId": "vpn.example.com" }))
}

fn input(document: &Value, destinations: &[&str]) -> RemoteAccessInput {
    let password = document["ikev2"]["auth"] == "eapMschapv2";
    let given = |text: &str| Zeroizing::new(if password { text.into() } else { String::new() });
    RemoteAccessInput {
        source: Zeroizing::new(document.to_string()),
        allow_bootstrap_dns: false,
        allow_legacy_crypto: false,
        allow_lan: false,
        allow_incoming: false,
        other_vpns: Vec::new(),
        app_rules: None,
        apps: Vec::new(),
        destinations: destinations.iter().map(|one| (*one).into()).collect(),
        domains: None,
        dns: None,
        username: given("alice"),
        password: given(PASSWORD),
        code: Zeroizing::default(),
    }
}

fn command(configuration: RemoteAccessInput) -> Command {
    Command::ConnectRemoteAccess {
        profile_id: PROFILE.into(),
        profile_revision: 3,
        configuration,
    }
}

async fn start(controller: &Controller, destinations: &[&str]) {
    let input = input(&with_password(), destinations);
    ask(controller, command(input)).await.unwrap();
}

fn network(addresses: &[&str], carried: &[&str], held: &[&str], dns: &[&str]) -> VpnNetwork {
    let routes = |all: &[&str], carried| -> Vec<VpnRoute> {
        let route = |one: &&str| VpnRoute {
            network: one.parse().unwrap(),
            carried,
        };
        all.iter().map(route).collect()
    };
    VpnNetwork {
        addresses: addresses.iter().map(|one| one.parse().unwrap()).collect(),
        routes: [routes(carried, true), routes(held, false)].concat(),
        dns_servers: dns.iter().map(|one| one.parse().unwrap()).collect(),
    }
}

/// Both families through the tunnel.
fn everything() -> VpnNetwork {
    let addresses = ["198.51.100.7/32", "2001:db8::7/128"];
    network(&addresses, ALL, &[], &["10.8.0.1"])
}

fn connect_with(host: &FakeHost, network: VpnNetwork) {
    let mut client = host.1.told();
    client.state.state = SystemVpnState::Connected;
    client.state.network = Some(network);
}

fn give_up(host: &FakeHost, event: SystemVpnEvent) {
    host.1.told().state = SystemVpn {
        state: SystemVpnState::Failed,
        event: Some(event),
        ..nothing()
    };
}

fn calls(host: &FakeHost) -> Vec<&'static str> {
    host.1.told().calls.clone()
}

async fn begun(host: &FakeHost) {
    let waiting = async {
        while !calls(host).contains(&"start") {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), waiting)
        .await
        .expect("the client is started");
}

async fn connected_session(host: &Arc<FakeHost>) -> Controller {
    let controller = controller(host);
    start(&controller, ALL).await;
    begun(host).await;
    connect_with(host, everything());
    wait_for(&controller, connected).await;
    controller
}

fn never_protected(snapshot: &ConnectionSnapshot) {
    assert_eq!(snapshot.protection, ProtectionState::Off);
    assert!(snapshot.statistics.is_none());
}

#[tokio::test]
async fn a_session_is_the_systems_and_claims_no_protection() {
    let host = phone();
    let controller = controller(&host);
    let status = ask(&controller, Command::Status {}).await.unwrap();
    assert!(status.supported_protocols.contains(&Protocol::IKEv2));

    start(&controller, ALL).await;
    begun(&host).await;
    let waiting = wait_for(&controller, |s| s.phase == ConnectionPhase::Authenticating).await;
    never_protected(&waiting);
    connect_with(&host, everything());
    let session = wait_for(&controller, connected).await;
    never_protected(&session);
    let known = host.1.told().record.clone().unwrap();
    assert_eq!(known.id.to_string(), session.session.unwrap().id);
    assert_eq!(
        (known.profile_id.as_str(), known.profile_revision),
        (PROFILE, 3)
    );
    // Longer than between two checks.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let later = snapshot(&controller).await;
    assert!(connected(&later));
    never_protected(&later);

    disconnect(&controller).await;
    wait_for(&controller, idle).await;
    assert_eq!(calls(&host), ["start", "stop"]);
    // The app never had a TUN.
    assert!(host.system().established.is_empty());
}

#[tokio::test]
async fn the_system_is_told_the_pinned_address_and_whom_it_must_prove() {
    let host = phone();
    let controller = controller(&host);
    start(&controller, &["10.0.0.0/24", "10.0.1.0/24"]).await;
    begun(&host).await;
    let settings = host.1.told().settings[0].clone();
    assert_eq!(settings["serverAddress"], "192.0.2.1");
    assert_eq!(
        settings["remoteId"],
        json!({ "kind": "name", "value": "vpn.example.com" })
    );
    assert_eq!(
        settings["auth"],
        json!({ "kind": "eapMschapv2", "username": "alice" })
    );
    assert_eq!(
        settings["selectors"],
        json!([{ "first": "10.0.0.0", "last": "10.0.1.255" }])
    );
    assert_eq!(settings["maxMtu"], 1360);
    assert_eq!(settings["caCertificate"], Value::Null);
}

/// Android's client needs an identity, and strongSwan takes the address too.
#[tokio::test]
async fn a_key_without_a_client_identity_goes_with_the_devices_address() {
    let host = phone();
    let controller = controller(&host);
    let with_key = document(json!({ "auth": "psk", "psk": KEY }));
    ask(&controller, command(input(&with_key, ALL)))
        .await
        .unwrap();
    begun(&host).await;
    let settings = host.1.told().settings[0].clone();
    assert_eq!(settings["auth"], json!({ "kind": "psk" }));
    assert_eq!(
        settings["localId"],
        json!({ "kind": "address", "value": "192.168.7.20" })
    );
    assert_eq!(
        settings["remoteId"],
        json!({ "kind": "address", "value": "192.0.2.1" })
    );
}

#[tokio::test]
async fn a_vpn_that_is_not_as_asked_for_is_stopped_and_deleted() {
    let ipv4 = &["198.51.100.7/32"];
    let cases = [
        // Narrower than the selection.
        (
            network(ipv4, &["0.0.0.0/1"], &["::/0"], &["10.8.0.1"]),
            FailureCode::PolicyVerificationFailed,
        ),
        // IPv6 leaves around the tunnel.
        (
            network(ipv4, &["0.0.0.0/0"], &[], &["10.8.0.1"]),
            FailureCode::PolicyVerificationFailed,
        ),
        (
            network(ipv4, &["0.0.0.0/0"], &["::/0"], &[]),
            FailureCode::DnsMissing,
        ),
    ];
    for (network, reason) in cases {
        let host = phone();
        let controller = controller(&host);
        start(&controller, ALL).await;
        begun(&host).await;
        connect_with(&host, network);
        let snapshot = wait_for(&controller, |s| connected(s) || failed(s)).await;
        assert_failed_cleanly(&snapshot, reason);
        assert_eq!(calls(&host), ["start", "stop"]);
    }
}

#[test]
fn only_the_sessions_own_routes_and_dns_pass_the_check() {
    use FailureCode::{DnsMissing, PolicyVerificationFailed as Refused};
    let ipv4 = &["198.51.100.7/32"][..];
    let split = &["10.20.0.0/16"][..];
    let held = &["::/0"][..];
    let inside = &["10.20.0.53"][..];
    let cases: &[(&[&str], VpnNetwork, Result<(), FailureCode>)] = &[
        (ALL, everything(), Ok(())),
        (
            ALL,
            network(ipv4, &["0.0.0.0/0"], held, &["10.8.0.1"]),
            Ok(()),
        ),
        (split, network(ipv4, split, held, inside), Ok(())),
        // The same network in halves, and the device's own address.
        (
            split,
            network(
                ipv4,
                &["10.20.0.0/17", "10.20.128.0/17", "198.51.100.7/32"],
                held,
                inside,
            ),
            Ok(()),
        ),
        // One of two DNS servers goes nowhere, which leaks nothing.
        (
            split,
            network(ipv4, split, held, &["10.20.0.53", "2001:db8::53"]),
            Ok(()),
        ),
        (
            split,
            network(ipv4, split, held, &["192.0.2.53"]),
            Err(Refused),
        ),
        // The second one would be asked around the tunnel.
        (
            split,
            network(ipv4, split, held, &["10.20.0.53", "192.0.2.53"]),
            Err(Refused),
        ),
        (
            split,
            network(ipv4, split, held, &["2001:db8::53"]),
            Err(Refused),
        ),
        (split, network(ipv4, split, held, &[]), Err(DnsMissing)),
        (
            split,
            network(ipv4, &["10.20.0.0/17"], held, inside),
            Err(Refused),
        ),
        // Wider than asked for.
        (
            split,
            network(ipv4, &["10.0.0.0/8"], held, inside),
            Err(Refused),
        ),
        (
            split,
            network(ipv4, split, &["::/0", "10.20.3.0/24"], inside),
            Err(Refused),
        ),
        (split, network(&[], split, held, inside), Err(Refused)),
        (
            split,
            network(&["2001:db8::7/128"], split, held, inside),
            Err(Refused),
        ),
    ];
    for (selection, network, expected) in cases {
        let networks: Vec<IpNet> = selection.iter().map(|one| one.parse().unwrap()).collect();
        let routes = RoutePlan::from_destinations(&networks).unwrap();
        let found = check(network, &routes).map_err(|(code, _)| code);
        assert_eq!(found, *expected, "{selection:?} {network:?}");
    }
}

#[tokio::test]
async fn a_refused_sign_in_is_not_tried_again() {
    let host = phone();
    let controller = controller(&host);
    start(&controller, ALL).await;
    begun(&host).await;
    give_up(
        &host,
        SystemVpnEvent::Ike {
            code: 24,
            recoverable: false,
        },
    );
    let snapshot = wait_for(&controller, failed).await;
    assert_failed_cleanly(&snapshot, FailureCode::AuthenticationRejected);
    assert_eq!(snapshot.retry_count, 0);
    pause_between_connects().await;
    let again = ask(&controller, command(input(&with_password(), ALL))).await;
    assert!(matches!(again, Err(ErrorCode::RecoveryRequired)));
    assert_eq!(calls(&host), ["start", "stop"]);
}

#[test]
fn the_systems_word_has_one_meaning() {
    const UNSETTLED: Standing = Standing::Unsettled(FailureCode::EngineFailed, "");
    use SystemVpnState::{Connected, Connecting, Disconnected, Failed};
    let routes = RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap()]).unwrap();
    let said = |state, event, network| SystemVpn {
        state,
        event,
        network,
        always_on: false,
    };
    let ike = |code, recoverable| Some(SystemVpnEvent::Ike { code, recoverable });
    let lost = |code, recoverable| Some(SystemVpnEvent::Network { code, recoverable });
    for (state, begun, expected) in [
        (said(Disconnected, None, None), false, UNSETTLED),
        (said(Disconnected, None, None), true, Standing::Ended),
        (
            said(Connecting, Some(SystemVpnEvent::Deactivated), None),
            true,
            Standing::Ended,
        ),
        (said(Connecting, None, None), true, Standing::Trying(None)),
        (
            said(Connecting, lost(1, true), None),
            true,
            Standing::Trying(Some(FailureCode::PeerUnreachable)),
        ),
        (said(Failed, None, None), true, UNSETTLED),
        // The reason is still to come.
        (said(Failed, lost(1, true), None), true, UNSETTLED),
        (
            said(Failed, ike(14, false), None),
            true,
            Standing::Failed(FailureCode::UnsupportedConfiguration),
        ),
        (
            said(Failed, lost(0, false), None),
            true,
            Standing::Failed(FailureCode::EndpointResolutionFailed),
        ),
        (said(Connected, None, None), true, UNSETTLED),
        // Android can say this after a loss.
        (
            said(
                Connected,
                lost(2, true),
                Some(network(&[], &[], ALL, &["10.8.0.1"])),
            ),
            true,
            Standing::Trying(Some(FailureCode::Transport)),
        ),
    ] {
        match (standing(&state, begun, &routes), expected) {
            (Standing::Unsettled(found, _), Standing::Unsettled(code, _)) => {
                assert_eq!(found, code, "{state:?}");
            }
            (found, expected) => assert_eq!(found, expected, "{state:?}"),
        }
        let always_on = SystemVpn {
            always_on: true,
            ..state
        };
        assert_eq!(
            standing(&always_on, begun, &routes),
            Standing::Failed(FailureCode::AlwaysOnVpn)
        );
    }
}

#[tokio::test]
async fn an_interruption_reconnects_without_stopping_the_systems_client() {
    let host = phone();
    let controller = connected_session(&host).await;
    let session = snapshot(&controller).await.session;
    let interruptions: [fn(&mut SystemVpn); 2] = [
        |state| state.state = SystemVpnState::Connecting,
        // As Android can have it.
        |state| state.network = Some(network(&["198.51.100.7/32"], &[], ALL, &["10.8.0.1"])),
    ];
    for interrupt in interruptions {
        interrupt(&mut host.1.told().state);
        let waiting = wait_for(&controller, |s| s.phase == ConnectionPhase::Reconnecting).await;
        never_protected(&waiting);
        assert_eq!(waiting.failure, Some(FailureCode::Transport));
        assert_eq!(waiting.session, session);
        connect_with(&host, everything());
        let back = wait_for(&controller, connected).await;
        assert_eq!((back.session, back.failure), (session.clone(), None));
    }
    assert_eq!(calls(&host), ["start"]);

    // It gives up at last.
    host.1.told().state.state = SystemVpnState::Connecting;
    wait_for(&controller, |s| s.phase == ConnectionPhase::Reconnecting).await;
    give_up(
        &host,
        SystemVpnEvent::Ike {
            code: 24,
            recoverable: false,
        },
    );
    let snapshot = wait_for(&controller, failed).await;
    assert_failed_cleanly(&snapshot, FailureCode::AuthenticationRejected);
    assert_eq!(calls(&host), ["start", "stop"]);
}

#[tokio::test]
async fn a_vpn_that_changes_while_connected_is_no_longer_connected() {
    let host = phone();
    let controller = connected_session(&host).await;
    let ipv4 = &["198.51.100.7/32"];
    connect_with(&host, network(ipv4, &["0.0.0.0/0"], &[], &["10.8.0.1"]));
    controller.vpn_revoked();
    let snapshot = wait_for(&controller, failed).await;
    assert_failed_cleanly(&snapshot, FailureCode::PolicyVerificationFailed);
    assert_eq!(calls(&host), ["start", "stop"]);
}

#[tokio::test]
async fn a_vpn_that_the_user_or_another_app_ends_is_over() {
    for event in [None, Some(SystemVpnEvent::Deactivated)] {
        let host = phone();
        let controller = connected_session(&host).await;
        {
            let mut client = host.1.told();
            client.state = SystemVpn { event, ..nothing() };
        }
        controller.vpn_revoked();
        wait_for(&controller, idle).await;
        assert!(calls(&host).contains(&"stop"));
        assert!(host.1.told().record.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_that_never_answers_fails_after_a_while() {
    let host = phone();
    let controller = controller(&host);
    start(&controller, ALL).await;
    let failed = async {
        loop {
            let snapshot = snapshot(&controller).await;
            if failed(&snapshot) {
                return snapshot;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    let snapshot = tokio::time::timeout(Duration::from_secs(90), failed)
        .await
        .unwrap();
    assert_failed_cleanly(&snapshot, FailureCode::PeerUnreachable);
    assert_eq!(calls(&host), ["start", "stop"]);
}

#[tokio::test]
async fn a_start_the_system_refuses_leaves_nothing() {
    for (refusal, reason) in [
        (
            HostFailure::NotPermitted,
            FailureCode::UnsupportedConfiguration,
        ),
        (
            HostFailure::AddedAuthorities,
            FailureCode::ServerAuthorityNeeded,
        ),
        (HostFailure::AlwaysOn, FailureCode::AlwaysOnVpn),
        (
            HostFailure::System("refused".into()),
            FailureCode::EngineFailed,
        ),
    ] {
        let host = phone();
        host.1.told().refuses = Some(refusal);
        let controller = controller(&host);
        start(&controller, ALL).await;
        let snapshot = wait_for(&controller, failed).await;
        assert_failed_cleanly(&snapshot, reason);
        assert_eq!(calls(&host), ["start", "stop"]);
        assert!(host.1.told().record.is_none());
    }
}

#[tokio::test]
async fn an_always_on_vpn_ends_the_session() {
    let host = phone();
    let controller = connected_session(&host).await;
    host.1.told().state.always_on = true;
    let snapshot = wait_for(&controller, failed).await;
    assert_failed_cleanly(&snapshot, FailureCode::AlwaysOnVpn);
    assert_eq!(calls(&host), ["start", "stop"]);
}

#[tokio::test]
async fn without_the_users_permission_the_system_is_told_nothing() {
    let host = phone();
    host.system().permitted = false;
    let controller = controller(&host);
    start(&controller, ALL).await;
    let snapshot = wait_for(&controller, failed).await;
    assert_failed_cleanly(&snapshot, FailureCode::UnsupportedConfiguration);
    assert!(host.1.told().settings.is_empty());
}

#[tokio::test]
async fn a_session_the_system_keeps_is_a_failed_cleanup() {
    let host = phone();
    let controller = connected_session(&host).await;
    host.1.told().keeps_session = true;
    disconnect(&controller).await;
    let snapshot = wait_for(&controller, failed).await;
    assert_eq!(snapshot.failure, Some(FailureCode::CleanupIncomplete));
    assert!(snapshot.cleanup_required);
    host.1.told().keeps_session = false;
    disconnect(&controller).await;
    wait_for(&controller, idle).await;
}

fn left_session() -> SystemSession {
    SystemSession {
        id: Uuid::new_v4(),
        profile_id: PROFILE.into(),
        profile_revision: 3,
    }
}

#[tokio::test]
async fn a_session_of_a_dead_process_is_shown_until_disconnect() {
    let host = phone();
    let left = left_session();
    host.1.told().record = Some(left.clone());
    connect_with(&host, everything());
    let controller = controller(&host);
    let shown = snapshot(&controller).await;
    assert_eq!(shown.phase, ConnectionPhase::Failed);
    assert_eq!(shown.failure, Some(FailureCode::CleanupIncomplete));
    assert!(shown.cleanup_required);
    never_protected(&shown);
    let session = shown.session.unwrap();
    assert_eq!(session.id, left.id.to_string());
    assert_eq!(
        (session.profile_id.as_str(), session.profile_revision),
        (PROFILE, 3)
    );
    // Untouched, and nothing else connects beside it.
    assert!(calls(&host).is_empty());
    let wireguard = crate::mobile::tests::connect(
        crate::mobile::tests::profile(crate::mobile::tests::BOTH_FAMILIES, 51820),
        None,
        false,
    );
    let refused = ask(&controller, wireguard).await;
    assert!(matches!(refused, Err(ErrorCode::Busy)));

    disconnect(&controller).await;
    wait_for(&controller, idle).await;
    assert_eq!(calls(&host), ["stop"]);
}

#[tokio::test]
async fn what_a_dead_process_left_without_a_session_is_deleted() {
    let host = phone();
    host.1.told().record = Some(left_session());
    let controller = controller(&host);
    assert!(idle(&snapshot(&controller).await));
    assert_eq!(calls(&host), ["stop"]);
    assert!(host.1.told().record.is_none());
}

/// Whatever is on record may still run, with the sign-in.
#[tokio::test]
async fn an_unreadable_record_counts_as_a_session_left_behind() {
    let host = phone();
    host.1.told().unreadable_record = true;
    connect_with(&host, everything());
    let first = controller(&host);
    assert!(idle(&snapshot(&first).await));
    assert_eq!(calls(&host), ["stop"]);
    assert_eq!(host.1.told().state, nothing());
}

#[tokio::test]
async fn a_failed_tidy_up_at_the_start_blocks_another_session() {
    use crate::mobile::tests::{BOTH_FAMILIES, connect, profile};
    for unreadable in [false, true] {
        let host = phone();
        {
            let mut client = host.1.told();
            client.refuses_to_stop = true;
            client.unreadable_record = unreadable;
            client.record = Some(left_session());
        }
        let controller = controller(&host);
        let shown = snapshot(&controller).await;
        assert_eq!(shown.failure, Some(FailureCode::CleanupIncomplete));
        assert!(shown.cleanup_required);
        never_protected(&shown);
        let wireguard = connect(profile(BOTH_FAMILIES, 51820), None, false);
        let refused = ask(&controller, wireguard).await;
        assert!(matches!(refused, Err(ErrorCode::Busy)));

        host.1.told().refuses_to_stop = false;
        disconnect(&controller).await;
        wait_for(&controller, idle).await;
        assert_eq!(calls(&host), ["stop", "stop"]);
    }
}

#[tokio::test]
async fn it_and_the_apps_own_vpn_exclude_each_other() {
    use crate::mobile::tests::{BOTH_FAMILIES, connect, profile};
    let host = phone();
    let controller = connected_session(&host).await;
    pause_between_connects().await;
    let wireguard = || connect(profile(BOTH_FAMILIES, 51820), None, false);
    let refused = ask(&controller, wireguard()).await;
    assert!(matches!(refused, Err(ErrorCode::Busy)));
    assert!(host.system().established.is_empty());
    disconnect(&controller).await;
    wait_for(&controller, idle).await;

    pause_between_connects().await;
    ask(&controller, wireguard()).await.unwrap();
    wait_for(&controller, |s| s.protection == ProtectionState::Blocking).await;
    pause_between_connects().await;
    let refused = ask(&controller, command(input(&with_password(), ALL))).await;
    assert!(matches!(refused, Err(ErrorCode::Busy)));
    assert_eq!(calls(&host), ["start", "stop"]);
}

#[tokio::test]
async fn what_the_client_cannot_do_is_refused_before_anything_starts() {
    let host = phone();
    let controller = controller(&host);
    let changed = |change: &dyn Fn(&mut RemoteAccessInput)| {
        let mut input = input(&with_password(), ALL);
        change(&mut input);
        input
    };
    let networks: Vec<String> = (0..17).map(|n| format!("10.{n}.0.0/24")).collect();
    let mut own_dns = with_password();
    own_dns["dnsServers"] = json!(["10.8.0.1"]);
    for (input, expected) in [
        (
            changed(&|input| {
                input.app_rules = Some(AppMode::Direct);
                input.apps = vec!["com.example.browser".into()];
            }),
            ErrorCode::AppRulesUnavailable,
        ),
        (
            changed(&|input| {
                input.domains = Some(DomainSelection {
                    tunnel: vec!["example.com".into()],
                    ..Default::default()
                });
            }),
            ErrorCode::InvalidProfile,
        ),
        (
            changed(&|input| {
                input.dns = Some(DnsChoice {
                    split: true,
                    ..Default::default()
                });
            }),
            ErrorCode::InvalidProfile,
        ),
        (
            changed(&|input| {
                input.dns = Some(DnsChoice {
                    block_app_dns: true,
                    ..Default::default()
                });
            }),
            ErrorCode::InvalidProfile,
        ),
        (
            changed(&|input| input.destinations = networks.clone()),
            ErrorCode::InvalidProfile,
        ),
        (input(&own_dns, ALL), ErrorCode::InvalidProfile),
    ] {
        assert_eq!(
            ask(&controller, command(input)).await.unwrap_err(),
            expected
        );
        pause_between_connects().await;
    }
    assert!(idle(&snapshot(&controller).await));
    assert!(calls(&host).is_empty());
}

#[tokio::test]
async fn a_system_without_a_client_says_why_and_refuses() {
    for reason in [
        UnavailableReason::NeedsSystemVersion { version: 14 },
        UnavailableReason::NotOnThisDevice,
    ] {
        let host = phone();
        host.system().no_ikev2 = Some(reason.clone());
        let controller = controller(&host);
        let status = ask(&controller, Command::Status {}).await.unwrap();
        assert!(!status.supported_protocols.contains(&Protocol::IKEv2));
        assert!(status.unavailable_protocols.contains(&UnavailableProtocol {
            protocol: Protocol::IKEv2,
            reason,
        }));
        let refused = ask(&controller, command(input(&with_password(), ALL))).await;
        assert!(matches!(refused, Err(ErrorCode::NetworkingUnavailable)));
        assert!(calls(&host).is_empty());
    }
}

#[tokio::test]
async fn the_log_has_no_secret_and_no_address() {
    let host = phone();
    let controller = controller(&host);
    let with_key = document(json!({ "auth": "psk", "psk": KEY }));
    for document in [with_password(), with_key] {
        host.1.told().calls.clear();
        ask(&controller, command(input(&document, ALL)))
            .await
            .unwrap();
        begun(&host).await;
        let ipv4 = &["198.51.100.177/32"];
        connect_with(&host, network(ipv4, ALL, &[], &["10.211.0.1"]));
        wait_for(&controller, failed).await;
        disconnect(&controller).await;
        wait_for(&controller, idle).await;
        pause_between_connects().await;
    }
    let settings = host.1.told().settings.clone();
    assert_eq!(host.1.told().secrets, [PASSWORD, KEY]);
    for settings in settings {
        let settings = settings.to_string();
        assert!(!settings.contains(PASSWORD) && !settings.contains(KEY));
    }
    let mut log = String::new();
    let mut after = None;
    loop {
        let read = controller.handle_in_app(Command::Logs { after }).await;
        let Ok(Reply::Logs(batch)) = read else {
            panic!("expected log records");
        };
        for record in &batch.records {
            log += &record.message;
            log.push('\n');
        }
        after = Some(batch.next.parse().unwrap());
        if !batch.more {
            break;
        }
    }
    assert!(log.contains("a network that was not selected is carried"));
    for secret in [
        PASSWORD,
        KEY,
        "vpn.example.com",
        "198.51.100.177",
        "10.211.0.1",
    ] {
        assert!(!log.contains(secret), "{secret} is in the log");
    }
}

/// The state machine lets an interrupted session of any adapter go on, so only
/// this one may report it.
#[test]
fn no_other_adapter_reports_an_interruption() {
    fn sources(directory: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                found.push(path);
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut all = Vec::new();
    sources(&root, &mut all);
    all.retain(|path| {
        let text = std::fs::read_to_string(path).unwrap();
        text.contains(concat!("Event::", "Interrupted"))
    });
    assert_eq!(all, [root.join("mobile/ikev2.rs")]);
}

#[test]
fn a_recovered_session_needs_an_owner() {
    let client = FakeClient::default();
    client.told().record = Some(left_session());
    client.told().state.state = SystemVpnState::Connecting;
    assert!(recover(&client, OWNER).is_some());
    client.told().record.as_mut().unwrap().profile_revision = 0;
    // Nobody could disconnect it.
    assert!(recover(&client, OWNER).is_none());
    assert_eq!(client.told().calls, ["stop"]);
}

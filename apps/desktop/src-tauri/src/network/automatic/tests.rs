use super::{runner::*, *};
use crate::{DesktopState, store::SystemKeychain, store::memory_keychain};
use mastervpn_core::{
    auto_connect::HOURLY_ATTEMPTS,
    connection::model::{ConnectionPhase, ProtectionState, SessionIdentity},
    import::parse_import,
    model::{AutoConnectInput, AutoConnectTraffic},
};
use mastervpn_ipc::{Command, ControllerStatus, client::ClientError};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;

const NOW: u64 = 1_800_000_000_000;

fn wireguard(server: &str) -> String {
    include_str!("../../../../../../tests/fixtures/wireguard-test.conf")
        .replace("vpn.example.com", server)
}

fn sstp(server: &str) -> String {
    serde_json::json!({
        "format": "mastervpn-remote-access", "version": 1, "protocol": "SSTP", "server": server,
    })
    .to_string()
}

fn openvpn_source(options: &str) -> String {
    let source = include_str!("../../../../../../experiments/openvpn/fixture.ovpn");
    format!("{options}\n{source}")
}

fn state() -> SharedState {
    memory_keychain::install();
    let db = rusqlite::Connection::open_in_memory().unwrap();
    Arc::new(Mutex::new(DesktopState {
        profiles: ProfileStore::new(db, SystemKeychain::for_tests()).unwrap(),
        pending: None,
    }))
}

fn profiles<T>(state: &SharedState, work: impl FnOnce(&mut Profiles) -> T) -> T {
    work(&mut state.lock().unwrap().profiles)
}

/// What the window sends for a profile of this protocol.
fn input(protocol: &Protocol, revision: u32) -> serde_json::Value {
    let mut input = serde_json::json!({
        "expectedRevision": revision,
        "allowBootstrapDns": false,
        "destinations": ["198.51.100.0/24"],
        "allowLan": true,
    });
    if *protocol == Protocol::OpenVPN {
        input["remote"] = 0.into();
    }
    let sign_ins = blanks(protocol);
    if !sign_ins.is_empty() {
        for blank in sign_ins {
            input[blank] = "".into();
        }
        input["rememberCredentials"] = false.into();
    }
    input
}

/// Where a request for this protocol could carry a sign-in.
fn blanks(protocol: &Protocol) -> &'static [&'static str] {
    match protocol {
        Protocol::WireGuard => &[],
        Protocol::OpenVPN => &[
            "username",
            "password",
            "response",
            "proxyUsername",
            "proxyPassword",
        ],
        _ => &["username", "password", "code"],
    }
}

fn choice(profile_id: &str) -> AutoConnectInput {
    AutoConnectInput {
        profile_id: profile_id.into(),
        traffic: AutoConnectTraffic::Selected,
        destinations: vec!["198.51.100.0/24".into()],
        allow_lan: true,
    }
}

/// Saves a profile and chooses it, as the window does.
fn save_and_choose(state: &SharedState, source: String) -> String {
    profiles(state, |profiles| {
        let profile = parse_import(source.into()).unwrap();
        let record = profiles.save("Office", &profile, true).unwrap();
        choose(profiles, Some(&choice(&record.id))).unwrap();
        let input = input(&record.summary.protocol, 1).to_string();
        store_input(profiles, &record.id, Some(&input)).unwrap();
        record.id
    })
}

fn signed_in(state: &SharedState) -> String {
    let id = save_and_choose(state, sstp("192.0.2.1"));
    profiles(state, |profiles| {
        profiles.remember_login(&id, "alice", "secret")
    })
    .unwrap();
    id
}

fn status(connection: ConnectionSnapshot) -> ControllerStatus {
    ControllerStatus {
        network_changes: 0,
        version: "test".into(),
        tunnel_available: true,
        supported_protocols: vec![Protocol::WireGuard, Protocol::OpenVPN, Protocol::SSTP],
        unavailable_protocols: Vec::new(),
        supported_features: Vec::new(),
        checks: Vec::new(),
        connection,
        lockdown: None,
        app_rules: None,
    }
}

/// What a session comes to the first time it is looked at.
#[derive(Clone, Copy)]
enum Fate {
    Connects,
    Fails(FailureCode),
    /// The same with the traffic blocked.
    FailsBlocking(FailureCode),
    ConnectsThenFails,
    /// The server asks for a code.
    Asks,
    /// The user connected the same profile a moment before.
    Joins,
}

/// A controller whose sessions meet the fates given, the last one for good.
struct Server {
    fates: Mutex<VecDeque<Fate>>,
    connection: Mutex<ConnectionSnapshot>,
    sent: Mutex<Vec<Command>>,
    /// The session a command ended last, and whether the user's Disconnect
    /// comes with it.
    disconnected: Mutex<Option<String>>,
    joined_by_user: Mutex<bool>,
    /// Told of each change, as a phone's own controller does.
    phone: Arc<FakePhone>,
}

impl Server {
    fn new(fates: impl IntoIterator<Item = Fate>) -> Arc<Self> {
        Self::of(FakePhone::new(), fates)
    }

    fn of(phone: Arc<FakePhone>, fates: impl IntoIterator<Item = Fate>) -> Arc<Self> {
        Arc::new(Self {
            fates: Mutex::new(fates.into_iter().collect()),
            connection: Mutex::default(),
            sent: Mutex::default(),
            disconnected: Mutex::default(),
            joined_by_user: Mutex::default(),
            phone,
        })
    }

    fn sessions(&self) -> usize {
        self.sent.lock().unwrap().len()
    }

    fn user_disconnects(&self) {
        *self.connection.lock().unwrap() = ConnectionSnapshot::default();
        self.phone.changed.notify_one();
    }

    fn start(&self, profile_id: String, profile_revision: u32) {
        *self.connection.lock().unwrap() = ConnectionSnapshot {
            session: Some(SessionIdentity {
                id: uuid::Uuid::new_v4().to_string(),
                profile_id,
                profile_revision,
            }),
            phase: ConnectionPhase::Preparing,
            ..Default::default()
        };
        if matches!(self.fates.lock().unwrap().front(), Some(Fate::Joins)) {
            self.connection.lock().unwrap().phase = ConnectionPhase::Authenticating;
        }
    }

    fn goes_on(&self) {
        let mut connection = self.connection.lock().unwrap();
        let mut fates = self.fates.lock().unwrap();
        let fate = match fates.len() {
            0 => return,
            1 => fates[0],
            _ if connection.phase == ConnectionPhase::Preparing => fates.pop_front().unwrap(),
            _ => return,
        };
        if connection.phase == ConnectionPhase::Preparing {
            self.phone.changed.notify_one();
        }
        match (connection.phase, fate) {
            (ConnectionPhase::Preparing, Fate::Connects) => {
                connection.phase = ConnectionPhase::Connected;
            }
            (ConnectionPhase::Preparing, Fate::Fails(failure)) => {
                connection.phase = ConnectionPhase::Failed;
                connection.failure = Some(failure);
            }
            (ConnectionPhase::Preparing, Fate::FailsBlocking(failure)) => {
                connection.phase = ConnectionPhase::Failed;
                connection.protection = ProtectionState::Blocking;
                connection.failure = Some(failure);
            }
            (ConnectionPhase::Preparing, Fate::Asks) => {
                connection.phase = ConnectionPhase::AwaitingAuthentication;
                connection.protection = ProtectionState::Blocking;
            }
            (ConnectionPhase::Preparing, Fate::ConnectsThenFails) => {
                connection.phase = ConnectionPhase::Failed;
                connection.protection = ProtectionState::Blocking;
                connection.failure = Some(FailureCode::PeerUnreachable);
                // As if the start of the session fell out of it.
                connection.history.truncated = true;
            }
            _ => {}
        }
    }
}

impl ControllerClient for Arc<Server> {
    async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
        match &command {
            Command::Status {} => {
                let shown = self.connection.lock().unwrap().clone();
                self.goes_on();
                return Ok(status(shown));
            }
            Command::Disconnect { session_id } => {
                *self.disconnected.lock().unwrap() = Some(session_id.clone());
                if *self.joined_by_user.lock().unwrap() {
                    *self.phone.disconnected.lock().unwrap() = Some(session_id.clone());
                }
                self.user_disconnects();
            }
            Command::Connect {
                profile_id,
                profile_revision,
                ..
            }
            | Command::ConnectOpenVpn {
                profile_id,
                profile_revision,
                ..
            }
            | Command::ConnectRemoteAccess {
                profile_id,
                profile_revision,
                ..
            } => {
                self.start(profile_id.clone(), *profile_revision);
                self.sent.lock().unwrap().push(command);
            }
            _ => panic!("not asked by a system start"),
        }
        Ok(status(self.connection.lock().unwrap().clone()))
    }
}

struct FakePhone {
    held: AtomicBool,
    online: AtomicBool,
    network: AtomicU32,
    /// The session the user disconnected.
    disconnected: Mutex<Option<String>>,
    notices: Mutex<Vec<Notice>>,
    changed: Notify,
}

impl FakePhone {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            held: true.into(),
            online: true.into(),
            network: 0.into(),
            disconnected: Mutex::default(),
            notices: Mutex::default(),
            changed: Notify::new(),
        })
    }

    fn moves(&self) {
        self.network.fetch_add(1, Ordering::Relaxed);
        self.changed.notify_one();
    }

    fn last(&self) -> Option<Notice> {
        self.notices.lock().unwrap().last().copied()
    }
}

impl Phone for Arc<FakePhone> {
    fn is_held(&self) -> bool {
        self.held.load(Ordering::Relaxed)
    }
    fn is_online(&self) -> bool {
        self.online.load(Ordering::Relaxed)
    }
    fn is_blocking(&self) -> bool {
        false
    }
    fn network_changes(&self) -> u32 {
        self.network.load(Ordering::Relaxed)
    }
    fn user_disconnected(&self, session_id: &str) -> bool {
        self.disconnected.lock().unwrap().as_deref() == Some(session_id)
    }
    fn show(&self, notice: Notice) {
        self.notices.lock().unwrap().push(notice);
    }
    async fn changed(&self) {
        self.changed.notified().await;
    }
}

/// The runner at work beside a test.
struct Start {
    server: Arc<Server>,
    phone: Arc<FakePhone>,
    running: tokio::task::JoinHandle<End>,
}

impl Start {
    fn new(state: &SharedState, fates: impl IntoIterator<Item = Fate>) -> Self {
        Self::on(state, fates, FakePhone::new())
    }

    fn on(
        state: &SharedState,
        fates: impl IntoIterator<Item = Fate>,
        phone: Arc<FakePhone>,
    ) -> Self {
        let server = Server::of(phone.clone(), fates);
        let running = tokio::spawn({
            let (state, server, phone) = (state.clone(), server.clone(), phone.clone());
            async move { run(&state, &server, &phone).await }
        });
        Self {
            server,
            phone,
            running,
        }
    }

    async fn after(&self, minutes: u64) {
        // In steps, as the work with the profiles takes no time of this clock.
        for _ in 0..minutes * 60 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            std::thread::sleep(Duration::from_micros(500));
        }
    }

    async fn until(&self, holds: impl Fn(&Self) -> bool) {
        for _ in 0..60 {
            if holds(self) {
                return;
            }
            self.after(1).await;
        }
        panic!("it did not come to that");
    }

    fn shows(&self, notice: Notice) -> bool {
        self.phone.last() == Some(notice)
    }

    async fn end(self) -> End {
        for _ in 0..60 {
            if self.running.is_finished() {
                return self.running.await.unwrap();
            }
            self.after(1).await;
        }
        panic!("it does not end");
    }
}

#[tokio::test]
async fn connects_the_chosen_profile_with_the_stored_traffic_and_login() {
    let state = state();
    let id = signed_in(&state);
    let server = Server::new([Fate::Connects]);
    connect(&state, &server, NOW).await.unwrap();
    let sent = server.sent.lock().unwrap();
    let [
        Command::ConnectRemoteAccess {
            profile_id,
            configuration,
            ..
        },
    ] = sent.as_slice()
    else {
        panic!("one Connect");
    };
    assert_eq!(*profile_id, id);
    assert_eq!(configuration.destinations, ["198.51.100.0/24"]);
    assert!(configuration.allow_lan);
    assert_eq!(configuration.username.as_str(), "alice");
    assert_eq!(configuration.password.as_str(), "secret");
    // The next start has it too.
    assert!(profiles(&state, |profiles| profiles
        .saved_login(&id)
        .unwrap()
        .is_some()));
}

#[tokio::test(start_paused = true)]
async fn openvpn_connects_with_both_saved_sign_ins_and_a_new_one_forgets_a_refusal() {
    let state = state();
    let proxy = "192.0.2.8:3128";
    let source = openvpn_source("http-proxy 192.0.2.8 3128 auto-nct");
    let id = save_and_choose(&state, source.replace("proto udp", "proto tcp"));
    needs_user(&state).await;
    profiles(&state, |profiles| {
        profiles.remember_login(&id, "alice", "secret").unwrap();
        // The proxy's is still missing.
        assert!(matches!(prepare(profiles), Err(NotConnected::User(_))));
        let saved = profiles.remember_proxy_login(&id, proxy, "bob", "through");
        saved.unwrap();
    });
    let server = Server::new([Fate::Connects]);
    connect(&state, &server, NOW).await.unwrap();
    {
        let sent = server.sent.lock().unwrap();
        let [Command::ConnectOpenVpn { configuration, .. }] = sent.as_slice() else {
            panic!("one Connect");
        };
        assert_eq!(configuration.destinations, ["198.51.100.0/24"]);
        assert_eq!(configuration.username.as_str(), "alice");
        assert_eq!(configuration.password.as_str(), "secret");
        assert_eq!(configuration.proxy_username.as_str(), "bob");
        assert_eq!(configuration.proxy_password.as_str(), "through");
        assert!(!configuration.allow_bootstrap_dns);
    }
    let saved = |profiles: &mut Profiles| profiles.saved_proxy_login(&id, proxy);
    assert!(profiles(&state, saved).unwrap().is_some());

    let refused_session = ConnectionSnapshot {
        session: Some(SessionIdentity {
            id: "one".into(),
            profile_id: id.clone(),
            profile_revision: 1,
        }),
        phase: ConnectionPhase::Failed,
        failure: Some(FailureCode::AuthenticationRejected),
        ..Default::default()
    };
    // The user signs in with another password for the server, then the proxy.
    for (password, proxy_password) in [("changed", ""), ("", "changed")] {
        observe(&state, &refused_session).await.unwrap();
        assert!(refused(&state).await.unwrap().is_some());
        let mut entered = input(&Protocol::OpenVPN, 1);
        entered["rememberCredentials"] = true.into();
        entered["username"] = "alice".into();
        entered["password"] = password.into();
        entered["proxyUsername"] = "bob".into();
        entered["proxyPassword"] = proxy_password.into();
        let entered = serde_json::from_value(entered).unwrap();
        let server = Server::new([Fate::Connects]);
        let sent = openvpn::connect_using(state.clone(), id.clone(), entered, &server);
        sent.await.unwrap();
        assert_eq!(refused(&state).await.unwrap(), None);
    }
}

#[tokio::test(start_paused = true)]
async fn an_openvpn_profile_that_asks_for_a_code_waits_for_the_user() {
    let state = state();
    let id = save_and_choose(&state, openvpn_source("static-challenge \"Code\" 1"));
    profiles(&state, |profiles| {
        profiles.remember_login(&id, "alice", "secret")
    })
    .unwrap();
    needs_user(&state).await;
}

/// Each start would have the server send another code.
#[tokio::test(start_paused = true)]
async fn a_start_whose_process_ends_at_a_question_is_the_last_until_the_user_connects() {
    let state = state();
    signed_in(&state);
    let start = Start::new(&state, [Fate::Asks]);
    start
        .until(|start| start.server.sessions() == 1 && start.shows(Notice::Connecting))
        .await;
    start.after(1).await;
    start.running.abort();

    let next = Start::new(&state, [Fate::Connects]);
    let server = next.server.clone();
    assert_eq!(next.end().await, End::NeedsUser);
    assert_eq!(server.sessions(), 0);

    // The user answers, in a session of their own.
    let mut answered = start.server.connection.lock().unwrap().clone();
    answered.phase = ConnectionPhase::Connected;
    observe(&state, &answered).await.unwrap();
    assert_eq!(refused(&state).await.unwrap(), None);
}

#[tokio::test]
async fn the_request_left_for_an_extension_is_the_one_the_app_would_send() {
    use mastervpn_ipc::{PROTOCOL_VERSION, Request, frame};
    let state = state();
    let id = signed_in(&state);
    let kept = request(&state, || Ok(status(ConnectionSnapshot::default())))
        .await
        .unwrap();
    let server = Server::new([Fate::Connects]);
    connect(&state, &server, NOW).await.unwrap();
    let text = |command| {
        frame::encode_body(&Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: 1,
            command,
        })
        .unwrap()
    };
    let kept = text(kept);
    assert_eq!(kept, text(server.sent.lock().unwrap().pop().unwrap()));
    // As the extension reads it.
    let read: Request = frame::decode(&kept).unwrap();
    assert!(matches!(
        read.command,
        Command::ConnectRemoteAccess { profile_id, .. } if profile_id == id
    ));

    // None is left of a profile that would need the user.
    profiles(&state, |profiles| profiles.forget_login(&id)).unwrap();
    let kept = request(&state, || Ok(status(ConnectionSnapshot::default()))).await;
    assert!(matches!(kept, Err(NotConnected::User(_))));
}

#[tokio::test]
async fn another_choice_or_sign_in_forgets_a_refusal() {
    let state = state();
    let id = signed_in(&state);
    let refusal = Some(FailureCode::AuthenticationRejected);
    let refused_once = |session: &str| ConnectionSnapshot {
        session: Some(SessionIdentity {
            id: session.into(),
            profile_id: id.clone(),
            profile_revision: 1,
        }),
        phase: ConnectionPhase::Failed,
        failure: refusal,
        ..Default::default()
    };
    observe(&state, &refused_once("one")).await.unwrap();
    assert_eq!(refused(&state).await.unwrap(), refusal);
    profiles(&state, |profiles| new_login(profiles, "another"));
    assert_eq!(refused(&state).await.unwrap(), refusal);
    profiles(&state, |profiles| new_login(profiles, &id));
    assert_eq!(refused(&state).await.unwrap(), None);

    observe(&state, &refused_once("two")).await.unwrap();
    assert_eq!(refused(&state).await.unwrap(), refusal);
    let choose = |choice: Option<AutoConnectInput>| {
        profiles(&state, |profiles| choose(profiles, choice.as_ref())).unwrap();
    };
    // Off, and on again.
    choose(None);
    choose(Some(choice(&id)));
    assert_eq!(refused(&state).await.unwrap(), None);

    observe(&state, &refused_once("three")).await.unwrap();
    let other = parse_import(wireguard("192.0.2.1").into()).unwrap();
    let other = profiles(&state, |profiles| profiles.save("Home", &other, true)).unwrap();
    choose(Some(choice(&other.id)));
    assert_eq!(refused(&state).await.unwrap(), None);
    // One for the last choice is not kept for the next.
    observe(&state, &refused_once("four")).await.unwrap();
    choose(Some(choice(&id)));
    assert_eq!(refused(&state).await.unwrap(), None);
}

#[tokio::test]
async fn other_traffic_for_the_same_profile_forgives_nothing() {
    let state = state();
    let id = signed_in(&state);
    let choose_again = |allow_lan| {
        profiles(&state, |profiles| {
            let choice = AutoConnectInput {
                allow_lan,
                ..choice(&id)
            };
            choose(profiles, Some(&choice)).unwrap();
            // What the window left was for the traffic before.
            assert!(profiles.system_start_input(&id).unwrap().is_none());
            let input = input(&Protocol::SSTP, 1).to_string();
            store_input(profiles, &id, Some(&input)).unwrap();
        });
    };
    let held = async || {
        let server = Server::new([Fate::Connects]);
        let held = connect(&state, &server, NOW).await;
        assert_eq!(server.sessions(), 0);
        held.map(drop)
    };
    for attempt in 0..HOURLY_ATTEMPTS {
        choose_again(attempt % 2 == 0);
        let server = Server::new([Fate::Connects]);
        connect(&state, &server, NOW).await.unwrap();
    }
    choose_again(false);
    assert_eq!(held().await, Err(NotConnected::Held(Hold::Attempts)));

    let failure = FailureCode::AuthenticationRejected;
    let refused = ConnectionSnapshot {
        session: Some(SessionIdentity {
            id: "session".into(),
            profile_id: id.clone(),
            profile_revision: 1,
        }),
        phase: ConnectionPhase::Failed,
        failure: Some(failure),
        ..Default::default()
    };
    observe(&state, &refused).await.unwrap();
    choose_again(true);
    let refused = Err(NotConnected::Held(Hold::Refused(failure)));
    assert_eq!(held().await, refused);
}

#[test]
fn a_choice_that_the_system_could_not_act_on_is_none() {
    let state = state();
    let id = signed_in(&state);
    profiles(&state, |profiles| {
        profiles.damage_sign_ins();
        assert!(choose(profiles, Some(&choice(&id))).is_err());
        assert!(profiles.auto_connect().unwrap().is_none());
        // Chosen after that it starts over.
        choose(profiles, Some(&choice(&id))).unwrap();
        assert!(profiles.auto_connect().unwrap().is_some());
        assert!(profiles.sign_ins().unwrap().is_some());
    });
}

#[tokio::test]
async fn the_request_of_another_profile_is_never_read() {
    let state = state();
    let id = signed_in(&state);
    profiles(&state, |profiles| {
        assert!(profiles.system_start_input(&id).unwrap().is_some());
        assert!(profiles.system_start_input("another").unwrap().is_none());
    });
}

/// The extension can have noted more since they were read.
#[tokio::test]
async fn unchanged_sign_ins_are_not_stored_again() {
    let state = state();
    let id = signed_in(&state);
    let writes = || profiles(&state, |profiles| profiles.writes());
    let before = writes();
    keep_sign_ins(&state).await.unwrap();
    assert_eq!(writes(), before);

    let edited = parse_import(sstp("192.0.2.2").into()).unwrap();
    profiles(&state, |profiles| profiles.update(&id, 1, &edited)).unwrap();
    let before = writes();
    keep_sign_ins(&state).await.unwrap();
    assert_eq!(writes(), before + 1);
}

async fn needs_user(state: &SharedState) {
    let server = Server::new([Fate::Connects]);
    let refused = connect(state, &server, NOW).await;
    assert!(
        matches!(refused, Err(NotConnected::User(_))),
        "{:?}",
        refused.err()
    );
    let start = Start::new(state, [Fate::Connects]);
    let server = start.server.clone();
    // Kotlin then says "Not connected".
    assert_eq!(start.end().await, End::NeedsUser);
    assert_eq!(server.sessions(), 0);
}

#[tokio::test(start_paused = true)]
async fn nothing_connects_without_a_choice_only_the_user_can_make() {
    // No profile.
    needs_user(&state()).await;

    // A password that is not saved.
    let state_ = state();
    save_and_choose(&state_, sstp("192.0.2.1"));
    needs_user(&state_).await;

    // A profile that was deleted.
    let state_ = state();
    let id = signed_in(&state_);
    profiles(&state_, |profiles| profiles.delete(&id)).unwrap();
    needs_user(&state_).await;
    assert!(profiles(&state_, |profiles| {
        profiles.system_start_input(&id).unwrap().is_none()
    }));

    // Routing that is no longer valid.
    let state_ = state();
    let id = signed_in(&state_);
    profiles(&state_, |profiles| store_input(profiles, &id, None)).unwrap();
    needs_user(&state_).await;

    // A profile edited since.
    let state_ = state();
    let id = signed_in(&state_);
    profiles(&state_, |profiles| {
        let profile = parse_import(sstp("192.0.2.2").into()).unwrap();
        profiles.update(&id, 1, &profile)
    })
    .unwrap();
    needs_user(&state_).await;
}

#[tokio::test(start_paused = true)]
async fn a_server_name_is_looked_up_only_with_the_standing_approval() {
    let state = state();
    let id = save_and_choose(&state, wireguard("vpn.example.com"));
    // The window's own word for it is not one.
    let mut claimed = input(&Protocol::WireGuard, 1);
    claimed["allowBootstrapDns"] = true.into();
    profiles(&state, |profiles| {
        store_input(profiles, &id, Some(&claimed.to_string()))
    })
    .unwrap();
    needs_user(&state).await;

    let names = ["vpn.example.com".to_owned()];
    profiles(&state, |profiles| profiles.approve_lookup(&id, &names)).unwrap();
    let server = Server::new([Fate::Connects]);
    connect(&state, &server, NOW).await.unwrap();
    assert!(matches!(
        server.sent.lock().unwrap().as_slice(),
        [Command::Connect {
            allow_bootstrap_dns: true,
            ..
        }]
    ));
}

#[test]
fn the_window_can_store_no_sign_in_and_nothing_for_another_profile() {
    let state = state();
    let id = signed_in(&state);
    let openvpn = save_and_choose(&state, openvpn_source(""));
    profiles(&state, |profiles| {
        for (id, protocol) in [(&id, Protocol::SSTP), (&openvpn, Protocol::OpenVPN)] {
            for field in blanks(&protocol) {
                let mut input = input(&protocol, 1);
                input[*field] = "secret".into();
                assert!(store_input(profiles, id, Some(&input.to_string())).is_err());
            }
            assert!(store_input(profiles, id, Some("{}")).is_err());
        }
        let other = parse_import(wireguard("192.0.2.1").into()).unwrap();
        let other = profiles.save("Home", &other, true).unwrap();
        let input = input(&Protocol::WireGuard, 1).to_string();
        assert!(store_input(profiles, &other.id, Some(&input)).is_err());
    });
}

#[tokio::test(start_paused = true)]
async fn a_refused_sign_in_is_not_tried_again_until_the_user_acts() {
    let state = state();
    let id = signed_in(&state);
    let refused = Fate::Fails(FailureCode::AuthenticationRejected);
    let start = Start::new(&state, [refused]);
    let server = start.server.clone();
    assert_eq!(start.end().await, End::NeedsUser);
    assert_eq!(server.sessions(), 1);
    let failure = Some(FailureCode::AuthenticationRejected);
    assert_eq!(super::refused(&state).await.unwrap(), failure);

    // The next start of the system, or of the phone, asks the server nothing.
    let start = Start::new(&state, [Fate::Connects]);
    let server = start.server.clone();
    assert_eq!(start.end().await, End::NeedsUser);
    assert_eq!(server.sessions(), 0);

    // The user connects it.
    let connected = ConnectionSnapshot {
        session: Some(SessionIdentity {
            id: "session".into(),
            profile_id: id.clone(),
            profile_revision: 1,
        }),
        phase: ConnectionPhase::Connected,
        ..Default::default()
    };
    observe(&state, &connected).await.unwrap();
    assert_eq!(super::refused(&state).await.unwrap(), None);
    let server = Server::new([Fate::Connects]);
    connect(&state, &server, NOW).await.unwrap();

    // One refused to the user counts too.
    let refused = ConnectionSnapshot {
        phase: ConnectionPhase::Failed,
        failure,
        ..connected
    };
    observe(&state, &refused).await.unwrap();
    assert_eq!(super::refused(&state).await.unwrap(), failure);
}

#[tokio::test]
async fn a_sign_in_memory_that_cannot_be_read_stops_the_start() {
    let state = state();
    let id = signed_in(&state);
    profiles(&state, |profiles| profiles.damage_sign_ins());
    // The user's own Connect goes on, also with another sign-in to save.
    let own: RemoteAccessConnectInput = serde_json::from_value({
        let mut input = input(&Protocol::SSTP, 1);
        input["username"] = "alice".into();
        input["password"] = "another".into();
        input["rememberCredentials"] = true.into();
        input
    })
    .unwrap();
    let server = Server::new([Fate::Connects]);
    remote_access::connect_using(state.clone(), id, own, &server)
        .await
        .unwrap();
    assert_eq!(server.sessions(), 1);

    let server = Server::new([Fate::Connects]);
    assert!(matches!(
        connect(&state, &server, NOW).await,
        Err(NotConnected::User(_))
    ));
    assert_eq!(server.sessions(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_session_the_user_made_first_is_not_the_systems() {
    let state = state();
    let id = signed_in(&state);
    // It is there before the Connect is sent, or when that arrives.
    let there = Server::new([]);
    there.start(id, 1);
    let taken = Err(NotConnected::Taken);
    assert_eq!(connect(&state, &there, NOW).await.map(drop), taken);
    assert_eq!(there.sessions(), 0);
    let joined = Server::new([Fate::Joins]);
    assert_eq!(connect(&state, &joined, NOW).await.map(drop), taken);

    let start = Start::new(&state, [Fate::Joins]);
    let server = start.server.clone();
    assert_eq!(start.end().await, End::Over);
    assert!(server.connection.lock().unwrap().session.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_block_is_not_given_up_for_an_attempt_that_cannot_be_made() {
    let state = state();
    let id = signed_in(&state);
    let failure = FailureCode::PeerUnreachable;
    let start = Start::new(&state, [Fate::FailsBlocking(failure)]);
    start.until(|start| start.shows(Notice::NotConnected)).await;
    let session = |start: &Start| start.server.connection.lock().unwrap().session.clone();
    let failed = session(&start);
    // As after an edit, until the window leaves another request.
    profiles(&state, |profiles| store_input(profiles, &id, None)).unwrap();
    let sessions = start.server.sessions();
    start.after(10).await;
    assert!(failed.is_some());
    assert_eq!(session(&start), failed);
    assert_eq!(start.server.sessions(), sessions);

    let input = input(&Protocol::SSTP, 1).to_string();
    profiles(&state, |profiles| store_input(profiles, &id, Some(&input))).unwrap();
    start.phone.changed.notify_one();
    start.after(1).await;
    assert_eq!(start.server.sessions(), sessions + 1);
}

#[tokio::test]
async fn the_attempts_of_an_hour_are_bounded() {
    let state = state();
    signed_in(&state);
    for _ in 0..HOURLY_ATTEMPTS {
        let server = Server::new([Fate::Connects]);
        connect(&state, &server, NOW).await.unwrap();
    }
    let server = Server::new([Fate::Connects]);
    let held = Err(NotConnected::Held(Hold::Attempts));
    assert_eq!(connect(&state, &server, NOW).await.map(drop), held);
}

#[tokio::test(start_paused = true)]
async fn an_unreachable_server_is_tried_a_few_times_and_again_on_another_network() {
    let state = state();
    signed_in(&state);
    let start = Start::new(&state, [Fate::Fails(FailureCode::PeerUnreachable)]);
    start.until(|start| start.server.sessions() == 4).await;
    start.after(20).await;
    assert_eq!(start.server.sessions(), 4);
    assert_eq!(start.phone.last(), Some(Notice::NotConnected));
    *start.server.fates.lock().unwrap() = [Fate::Connects].into();
    start.phone.moves();
    start.until(|start| start.shows(Notice::Connected)).await;
    assert_eq!(start.server.sessions(), 5);

    // The user ends the session, and it stays ended.
    start.server.user_disconnects();
    let server = start.server.clone();
    assert_eq!(start.end().await, End::Over);
    assert_eq!(server.sessions(), 5);
}

#[tokio::test(start_paused = true)]
async fn nothing_is_asked_of_the_server_without_a_network() {
    let state = state();
    signed_in(&state);
    let phone = FakePhone::new();
    phone.online.store(false, Ordering::Relaxed);
    let start = Start::on(&state, [Fate::Connects], phone);
    start.after(60).await;
    assert_eq!(start.server.sessions(), 0);
    assert_eq!(start.phone.last(), Some(Notice::NotConnected));
    start.phone.online.store(true, Ordering::Relaxed);
    start.phone.moves();
    start.until(|start| start.server.sessions() == 1).await;
}

#[tokio::test(start_paused = true)]
async fn the_traffic_of_a_session_that_worked_stays_blocked() {
    let state = state();
    signed_in(&state);
    let start = Start::new(&state, [Fate::ConnectsThenFails]);
    start.until(|start| start.shows(Notice::NotConnected)).await;
    start.after(60).await;
    assert_eq!(start.server.sessions(), 1);
    assert!(start.server.connection.lock().unwrap().session.is_some());
    assert_eq!(start.phone.last(), Some(Notice::NotConnected));
}

#[tokio::test(start_paused = true)]
async fn a_refused_session_stays_with_its_block_and_its_reason() {
    let state = state();
    signed_in(&state);
    let failure = FailureCode::AuthenticationRejected;
    let start = Start::new(&state, [Fate::FailsBlocking(failure)]);
    start.until(|start| start.shows(Notice::NotConnected)).await;
    start.after(60).await;
    start.phone.moves();
    start.after(60).await;
    assert_eq!(start.server.sessions(), 1);
    let shown = start.server.connection.lock().unwrap().failure;
    assert_eq!(shown, Some(failure));
    assert_eq!(start.phone.last(), Some(Notice::NotConnected));

    // The user clears it.
    start.server.user_disconnects();
    assert_eq!(start.end().await, End::Over);
}

/// Runs until the start has ended a failed session for its next one, and
/// returns the ended session's name.
async fn after_its_own_disconnect(start: &Start) -> String {
    start
        .until(|start| start.server.disconnected.lock().unwrap().is_some())
        .await;
    start.server.disconnected.lock().unwrap().clone().unwrap()
}

#[tokio::test(start_paused = true)]
async fn the_users_disconnect_counts_also_when_it_meets_the_starts_own() {
    let state = state();
    signed_in(&state);
    let fails = Fate::Fails(FailureCode::PeerUnreachable);
    // In the same moment: the start's own reaches the controller first.
    let start = Start::new(&state, [fails, Fate::Connects]);
    *start.server.joined_by_user.lock().unwrap() = true;
    assert_eq!(start.end().await, End::Over);

    // A moment later, when the next session is already there.
    let start = Start::new(&state, [fails, Fate::Connects]);
    let ended = after_its_own_disconnect(&start).await;
    start.until(|start| start.server.sessions() == 2).await;
    *start.phone.disconnected.lock().unwrap() = Some(ended);
    start.phone.changed.notify_one();
    let server = start.server.clone();
    assert_eq!(start.end().await, End::Over);
    assert_eq!(server.sessions(), 2);
    assert!(server.connection.lock().unwrap().session.is_none());
}

#[tokio::test(start_paused = true)]
async fn the_start_ends_with_the_systems_hold_and_for_a_session_of_the_users() {
    let state = state();
    signed_in(&state);
    let start = Start::new(&state, [Fate::Connects]);
    start.until(|start| start.shows(Notice::Connected)).await;
    start.phone.held.store(false, Ordering::Relaxed);
    assert_eq!(start.end().await, End::Over);

    let server = Server::new([Fate::Connects]);
    server.start("another".into(), 1);
    let phone = FakePhone::new();
    assert_eq!(run(&state, &server, &phone).await, End::Over);
    assert_eq!(server.sessions(), 0);
}

/// Against the controller a phone runs, whose system is a fake.
#[cfg(all(target_os = "linux", feature = "phone-controller"))]
mod controller {
    use super::*;
    use mastervpn_core::remote_access::Platform;
    use mastervpn_service::{
        Controller,
        mobile::{HostFailure, Trust, Tun, TunDescriptor, TunnelHost, TunnelSettings, Underlying},
    };
    use std::os::{fd::RawFd, unix::net::UnixDatagram};

    #[derive(Default)]
    struct Host {
        applied: Mutex<Option<TunnelSettings>>,
        apps: Mutex<Option<UnixDatagram>>,
    }

    impl TunnelHost for Host {
        fn profile_platform(&self) -> Platform {
            Platform::Android
        }
        fn permitted(&self) -> bool {
            true
        }
        fn sets_apps_apart(&self) -> bool {
            true
        }
        fn configures_ipv6(&self, settings: &TunnelSettings) -> bool {
            settings.carries_ipv6()
        }
        fn establish(&self, settings: &TunnelSettings) -> Result<Tun, HostFailure> {
            let (apps, controller) = UnixDatagram::pair().unwrap();
            *self.apps.lock().unwrap() = Some(apps);
            *self.applied.lock().unwrap() = Some(settings.clone());
            Ok(Tun {
                descriptor: TunDescriptor::Owned(controller.into()),
                family_header: false,
            })
        }
        fn protect(&self, _: RawFd) -> bool {
            true
        }
        fn applied(&self) -> Option<TunnelSettings> {
            self.applied.lock().unwrap().clone()
        }
        fn underlying(&self) -> Result<Underlying, HostFailure> {
            Ok(Underlying {
                online: true,
                ..Default::default()
            })
        }
        fn system_trust(&self) -> Result<Trust, HostFailure> {
            Err(HostFailure::System("no store".into()))
        }
        fn release(&self) {
            *self.applied.lock().unwrap() = None;
        }
    }

    struct InApp(Controller);
    impl ControllerClient for InApp {
        async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
            let reply = self.0.handle_in_app(command).await?;
            reply.into_status().ok_or(ClientError::InvalidResponse)
        }
    }

    #[tokio::test]
    async fn a_system_start_puts_the_stored_traffic_of_the_chosen_profile_in_force() {
        let state = state();
        let id = save_and_choose(&state, wireguard("192.0.2.1"));
        let host = Arc::new(Host::default());
        let client = InApp(Controller::in_app(host.clone()).unwrap());
        let session = connect(&state, &client, NOW).await.unwrap();
        assert_eq!(session.profile_id, id);
        let settings = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(settings) = host.applied() {
                    return settings;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the tunnel is set up");
        let settings = serde_json::to_value(settings).unwrap();
        // Beside the profile's DNS server.
        assert_eq!(
            settings["routes"],
            serde_json::json!(["10.8.0.1/32", "198.51.100.0/24"])
        );

        let session_id = session.id;
        client
            .request(Command::Disconnect { session_id })
            .await
            .unwrap();
    }
}

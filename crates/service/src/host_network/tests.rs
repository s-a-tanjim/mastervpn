use super::{
    fields::{Section, Settings, Wire},
    gate::Permit,
    manager::{Origin, Pending, Profile},
    *,
};
use crate::linux::polkit::CALLER_START;
use mastervpn_core::host_edit::{HostEditField, HostIpEdit, HostStaticRoute, UNLOCK_SECONDS};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};
use zbus::zvariant::{OwnedValue, Value};

const OFFICE: &str = "0b9a6a0e-6f4c-4f0e-9d5e-3f1c2a7b8c01";
const LAB: &str = "0b9a6a0e-6f4c-4f0e-9d5e-3f1c2a7b8c02";
const TUNNEL: &str = "0b9a6a0e-6f4c-4f0e-9d5e-3f1c2a7b8c03";

fn value(value: impl Into<Value<'static>>) -> OwnedValue {
    value.into().try_to_owned().unwrap()
}

fn section(entries: Vec<(&str, OwnedValue)>) -> Section {
    entries
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect()
}

type Entry = HashMap<String, Value<'static>>;

fn entry(entries: Vec<(&str, Value<'static>)>) -> Entry {
    entries
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect()
}

fn ipv4_number(address: &str) -> u32 {
    let address: std::net::Ipv4Addr = address.parse().unwrap();
    u32::from_ne_bytes(address.octets())
}

/// The shape NetworkManager 1.46 answers `GetSettings` with for a Wi-Fi
/// connection: every setting in its old and new spelling, no secrets.
fn captured(id: &str, name: &str) -> Wire {
    let route = |rest: Vec<(&'static str, Value<'static>)>| {
        let mut route = entry(vec![("prefix", Value::U32(16))]);
        route.extend(entry(rest));
        route
    };
    HashMap::from([
        (
            "connection".into(),
            section(vec![
                ("id", value(name.to_owned())),
                ("uuid", value(id.to_owned())),
                ("type", value("802-11-wireless")),
                ("permissions", value(Vec::<String>::new())),
            ]),
        ),
        (
            "802-11-wireless".into(),
            section(vec![("ssid", value(b"Example".to_vec()))]),
        ),
        (
            "802-11-wireless-security".into(),
            section(vec![
                ("key-mgmt", value("wpa-psk")),
                ("psk-flags", value(1u32)),
            ]),
        ),
        (
            "ipv4".into(),
            section(vec![
                ("method", value("auto")),
                (
                    "address-data",
                    value(vec![entry(vec![
                        ("address", "192.0.2.77".into()),
                        ("prefix", Value::U32(24)),
                        ("label", "eth0:1".into()),
                    ])]),
                ),
                (
                    "addresses",
                    value(vec![vec![ipv4_number("192.0.2.77"), 24, 0]]),
                ),
                (
                    "route-data",
                    value(vec![
                        route(vec![
                            ("dest", "10.1.0.0".into()),
                            ("next-hop", "192.0.2.1".into()),
                        ]),
                        route(vec![
                            ("dest", "10.2.0.0".into()),
                            ("metric", Value::U32(50)),
                            ("table", Value::U32(100)),
                            ("onlink", Value::Bool(true)),
                        ]),
                    ]),
                ),
                (
                    "routes",
                    value(vec![vec![
                        ipv4_number("10.1.0.0"),
                        16,
                        ipv4_number("192.0.2.1"),
                        0,
                    ]]),
                ),
                ("dns", value(vec![ipv4_number("203.0.113.53")])),
                ("dns-data", value(vec!["203.0.113.53".to_owned()])),
                ("dns-search", value(vec!["example.com".to_owned()])),
                ("dhcp-client-id", value("kept")),
            ]),
        ),
        (
            "ipv6".into(),
            section(vec![
                ("method", value("auto")),
                ("addr-gen-mode", value(1i32)),
                ("route-metric", value(600i64)),
            ]),
        ),
    ])
}

fn copy(wire: &Wire) -> Wire {
    wire.iter()
        .map(|(name, section)| {
            let section = section
                .iter()
                .map(|(key, value)| (key.clone(), value.try_clone().unwrap()))
                .collect();
            (name.clone(), section)
        })
        .collect()
}

struct Saved {
    wire: Wire,
    /// What its device runs with, while it is active.
    applied: Option<Wire>,
    origin: Origin,
}

#[derive(Default)]
struct World {
    connections: BTreeMap<String, Saved>,
    stopped: bool,
    /// Where a connection is in use, if not on `wlan0`.
    interfaces: HashMap<String, String>,
    /// Updates of this connection are refused.
    refuses: Option<String>,
    updates: usize,
    /// Called at every update.
    observe: Option<Box<dyn Fn() + Send>>,
}

impl World {
    fn set(&mut self, id: &str, edit: impl Fn(&mut Section)) {
        let saved = self.connections.get_mut(id).unwrap();
        edit(saved.wire.get_mut("ipv4").unwrap());
    }

    fn fields(&self, id: &str) -> Fields {
        Settings::new(copy(&self.connections[id].wire)).fields()
    }

    fn applied(&self, id: &str) -> Fields {
        Settings::new(copy(self.connections[id].applied.as_ref().unwrap())).fields()
    }
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<World>>);

impl Fake {
    fn world(&self) -> MutexGuard<'_, World> {
        self.0.lock().unwrap()
    }

    fn answer<T>(
        &self,
        work: impl FnOnce(&mut World) -> Result<T, HostError>,
    ) -> Pending<'_, Result<T, HostError>>
    where
        T: Send + 'static,
    {
        let mut world = self.world();
        let result = if world.stopped {
            Err(HostError::Unavailable)
        } else {
            work(&mut world)
        };
        Box::pin(std::future::ready(result))
    }
}

fn profile_of(saved: &Saved) -> Profile {
    Profile {
        settings: Settings::new(copy(&saved.wire)),
        origin: saved.origin,
    }
}

impl Manager for Fake {
    fn running(&self) -> Pending<'_, bool> {
        let running = !self.world().stopped;
        Box::pin(std::future::ready(running))
    }

    fn active(&self) -> Pending<'_, Result<Vec<Active>, HostError>> {
        self.answer(|world| {
            Ok(world
                .connections
                .iter()
                .filter(|(_, saved)| saved.applied.is_some())
                .map(|(id, saved)| Active {
                    profile: profile_of(saved),
                    interface: world
                        .interfaces
                        .get(id)
                        .map_or("wlan0", String::as_str)
                        .into(),
                    addresses: vec!["192.0.2.20/24".parse().unwrap()],
                })
                .collect())
        })
    }

    fn profiles(&self) -> Pending<'_, Result<Vec<Profile>, HostError>> {
        self.answer(|world| Ok(world.connections.values().map(profile_of).collect()))
    }

    fn routing(&self) -> Pending<'_, serde_json::Value> {
        Box::pin(std::future::ready(serde_json::json!({ "rules4": [] })))
    }

    fn profile<'a>(&'a self, id: &'a str) -> Pending<'a, Result<Profile, HostError>> {
        self.answer(|world| {
            let saved = world.connections.get(id).ok_or(HostError::Gone)?;
            Ok(profile_of(saved))
        })
    }

    fn update<'a>(&'a self, id: &'a str, settings: Settings) -> Pending<'a, Result<(), HostError>> {
        self.answer(|world| {
            if let Some(observe) = &world.observe {
                observe();
            }
            if world.refuses.as_deref() == Some(id) {
                return Err(HostError::Refused);
            }
            world.updates += 1;
            let saved = world.connections.get_mut(id).ok_or(HostError::Gone)?;
            saved.wire = settings.into_wire();
            saved.origin = Origin::Disk;
            Ok(())
        })
    }

    fn reapply<'a>(
        &'a self,
        id: &'a str,
        fields: &'a Fields,
    ) -> Pending<'a, Result<(), HostError>> {
        self.answer(|world| {
            let saved = world.connections.get_mut(id).ok_or(HostError::Gone)?;
            if let Some(applied) = saved.applied.take() {
                let mut settings = Settings::new(applied);
                settings.set(fields).unwrap();
                saved.applied = Some(settings.into_wire());
            }
            Ok(())
        })
    }
}

/// Allows a caller while `allows`, on the password entry `entry`.
#[derive(Clone)]
struct FakeGate {
    allows: Arc<AtomicBool>,
    entry: Arc<Mutex<Option<String>>>,
    exited: Arc<AtomicBool>,
}

impl Gate for FakeGate {
    fn permit(&self, caller: Caller) -> Pending<'_, Option<Permit>> {
        let allowed = caller.uid == 0 || self.allows.load(Ordering::SeqCst);
        let temporary = self.entry.lock().unwrap().clone();
        Box::pin(std::future::ready(allowed.then_some(Permit { temporary })))
    }

    fn alive(&self, _: Caller) -> bool {
        !self.exited.load(Ordering::SeqCst)
    }
}

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("mastervpn-host-{}", Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn store(&self) -> Store {
        Store::new(&self.0, fs::metadata(&self.0).unwrap().uid())
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join("host-network").join(name)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Lab {
    host: HostNetwork,
    manager: Fake,
    gate: FakeGate,
    engaged: Arc<AtomicBool>,
    directory: Directory,
}

const APP: (u32, u32, u64) = (1000, 10, 7);
const ROOT: (u32, u32, u64) = (0, 11, 7);

impl Lab {
    fn new() -> Self {
        let manager = Fake::default();
        for (id, name) in [(OFFICE, "Office"), (LAB, "Lab\u{202e}\n")] {
            let wire = captured(id, name);
            manager.world().connections.insert(
                id.into(),
                Saved {
                    applied: Some(copy(&wire)),
                    wire,
                    origin: Origin::Disk,
                },
            );
        }
        Self::on(manager, Directory::new())
    }

    fn on(manager: Fake, directory: Directory) -> Self {
        let gate = FakeGate {
            allows: Arc::new(AtomicBool::new(true)),
            entry: Arc::default(),
            exited: Arc::default(),
        };
        let engaged = Arc::new(AtomicBool::new(false));
        let start = tokio::time::Instant::now();
        let host = HostNetwork::with(Shared {
            manager: Box::new(manager.clone()),
            gate: Box::new(gate.clone()),
            store: directory.store(),
            clock: Box::new(move || Duration::from_secs(1000) + start.elapsed()),
            engaged: Box::new({
                let engaged = engaged.clone();
                move || engaged.load(Ordering::SeqCst)
            }),
            connect: Arc::default(),
            working: tokio::sync::Mutex::default(),
            state: Mutex::default(),
            wake: Notify::new(),
            attempts: watch::Sender::new(0),
        });
        Self {
            host,
            manager,
            gate,
            engaged,
            directory,
        }
    }

    async fn ask(
        &self,
        (uid, pid, started): (u32, u32, u64),
        request: HostNetworkRequest,
    ) -> Result<Reply, ErrorCode> {
        let peer = Peer {
            uid,
            pid: Some(pid),
        };
        CALLER_START
            .scope(Some(started), self.host.handle(peer, request))
            .await
    }

    async fn state(&self, request: HostNetworkRequest) -> Result<HostEditState, ErrorCode> {
        match self.ask(APP, request).await? {
            Reply::HostNetwork(state) => Ok(*state),
            _ => panic!("wrong reply"),
        }
    }

    async fn unlock(&self) {
        self.state(HostNetworkRequest::Unlock {}).await.unwrap();
    }

    async fn preview(&self, connections: Vec<HostConnectionChange>) -> HostEditPreview {
        match self
            .ask(APP, HostNetworkRequest::Preview { connections })
            .await
        {
            Ok(Reply::HostPreview(preview)) => *preview,
            _ => panic!("wrong reply"),
        }
    }

    async fn apply(&self, connections: Vec<HostConnectionChange>) -> PendingHostEdit {
        let review = self.preview(connections).await.review.unwrap();
        let state = self
            .state(HostNetworkRequest::Apply { review })
            .await
            .unwrap();
        state.pending.unwrap()
    }

    fn routes(&self, id: &str) -> Vec<String> {
        let shown = Settings::new(copy(&self.manager.world().connections[id].wire))
            .shown(false)
            .unwrap();
        let routes = shown.values.routes.into_iter();
        routes.map(|route| route.destination).collect()
    }
}

fn edit() -> HostIpEdit {
    Settings::new(captured(OFFICE, "Office"))
        .shown(false)
        .unwrap()
        .values
}

/// A change that adds one route to a connection.
fn route_to(id: &str, destination: &str) -> HostConnectionChange {
    let mut edit = edit();
    edit.routes.push(HostStaticRoute {
        destination: destination.into(),
        gateway: Some("192.0.2.1".into()),
        metric: None,
    });
    HostConnectionChange {
        id: id.into(),
        ipv4: Some(edit),
        ipv6: None,
    }
}

#[test]
fn a_captured_connection_is_read_as_it_is_shown() {
    let settings = Settings::new(captured(OFFICE, "Office"));
    assert!(settings.editable());
    let shown = settings.shown(false).unwrap();
    assert_eq!(shown.values.routes.len(), 1);
    assert_eq!(shown.values.routes[0].destination, "10.1.0.0/16");
    assert_eq!(shown.values.routes[0].gateway.as_deref(), Some("192.0.2.1"));
    // A route with options is shown, not edited.
    assert_eq!(shown.fixed_routes[0].destination, "10.2.0.0/16");
    assert_eq!(shown.values.dns_servers, ["203.0.113.53"]);
    assert_eq!(shown.values.search_domains, ["example.com"]);
    assert_eq!(shown.values.metric, None);
    assert!(!shown.fixed_gateway);
    assert_eq!(settings.shown(true).unwrap().values.metric, Some(600));

    // Older daemons spell DNS servers as numbers and bytes only.
    let mut old = captured(OFFICE, "Office");
    old.get_mut("ipv4").unwrap().remove("dns-data");
    let server: std::net::Ipv6Addr = "2001:db8::53".parse().unwrap();
    let ipv6 = old.get_mut("ipv6").unwrap();
    ipv6.insert("dns".into(), value(vec![server.octets().to_vec()]));
    let old = Settings::new(old);
    assert_eq!(
        old.shown(false).unwrap().values.dns_servers,
        ["203.0.113.53"]
    );
    assert_eq!(
        old.shown(true).unwrap().values.dns_servers,
        ["2001:db8::53"]
    );
}

#[test]
fn a_change_writes_its_own_settings_and_leaves_every_other() {
    let current = Settings::new(captured(OFFICE, "Office")).fields();
    let mut edit = edit();
    edit.routes.clear();
    edit.metric = Some(50);
    edit.dns_servers = vec!["198.51.100.53".into()];
    let wanted = Fields {
        ipv4: Some(current.ipv4.as_ref().unwrap().edited(&edit)),
        ipv6: current.ipv6.clone(),
    };
    let (before, after) = Fields::difference(&current, &wanted);
    assert_eq!(after.kinds(), "IPv4 routes, metric, DNS servers");
    let mut settings = Settings::new(captured(OFFICE, "Office"));
    settings.set(&after).unwrap();
    let written = settings.into_wire();
    let original = captured(OFFICE, "Office");

    for (name, section) in &original {
        if name != "ipv4" {
            assert_eq!(&written[name], section, "{name}");
        }
    }
    let ipv4 = &written["ipv4"];
    // The older spellings would win over the newer ones, and lose options.
    for older in ["addresses", "routes", "dns-data"] {
        assert!(!ipv4.contains_key(older), "{older}");
    }
    for kept in ["method", "address-data", "dns-search", "dhcp-client-id"] {
        assert_eq!(ipv4[kept], original["ipv4"][kept], "{kept}");
    }
    assert_eq!(ipv4["dns"], value(vec![ipv4_number("198.51.100.53")]));
    assert_eq!(ipv4["route-metric"], value(50i64));
    assert!(!ipv4.contains_key("never-default"));
    let mut settings = Settings::new(written);
    let shown = settings.shown(false).unwrap();
    assert!(shown.values.routes.is_empty());
    assert_eq!(shown.fixed_routes.len(), 1);

    // And back.
    settings.set(&before).unwrap();
    assert_eq!(settings.fields(), current);
}

#[test]
fn dns_servers_with_options_survive_a_round_trip() {
    let mut wire = captured(OFFICE, "Office");
    let servers = vec!["203.0.113.53#dns.example.com".to_owned()];
    let ipv4 = wire.get_mut("ipv4").unwrap();
    ipv4.insert("dns-data".into(), value(servers.clone()));
    let mut settings = Settings::new(wire);
    let fields = settings.fields();
    settings.set(&fields).unwrap();
    let written = settings.into_wire();
    assert_eq!(written["ipv4"]["dns-data"], value(servers));
    assert!(!written["ipv4"].contains_key("dns"));
}

#[test]
fn only_plain_connections_of_this_computer_are_editable() {
    let with = |key: &str, text: &str| {
        let mut wire = captured(OFFICE, "Office");
        let connection = wire.get_mut("connection").unwrap();
        connection.insert(key.into(), value(text.to_owned()));
        Settings::new(wire)
    };
    for kind in [
        "vpn",
        "wireguard",
        "tun",
        "ip-tunnel",
        "loopback",
        "generic",
    ] {
        assert!(!with("type", kind).editable(), "{kind}");
    }
    assert!(with("type", "802-3-ethernet").editable());
    for key in ["master", "controller", "slave-type", "port-type"] {
        assert!(!with(key, "br0").editable(), "{key}");
        assert!(with(key, "").editable(), "{key}");
    }
    assert_eq!(with("uuid", "../../etc").id(), None);
    // A disabled IP version, or a shape we do not know, has nothing to edit.
    let mut wire = captured(OFFICE, "Office");
    wire.get_mut("ipv6")
        .unwrap()
        .insert("method".into(), value("ignore"));
    wire.get_mut("ipv4")
        .unwrap()
        .insert("never-default".into(), value("yes"));
    let settings = Settings::new(wire);
    assert_eq!(settings.fields(), Fields::default());
}

#[tokio::test(start_paused = true)]
async fn nothing_is_told_or_done_without_an_unlock() {
    let lab = Lab::new();
    let requests = || {
        [
            HostNetworkRequest::State {},
            HostNetworkRequest::Preview {
                connections: vec![route_to(OFFICE, "10.9.0.0/16")],
            },
            HostNetworkRequest::Apply { review: "x".into() },
            HostNetworkRequest::Keep { change: "x".into() },
            HostNetworkRequest::Revert { change: "x".into() },
            HostNetworkRequest::RestoreOriginal {},
        ]
    };
    for request in requests() {
        assert!(matches!(
            lab.ask(APP, request).await,
            Err(ErrorCode::Locked)
        ));
    }
    // Refused by polkit, or without an active local session.
    lab.gate.allows.store(false, Ordering::SeqCst);
    assert!(matches!(
        lab.ask(APP, HostNetworkRequest::Unlock {}).await,
        Err(ErrorCode::AdministratorRequired)
    ));
    lab.gate.allows.store(true, Ordering::SeqCst);
    lab.unlock().await;

    // The same user's other process, a later process with the same PID, and
    // another user.
    for other in [(1000, 12, 7), (1000, 10, 8), (1001, 13, 7)] {
        for request in requests() {
            assert!(matches!(
                lab.ask(other, request).await,
                Err(ErrorCode::Locked)
            ));
        }
    }
    // An unbound caller is nobody.
    let peer = Peer {
        uid: 1000,
        pid: Some(10),
    };
    assert!(matches!(
        lab.host.handle(peer, HostNetworkRequest::Unlock {}).await,
        Err(ErrorCode::AdministratorRequired)
    ));
    assert_eq!(lab.manager.world().updates, 0);
    assert!(!lab.directory.file("original.json").exists());
}

#[tokio::test(start_paused = true)]
async fn an_unlock_ends_by_time_lock_exit_and_withdrawal() {
    let lab = Lab::new();
    let state = || lab.state(HostNetworkRequest::State {});
    lab.unlock().await;
    assert_eq!(state().await.unwrap().unlocked_seconds, UNLOCK_SECONDS);
    tokio::time::sleep(Duration::from_secs(299)).await;
    assert_eq!(state().await.unwrap().unlocked_seconds, 1);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(state().await, Err(ErrorCode::Locked));

    lab.unlock().await;
    let told = lab.state(HostNetworkRequest::Lock {}).await.unwrap();
    assert_eq!(told, locked());
    assert_eq!(state().await, Err(ErrorCode::Locked));

    lab.unlock().await;
    lab.gate.exited.store(true, Ordering::SeqCst);
    assert_eq!(state().await, Err(ErrorCode::Locked));
    lab.gate.exited.store(false, Ordering::SeqCst);

    lab.unlock().await;
    lab.gate.allows.store(false, Ordering::SeqCst);
    assert_eq!(state().await, Err(ErrorCode::Locked));
    // polkit saying yes again does not bring the unlock back.
    lab.gate.allows.store(true, Ordering::SeqCst);
    assert_eq!(state().await, Err(ErrorCode::Locked));
}

#[tokio::test(start_paused = true)]
async fn a_kept_change_stays_and_its_way_back_was_saved_first() {
    let lab = Lab::new();
    let (journal, original) = (
        lab.directory.file("pending.json"),
        lab.directory.file("original.json"),
    );
    lab.manager.world().observe = Some(Box::new({
        let (journal, original) = (journal.clone(), original.clone());
        move || {
            for file in [&journal, &original] {
                assert_eq!(fs::metadata(file).unwrap().mode() & 0o777, 0o600);
            }
        }
    }));
    lab.unlock().await;
    let preview = lab.preview(vec![route_to(OFFICE, "10.9.0.0/16")]).await;
    assert_eq!(preview.rows.len(), 1);
    assert_eq!(preview.rows[0].field, HostEditField::Route);
    assert_eq!(preview.rows[0].after.as_deref(), Some("wlan0 · 192.0.2.1"));

    let pending = lab.apply(vec![route_to(OFFICE, "10.9.0.0/16")]).await;
    assert_eq!(pending.seconds, KEEP_SECONDS);
    assert_eq!(lab.routes(OFFICE), ["10.1.0.0/16", "10.9.0.0/16"]);
    let world_fields = lab.manager.world().fields(OFFICE);
    assert_eq!(lab.manager.world().applied(OFFICE), world_fields);
    // Exactly the setting that changed is journaled.
    let saved = fs::read_to_string(&journal).unwrap();
    let saved: serde_json::Value = serde_json::from_str(&saved).unwrap();
    let before = saved["before"][OFFICE].as_object().unwrap();
    assert_eq!(before.keys().collect::<Vec<_>>(), ["ipv4"]);
    assert_eq!(
        before["ipv4"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        ["routes"]
    );

    assert!(lab.host.blocks_connect());
    let wrong = HostNetworkRequest::Keep { change: "x".into() };
    assert_eq!(lab.state(wrong).await, Err(ErrorCode::StaleReview));
    let keep = HostNetworkRequest::Keep { change: pending.id };
    assert_eq!(lab.state(keep).await.unwrap().pending, None);
    assert!(!journal.exists());
    assert!(!lab.host.blocks_connect());
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(lab.routes(OFFICE), ["10.1.0.0/16", "10.9.0.0/16"]);
}

#[tokio::test(start_paused = true)]
async fn an_unkept_change_reverts_after_its_time_or_when_asked() {
    let lab = Lab::new();
    let before = lab.manager.world().fields(OFFICE);
    lab.unlock().await;
    let first = lab.apply(vec![route_to(OFFICE, "10.9.0.0/16")]).await;
    // Even when the desktop is gone.
    lab.gate.exited.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(29)).await;
    assert_ne!(lab.manager.world().fields(OFFICE), before);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(lab.manager.world().fields(OFFICE), before);
    assert_eq!(lab.manager.world().applied(OFFICE), before);
    assert!(!lab.directory.file("pending.json").exists());
    lab.gate.exited.store(false, Ordering::SeqCst);

    lab.unlock().await;
    let keep = HostNetworkRequest::Keep { change: first.id };
    assert_eq!(lab.state(keep).await, Err(ErrorCode::StaleReview));
    let second = lab.apply(vec![route_to(OFFICE, "10.9.0.0/16")]).await;
    let revert = HostNetworkRequest::Revert { change: second.id };
    assert_eq!(lab.state(revert).await.unwrap().pending, None);
    assert_eq!(lab.manager.world().fields(OFFICE), before);
}

#[tokio::test(start_paused = true)]
async fn a_restart_reverts_an_unkept_change_as_soon_as_it_can() {
    let lab = Lab::new();
    let before = lab.manager.world().fields(OFFICE);
    lab.unlock().await;
    lab.apply(vec![route_to(OFFICE, "10.9.0.0/16")]).await;
    // The controller dies: only the files and NetworkManager remain.
    let directory = Directory::new();
    let kept = "host-network";
    fs::rename(lab.directory.0.join(kept), directory.0.join(kept)).unwrap();
    let manager = Fake::default();
    std::mem::swap(&mut *manager.world(), &mut *lab.manager.world());

    // NetworkManager comes up later than we do.
    manager.world().stopped = true;
    let next = Lab::on(manager, directory);
    assert!(next.host.blocks_connect());
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(next.host.blocks_connect());
    tokio::time::sleep(REVERT_PATIENCE).await;
    // Connect does not wait for a NetworkManager that never comes.
    assert!(!next.host.blocks_connect());
    next.engaged.store(true, Ordering::SeqCst);
    next.manager.world().stopped = false;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_ne!(next.manager.world().fields(OFFICE), before);
    next.engaged.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert_eq!(next.manager.world().fields(OFFICE), before);
    assert!(!next.directory.file("pending.json").exists());
}

#[tokio::test(start_paused = true)]
async fn stopping_the_controller_reverts_an_unkept_change() {
    let lab = Lab::new();
    let before = lab.manager.world().fields(OFFICE);
    lab.unlock().await;
    lab.apply(vec![route_to(OFFICE, "10.9.0.0/16")]).await;
    lab.host.stop().await;
    assert_eq!(lab.manager.world().fields(OFFICE), before);
    assert!(!lab.directory.file("pending.json").exists());
}

#[tokio::test(start_paused = true)]
async fn only_what_was_reviewed_is_applied_and_only_once() {
    let lab = Lab::new();
    lab.unlock().await;
    let apply = |review: Option<String>| {
        lab.state(HostNetworkRequest::Apply {
            review: review.unwrap(),
        })
    };
    let first = lab.preview(vec![route_to(OFFICE, "10.8.0.0/16")]).await;
    let second = lab.preview(vec![route_to(OFFICE, "10.9.0.0/16")]).await;
    assert_eq!(apply(first.review).await, Err(ErrorCode::StaleReview));

    // Another program edits the connection after the review.
    lab.manager.world().set(OFFICE, |ipv4| {
        ipv4.insert("ignore-auto-dns".into(), true.into());
    });
    assert_eq!(
        apply(second.review.clone()).await,
        Err(ErrorCode::StaleReview)
    );
    assert_eq!(apply(second.review).await, Err(ErrorCode::StaleReview));
    assert_eq!(lab.manager.world().updates, 0);

    let third = lab.preview(vec![route_to(OFFICE, "10.9.0.0/16")]).await;
    let id = third.review.clone();
    let pending = apply(third.review).await.unwrap().pending.unwrap();
    assert_eq!(apply(id).await, Err(ErrorCode::StaleReview));
    // One change at a time.
    let fourth = lab.preview(vec![route_to(LAB, "10.9.0.0/16")]).await;
    assert_eq!(
        apply(fourth.review).await,
        Err(ErrorCode::HostChangePending)
    );
    assert_eq!(
        lab.state(HostNetworkRequest::RestoreOriginal {}).await,
        Err(ErrorCode::HostChangePending)
    );
    let keep = HostNetworkRequest::Keep { change: pending.id };
    lab.state(keep).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn nothing_is_applied_with_a_session_or_too_little_time_to_keep_it() {
    let lab = Lab::new();
    lab.unlock().await;
    let change = || vec![route_to(OFFICE, "10.9.0.0/16")];
    lab.engaged.store(true, Ordering::SeqCst);
    let review = lab.preview(change()).await.review.unwrap();
    assert_eq!(
        lab.state(HostNetworkRequest::Apply { review }).await,
        Err(ErrorCode::Busy)
    );
    assert_eq!(
        lab.state(HostNetworkRequest::RestoreOriginal {}).await,
        Err(ErrorCode::InvalidHostChange)
    );
    lab.engaged.store(false, Ordering::SeqCst);
    let review = lab.preview(change()).await.review.unwrap();
    tokio::time::sleep(Duration::from_secs(270)).await;
    assert_eq!(
        lab.state(HostNetworkRequest::Apply { review }).await,
        Err(ErrorCode::Locked)
    );
    assert_eq!(lab.manager.world().updates, 0);
    assert!(!lab.host.blocks_connect());
}

#[tokio::test(start_paused = true)]
async fn a_change_applies_to_all_its_connections_or_none() {
    let lab = Lab::new();
    lab.unlock().await;
    let both = || {
        let world = lab.manager.world();
        (world.fields(OFFICE), world.fields(LAB))
    };
    let before = both();
    lab.manager.world().refuses = Some(LAB.into());
    let changes = vec![
        route_to(OFFICE, "10.9.0.0/16"),
        route_to(LAB, "10.9.0.0/16"),
    ];
    let review = lab.preview(changes).await.review.unwrap();
    assert_eq!(
        lab.state(HostNetworkRequest::Apply { review }).await,
        Err(ErrorCode::HostChangeFailed)
    );
    assert_eq!(both(), before);
    assert_eq!(lab.manager.world().updates, 2);
    assert!(!lab.directory.file("pending.json").exists());
    assert!(!lab.host.blocks_connect());
}

#[tokio::test(start_paused = true)]
async fn a_preview_names_what_it_refuses() {
    let lab = Lab::new();
    lab.unlock().await;
    {
        let mut world = lab.manager.world();
        let mut wire = captured(TUNNEL, "Tunnel");
        let connection = wire.get_mut("connection").unwrap();
        connection.insert("type".into(), value("wireguard"));
        world.connections.insert(
            TUNNEL.into(),
            Saved {
                applied: Some(copy(&wire)),
                wire,
                origin: Origin::Disk,
            },
        );
        world.connections.get_mut(LAB).unwrap().origin = Origin::Program;
    }
    let state = lab.state(HostNetworkRequest::State {}).await.unwrap();
    let listed: Vec<_> = state.connections.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(listed, [OFFICE]);
    for id in [LAB, TUNNEL, "0b9a6a0e-6f4c-4f0e-9d5e-3f1c2a7b8c09"] {
        let preview = lab.preview(vec![route_to(id, "10.9.0.0/16")]).await;
        assert_eq!(preview.problems[0].reason, HostEditReason::NotEditable);
        assert_eq!(preview.review, None);
    }
    let preview = lab.preview(vec![route_to(OFFICE, "0.0.0.0/0")]).await;
    assert_eq!(preview.problems[0].reason, HostEditReason::DefaultRoute);
    assert_eq!(preview.problems[0].index, Some(1));
    assert_eq!(preview.review, None);

    // Nothing to change is nothing to apply.
    let same = HostConnectionChange {
        id: OFFICE.into(),
        ipv4: Some(edit()),
        ipv6: None,
    };
    let preview = lab.preview(vec![same.clone()]).await;
    assert_eq!((preview.review, preview.rows.len()), (None, 0));
    for connections in [Vec::new(), vec![same; MAX_CONNECTIONS + 1]] {
        assert!(matches!(
            lab.ask(APP, HostNetworkRequest::Preview { connections })
                .await,
            Err(ErrorCode::InvalidHostChange)
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn the_original_settings_are_saved_once_without_secrets_and_restored() {
    let lab = Lab::new();
    let before = lab.manager.world().fields(OFFICE);
    lab.unlock().await;
    let state = lab.state(HostNetworkRequest::State {}).await.unwrap();
    assert!(!state.restorable);
    let first = lab.apply(vec![route_to(OFFICE, "10.8.0.0/16")]).await;
    lab.state(HostNetworkRequest::Keep { change: first.id })
        .await
        .unwrap();
    let file = lab.directory.file("original.json");
    let saved = fs::read_to_string(&file).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&saved).unwrap();
    let office = parsed["connections"][OFFICE].as_object().unwrap();
    assert_eq!(
        office.keys().collect::<Vec<_>>(),
        ["fields", "ipv4", "ipv6", "name"]
    );
    for private in [
        "psk",
        "wpa",
        "ssid",
        "wireless",
        "dhcp-client-id",
        "permissions",
    ] {
        assert!(!saved.contains(private), "{private}");
    }
    let second = lab.apply(vec![route_to(OFFICE, "10.9.0.0/16")]).await;
    lab.state(HostNetworkRequest::Keep { change: second.id })
        .await
        .unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), saved);

    // A connection that nobody edited is no part of it, and may go.
    assert_eq!(parsed["connections"].as_object().unwrap().len(), 1);
    lab.manager.world().connections.remove(LAB);
    let state = lab
        .state(HostNetworkRequest::RestoreOriginal {})
        .await
        .unwrap();
    assert!(state.restorable && state.not_restored.is_empty());
    assert_eq!(lab.manager.world().fields(OFFICE), before);
    // It is a change like any other: unkept, it reverts.
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert_ne!(lab.manager.world().fields(OFFICE), before);

    // Root at a terminal needs neither an unlock nor to keep it.
    let Ok(Reply::HostNetwork(state)) = lab.ask(ROOT, HostNetworkRequest::RestoreOriginal {}).await
    else {
        panic!("wrong reply");
    };
    assert_eq!(state.pending, None);
    assert!(state.connections.is_empty());
    assert_eq!(lab.manager.world().fields(OFFICE), before);
    assert!(!lab.host.blocks_connect());
    assert!(!lab.directory.file("pending.json").exists());
    // Nothing is left to undo, so a purge leaves nothing.
    assert!(!file.exists());
}

#[tokio::test(start_paused = true)]
async fn an_edited_connection_that_is_gone_is_reported_and_its_original_stays() {
    let lab = Lab::new();
    lab.unlock().await;
    for id in [OFFICE, LAB] {
        let pending = lab.apply(vec![route_to(id, "10.8.0.0/16")]).await;
        lab.state(HostNetworkRequest::Keep { change: pending.id })
            .await
            .unwrap();
    }
    lab.manager.world().connections.remove(LAB);
    for _ in 0..2 {
        let reply = lab.ask(ROOT, HostNetworkRequest::RestoreOriginal {}).await;
        let Ok(Reply::HostNetwork(state)) = reply else {
            panic!("wrong reply");
        };
        assert_eq!(state.not_restored, ["Lab"]);
        let backup = lab.directory.store().backup().unwrap().unwrap();
        assert!(backup.connections.contains_key(LAB));
    }
}

#[tokio::test(start_paused = true)]
async fn a_change_nobody_kept_leaves_no_originals_but_those_of_kept_ones() {
    let lab = Lab::new();
    let store = lab.directory.store();
    lab.unlock().await;
    lab.apply(vec![route_to(OFFICE, "10.8.0.0/16")]).await;
    assert!(store.backup().unwrap().is_some());
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert_eq!(store.backup().unwrap(), None);

    let kept = lab.apply(vec![route_to(OFFICE, "10.8.0.0/16")]).await;
    lab.state(HostNetworkRequest::Keep { change: kept.id })
        .await
        .unwrap();
    let saved = store.backup().unwrap().unwrap();
    lab.apply(vec![
        route_to(OFFICE, "10.9.0.0/16"),
        route_to(LAB, "10.9.0.0/16"),
    ])
    .await;
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert_eq!(store.backup().unwrap(), Some(saved));
}

#[tokio::test(start_paused = true)]
async fn a_connection_made_later_joins_the_backup_before_its_first_edit() {
    let lab = Lab::new();
    let wire = lab.manager.world().connections.remove(LAB).unwrap();
    lab.unlock().await;
    let pending = lab.apply(vec![route_to(OFFICE, "10.8.0.0/16")]).await;
    lab.state(HostNetworkRequest::Keep { change: pending.id })
        .await
        .unwrap();
    let store = lab.directory.store();
    let first = store.backup().unwrap().unwrap();
    assert_eq!(first.connections.keys().collect::<Vec<_>>(), [OFFICE]);
    lab.manager.world().connections.insert(LAB.into(), wire);
    lab.apply(vec![route_to(LAB, "10.8.0.0/16")]).await;
    let second = store.backup().unwrap().unwrap();
    assert_eq!(second.connections[OFFICE], first.connections[OFFICE]);
    assert!(second.connections.contains_key(LAB));
}

#[tokio::test(start_paused = true)]
async fn an_unsafe_or_unreadable_journal_stops_edits_until_a_restore() {
    let lab = Lab::new();
    lab.unlock().await;
    let journal = lab.directory.file("pending.json");
    let elsewhere = lab.directory.0.join("elsewhere");
    fs::write(&elsewhere, "{}").unwrap();
    let plant: [&dyn Fn(); 3] = [
        &|| symlink(&elsewhere, &journal).unwrap(),
        &|| {
            fs::write(&journal, "not json").unwrap();
            fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
        },
        &|| {
            fs::write(&journal, r#"{"version":2,"id":"x","before":{}}"#).unwrap();
            fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
        },
    ];
    for plant in plant {
        let pending = lab.apply(vec![route_to(OFFICE, "10.8.0.0/16")]).await;
        lab.state(HostNetworkRequest::Keep { change: pending.id })
            .await
            .unwrap();
        plant();
        let updates = lab.manager.world().updates;
        let review = lab.preview(vec![route_to(OFFICE, "10.9.0.0/16")]).await;
        assert_eq!(
            lab.state(HostNetworkRequest::Apply {
                review: review.review.unwrap()
            })
            .await,
            Err(ErrorCode::HostChangeFailed)
        );
        assert_eq!(lab.manager.world().updates, updates);
        assert!(
            lab.ask(ROOT, HostNetworkRequest::RestoreOriginal {})
                .await
                .is_ok()
        );
        assert!(fs::symlink_metadata(&journal).is_err());
    }
    assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "{}");
}

#[tokio::test(start_paused = true)]
async fn a_restore_by_root_that_misses_nothing_forgets_the_backup() {
    let lab = Lab::new();
    let before = lab.manager.world().fields(OFFICE);
    lab.unlock().await;
    let file = lab.directory.file("original.json");
    for _ in 0..2 {
        let pending = lab.apply(vec![route_to(OFFICE, "10.8.0.0/16")]).await;
        lab.state(HostNetworkRequest::Keep { change: pending.id })
            .await
            .unwrap();
        assert!(file.exists());
        lab.ask(ROOT, HostNetworkRequest::RestoreOriginal {})
            .await
            .unwrap();
        assert_eq!(lab.manager.world().fields(OFFICE), before);
        assert!(!file.exists());
    }
}

#[tokio::test(start_paused = true)]
async fn a_restore_without_a_controller_says_what_it_did() {
    let lab = Lab::new();
    let store = lab.directory.store();
    let before = lab.manager.world().fields(OFFICE);
    let restore = || restore_unattended(&lab.manager, &store);
    assert!(restore().await.unwrap_err().contains("has not edited"));

    // The first edit ever, and its controller died before it was kept.
    lab.unlock().await;
    lab.apply(vec![route_to(OFFICE, "10.8.0.0/16")]).await;
    assert_ne!(lab.manager.world().fields(OFFICE), before);
    assert_eq!(restore().await, Ok(Vec::new()));
    assert_eq!(lab.manager.world().fields(OFFICE), before);
    assert!(store.journal().unwrap().is_none() && store.backup().unwrap().is_none());
    assert!(restore().await.unwrap_err().contains("has not edited"));
}

#[tokio::test(start_paused = true)]
async fn every_connection_of_an_old_backup_counts_as_edited() {
    let lab = Lab::new();
    let store = lab.directory.store();
    lab.unlock().await;
    let originals = [OFFICE, LAB].map(|id| lab.manager.world().fields(id));
    for id in [OFFICE, LAB] {
        let pending = lab.apply(vec![route_to(id, "10.8.0.0/16")]).await;
        lab.state(HostNetworkRequest::Keep { change: pending.id })
            .await
            .unwrap();
    }
    let file = lab.directory.file("original.json");
    let saved = fs::read_to_string(&file).unwrap();
    let marked = |version: u32| {
        let mut backup: serde_json::Value = serde_json::from_str(&saved).unwrap();
        assert_eq!(backup["version"], 2);
        backup["version"] = version.into();
        backup.to_string()
    };
    fs::write(&file, marked(3)).unwrap();
    assert!(store.backup().is_err());
    fs::write(&file, marked(1)).unwrap();
    assert_eq!(
        restore_unattended(&lab.manager, &store).await,
        Ok(Vec::new())
    );
    assert_eq!(
        [OFFICE, LAB].map(|id| lab.manager.world().fields(id)),
        originals
    );
    assert!(!file.exists());
}

#[tokio::test(start_paused = true)]
async fn an_ip_version_switched_off_since_keeps_the_backup_until_it_is_restored() {
    let lab = Lab::new();
    let store = lab.directory.store();
    let before = lab.manager.world().fields(OFFICE);
    lab.unlock().await;
    let pending = lab
        .apply(vec![HostConnectionChange {
            ipv6: Some(HostIpEdit {
                routes: Vec::new(),
                never_default: false,
                metric: Some(700),
                dns_servers: Vec::new(),
                ignore_auto_dns: false,
                search_domains: Vec::new(),
            }),
            ..route_to(OFFICE, "10.8.0.0/16")
        }])
        .await;
    lab.state(HostNetworkRequest::Keep { change: pending.id })
        .await
        .unwrap();
    let method = |method: &str| {
        let mut world = lab.manager.world();
        let wire = &mut world.connections.get_mut(OFFICE).unwrap().wire;
        let ipv6 = wire.get_mut("ipv6").unwrap();
        ipv6.insert("method".into(), value(method.to_owned()));
    };
    method("disabled");
    // IPv4 goes back; again, when nothing is left to write.
    for _ in 0..2 {
        assert_eq!(
            restore_unattended(&lab.manager, &store).await,
            Ok(vec!["Office".to_owned()])
        );
        assert_eq!(lab.manager.world().fields(OFFICE).ipv4, before.ipv4);
        assert!(store.backup().unwrap().is_some());
    }
    method("auto");
    assert_ne!(lab.manager.world().fields(OFFICE), before);
    assert_eq!(
        restore_unattended(&lab.manager, &store).await,
        Ok(Vec::new())
    );
    assert_eq!(lab.manager.world().fields(OFFICE), before);
    assert!(store.backup().unwrap().is_none());
}

#[test]
fn every_line_about_a_change_names_it_its_connection_and_the_kinds_alone() {
    let fields = Settings::new(captured(OFFICE, "Office")).fields();
    let line = change_line("Kept", "a-change", OFFICE, &fields);
    assert!(
        line.starts_with(&format!(
            "Kept change a-change, connection {OFFICE}: IPv4 routes, "
        )),
        "{line}"
    );
    for secret in ["Office", "10.1.0.0", "192.0.2.1", "203.0.113.53", "example"] {
        assert!(!line.contains(secret), "{line}");
    }
}

/// Either the connection names the interface, or it is in use on it.
fn hand_over(world: &mut World, id: &str, interface: &str, named: bool) {
    if named {
        let connection = world.connections.get_mut(id).unwrap();
        let section = connection.wire.get_mut("connection").unwrap();
        section.insert("interface-name".into(), value(interface.to_owned()));
    } else {
        world.interfaces.insert(id.into(), interface.into());
    }
}

#[tokio::test(start_paused = true)]
async fn a_connection_a_program_took_over_is_not_restored_and_its_backup_stays() {
    for (interface, named) in [
        ("docker0", true),
        ("virbr0", false),
        ("tailscale0", false),
        ("mvpn0123456789a", true),
    ] {
        let lab = Lab::new();
        lab.unlock().await;
        for id in [OFFICE, LAB] {
            let pending = lab.apply(vec![route_to(id, "10.8.0.0/16")]).await;
            lab.state(HostNetworkRequest::Keep { change: pending.id })
                .await
                .unwrap();
        }
        let edited = lab.manager.world().fields(LAB);
        hand_over(&mut lab.manager.world(), LAB, interface, named);
        let reply = lab.ask(ROOT, HostNetworkRequest::RestoreOriginal {}).await;
        let Ok(Reply::HostNetwork(state)) = reply else {
            panic!("wrong reply");
        };
        assert_eq!(state.not_restored, ["Lab"], "{interface}");
        assert_eq!(lab.manager.world().fields(LAB), edited);
        assert_ne!(lab.manager.world().fields(OFFICE), edited);
        assert!(lab.directory.file("original.json").exists());
    }
}

#[tokio::test(start_paused = true)]
async fn an_unkept_change_is_not_reverted_on_a_programs_interface() {
    let lab = Lab::new();
    let before = lab.manager.world().fields(LAB);
    lab.unlock().await;
    lab.apply(vec![route_to(LAB, "10.8.0.0/16")]).await;
    let edited = lab.manager.world().fields(LAB);
    hand_over(&mut lab.manager.world(), LAB, "docker0", false);
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(lab.manager.world().fields(LAB), edited);
    // The change stays recorded, and goes back once the program is gone.
    assert!(lab.directory.file("pending.json").exists());
    lab.manager.world().interfaces.clear();
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert_eq!(lab.manager.world().fields(LAB), before);
    assert!(!lab.directory.file("pending.json").exists());
}

/// `nmcli connection modify --temporary`, by a user during the trial.
fn change_in_memory(world: &mut World, id: &str, metric: Option<i64>) {
    if let Some(metric) = metric {
        world.set(id, |ipv4| {
            ipv4.insert("route-metric".into(), value(metric));
        });
    }
    world.set(id, |ipv4| {
        ipv4.insert("dhcp-timeout".into(), value(20i32));
    });
    world.connections.get_mut(id).unwrap().origin = Origin::Memory;
}

fn metric_of(id: &str, metric: u32) -> HostConnectionChange {
    let mut change = route_to(id, "10.8.0.0/16");
    change.ipv4.as_mut().unwrap().metric = Some(metric);
    change
}

#[tokio::test(start_paused = true)]
async fn an_unkept_change_reverts_though_another_setting_was_changed_in_memory() {
    let lab = Lab::new();
    let before = lab.manager.world().fields(LAB);
    lab.unlock().await;
    lab.apply(vec![metric_of(LAB, 77)]).await;
    change_in_memory(&mut lab.manager.world(), LAB, None);
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert_eq!(lab.manager.world().fields(LAB), before);
    assert_eq!(lab.manager.world().applied(LAB), before);
    assert!(!lab.directory.file("pending.json").exists());
    let state = lab.state(HostNetworkRequest::State {}).await.unwrap();
    assert!(state.pending.is_none() && state.not_restored.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_change_that_cannot_be_reverted_is_named_and_holds_up_no_other() {
    for (metric, origin) in [
        // One of the settings that were written is another's now.
        (Some(88), Origin::Memory),
        // Never written, whatever it holds.
        (None, Origin::Program),
    ] {
        let lab = Lab::new();
        let office = lab.manager.world().fields(OFFICE);
        let original = lab.manager.world().fields(LAB);
        lab.unlock().await;
        lab.apply(vec![metric_of(OFFICE, 77), metric_of(LAB, 77)])
            .await;
        change_in_memory(&mut lab.manager.world(), LAB, metric);
        lab.manager.world().connections.get_mut(LAB).unwrap().origin = origin;
        let changed = lab.manager.world().fields(LAB);
        tokio::time::sleep(Duration::from_secs(31)).await;

        assert_eq!(lab.manager.world().fields(OFFICE), office);
        assert_eq!(lab.manager.world().fields(LAB), changed);
        assert!(!lab.directory.file("pending.json").exists());
        assert!(!lab.host.blocks_connect());
        let state = lab.state(HostNetworkRequest::State {}).await.unwrap();
        assert_eq!(state.not_restored, ["Lab"]);
        // It takes no new edit, while the others do.
        let preview = lab.preview(vec![route_to(LAB, "10.9.0.0/16")]).await;
        assert_eq!(preview.problems[0].reason, HostEditReason::NotEditable);
        let next = lab.apply(vec![route_to(OFFICE, "10.9.0.0/16")]).await;
        lab.state(HostNetworkRequest::Revert { change: next.id })
            .await
            .unwrap();
        // Its original stays, and serves once the connection is saved.
        let backup = lab.directory.store().backup().unwrap().unwrap();
        assert_eq!(backup.connections.keys().collect::<Vec<_>>(), [LAB]);
        lab.manager.world().connections.get_mut(LAB).unwrap().origin = Origin::Disk;
        let restored = restore_unattended(&lab.manager, &lab.directory.store()).await;
        assert_eq!(restored, Ok(Vec::new()));
        assert_eq!(lab.manager.world().fields(LAB), original);
    }
}

#[tokio::test(start_paused = true)]
async fn commands_without_a_controller_end_or_name_what_memory_holds() {
    for (metric, reverts) in [(None, true), (Some(88), false)] {
        let lab = Lab::new();
        let store = lab.directory.store();
        let before = lab.manager.world().fields(LAB);
        lab.unlock().await;
        lab.apply(vec![metric_of(LAB, 77)]).await;
        change_in_memory(&mut lab.manager.world(), LAB, metric);

        // Package removal: the way back stays on disk with what it names.
        let reverted = revert_unattended(&lab.manager, &store).await;
        assert_eq!(reverted.is_ok(), reverts);
        assert_eq!(store.journal().unwrap().is_none(), reverts);
        if let Err(error) = reverted {
            assert!(error.contains("Lab"), "{error}");
            let restored = restore_unattended(&lab.manager, &store).await;
            assert_eq!(restored, Ok(vec!["Lab".to_owned()]));
            assert!(store.journal().unwrap().is_none());
            assert!(store.backup().unwrap().is_some());
        } else {
            assert_eq!(lab.manager.world().fields(LAB), before);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn originals_that_only_memory_holds_are_not_restored() {
    let lab = Lab::new();
    let store = lab.directory.store();
    lab.unlock().await;
    let kept = lab.apply(vec![metric_of(LAB, 77)]).await;
    lab.state(HostNetworkRequest::Keep { change: kept.id })
        .await
        .unwrap();
    // The disk keeps the edit, which comes back with the next start.
    let original = captured(LAB, "Lab");
    if let Some(saved) = lab.manager.world().connections.get_mut(LAB) {
        (saved.wire, saved.origin) = (original, Origin::Memory);
    }
    assert_eq!(
        restore_unattended(&lab.manager, &store).await,
        Ok(vec!["Lab".to_owned()])
    );
    assert!(store.backup().unwrap().is_some());
}

/// Any user can ask for an unlock, as often as they like.
#[tokio::test(start_paused = true)]
async fn refused_unlocks_take_only_a_callers_share_of_the_log() {
    let lab = Lab::new();
    lab.gate.allows.store(false, Ordering::SeqCst);
    let mut controller = crate::Controller::shared(|_| Box::pin(async { false }));
    controller.networks.host = Some(lab.host.clone());
    // No other test's caller.
    const UID: u32 = 64_321;
    let peer = Peer {
        uid: UID,
        pid: Some(10),
    };
    for _ in 0..50 {
        let request = mastervpn_ipc::Request {
            protocol_version: mastervpn_ipc::PROTOCOL_VERSION,
            request_id: 1,
            command: mastervpn_ipc::Command::HostNetwork {
                request: HostNetworkRequest::Unlock {},
            },
        };
        let response = CALLER_START
            .scope(Some(7), controller.handle_peer(peer, request))
            .await;
        assert!(matches!(
            response.result,
            Err(ErrorCode::AdministratorRequired)
        ));
        // The log itself only counts a line that repeats the last one.
        crate::log_info!("elsewhere", "Between two refusals.");
    }
    let logged = || {
        let mut lines = Vec::new();
        let mut after = None;
        loop {
            let batch = crate::logging::read(after);
            after = Some(batch.next.parse().unwrap());
            lines.extend(batch.records.into_iter().map(|record| record.message));
            if !batch.more {
                break;
            }
        }
        lines.retain(|line| line.contains(&UID.to_string()));
        lines
    };
    let lines = logged();
    assert_eq!(lines.len(), 10, "{lines:?}");
    assert!(lines.iter().all(|line| line.contains("host-network")));
    // Stopping tells of the rest.
    drop(controller);
    let last = logged().pop().unwrap();
    assert!(last.starts_with("40 more refused or failed"), "{last}");
}

/// Purging the package leaves this directory for the next installation.
#[test]
fn a_directory_left_by_an_earlier_installation_must_be_private_to_be_used() {
    type Spoil<'a> = (&'a str, &'a dyn Fn(&Directory));
    let backup = Backup::new(serde_json::Value::Null);
    let spoil: [Spoil; 7] = [
        ("state directory open to others", &|left| {
            fs::set_permissions(&left.0, fs::Permissions::from_mode(0o770)).unwrap();
        }),
        ("directory writable by the group", &|left| {
            let directory = left.0.join("host-network");
            fs::set_permissions(directory, fs::Permissions::from_mode(0o720)).unwrap();
        }),
        ("directory writable by all", &|left| {
            let directory = left.0.join("host-network");
            fs::set_permissions(directory, fs::Permissions::from_mode(0o702)).unwrap();
        }),
        ("directory behind a link", &|left| {
            let (directory, moved) = (left.0.join("host-network"), left.0.join("moved"));
            fs::rename(&directory, &moved).unwrap();
            symlink(&moved, &directory).unwrap();
        }),
        ("file open to others", &|left| {
            let file = left.file("original.json");
            fs::set_permissions(file, fs::Permissions::from_mode(0o640)).unwrap();
        }),
        ("file behind a link", &|left| {
            let (file, moved) = (left.file("original.json"), left.0.join("moved"));
            fs::rename(&file, &moved).unwrap();
            symlink(&moved, &file).unwrap();
        }),
        ("file with a second name", &|left| {
            fs::hard_link(left.file("original.json"), left.0.join("second")).unwrap();
        }),
    ];
    for (what, spoil) in spoil {
        let left = Directory::new();
        left.store().save_backup(&backup).unwrap();
        assert_eq!(left.store().backup().unwrap().as_ref(), Some(&backup));
        let owner = fs::metadata(&left.0).unwrap().uid();
        assert!(Store::new(&left.0, owner + 1).backup().is_err());
        let saved = fs::read(left.file("original.json")).unwrap();
        spoil(&left);
        assert!(left.store().backup().is_err(), "{what}");
        assert_eq!(fs::read(left.file("original.json")).unwrap(), saved);
    }
}

#[tokio::test(start_paused = true)]
async fn the_largest_state_fits_the_clients_reply_limit() {
    let lab = Lab::new();
    for n in 0..2 * MAX_CONNECTIONS {
        let id = Uuid::from_u128(n as u128).to_string();
        let mut wire = captured(&id, &"名".repeat(300));
        let ipv4 = wire.get_mut("ipv4").unwrap();
        ipv4.insert(
            "dns-search".into(),
            value(vec![format!("{}.example.com", "a".repeat(240)); 64]),
        );
        lab.manager.world().connections.insert(
            id,
            Saved {
                applied: Some(copy(&wire)),
                wire,
                origin: Origin::Disk,
            },
        );
    }
    lab.unlock().await;
    let state = lab.state(HostNetworkRequest::State {}).await.unwrap();
    assert!(state.incomplete && !state.connections.is_empty());
    let reply = Reply::HostNetwork(Box::new(state));
    assert!(encoded_size(&reply) + 1024 < mastervpn_ipc::frame::MAX_REPLY_BYTES);
}

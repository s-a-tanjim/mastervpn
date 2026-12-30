use mastervpn_core::connection::model::ConnectionSnapshot;
#[cfg(desktop)]
use mastervpn_core::readiness::host_checks;
use mastervpn_ipc::{Command, ErrorCode};
#[cfg(desktop)]
use mastervpn_ipc::{ControllerStatus, PROTOCOL_VERSION, Reply, Request, Response};

pub mod logging;

mod bootstrap;
#[cfg(any(windows, test))]
mod bounded;
#[cfg(networked)]
mod changes;
#[cfg(networked)]
mod clock;
/// What a record becomes in the Windows Event Log, tested on every host.
#[cfg(any(windows, test))]
mod event_log;
#[cfg(networked)]
mod executor;
/// The macOS guard's pure parts, tested on every host.
#[cfg(any(target_os = "macos", all(test, desktop)))]
mod guard_macos;
/// How the Windows and macOS engines carry out a web sign-in.
#[cfg(any(windows, target_os = "macos", test))]
mod held_sign_in;
#[cfg(target_os = "linux")]
mod host_network;
#[cfg(any(windows, all(test, desktop)))]
mod hosts_windows;
#[cfg(desktop)]
mod instance;
#[cfg(any(windows, test))]
mod interface_end;
/// Tunnel latency, on the platforms that report it.
#[cfg(any(target_os = "linux", windows))]
mod latency;
#[cfg(any(windows, test))]
mod left_permits;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(networked)]
mod liveness;
/// The lockdown setting kept across restarts, enforced on every desktop.
#[cfg(desktop)]
pub mod lockdown;
/// The controller inside an Android or iOS app.
#[cfg(mobile)]
pub mod mobile;
/// Name rules and split DNS shared by the Linux and macOS controllers.
#[cfg_attr(
    not(desktop),
    allow(dead_code, reason = "a phone's sessions only carry its types")
)]
mod names;
#[cfg(target_os = "linux")]
mod network_changes;
#[cfg(target_os = "linux")]
pub mod openconnect_report;
/// What the Windows and macOS OpenConnect engines decide alike.
#[cfg(any(windows, target_os = "macos", test))]
mod openconnect_session;
/// The OpenVPN engine's binding on macOS and phones.
#[cfg(any(target_os = "macos", mobile))]
mod openvpn_engine;
#[cfg(any(target_os = "macos", mobile))]
mod openvpn_plan;
#[cfg(networked)]
#[cfg_attr(
    all(target_os = "linux", not(feature = "openvpn-native")),
    allow(dead_code, reason = "only the engine binding reads the pin")
)]
mod openvpn_server;
#[cfg(any(windows, target_os = "macos", mobile, all(test, desktop)))]
mod openvpn_session_config;
#[cfg(any(networked, test))]
#[cfg_attr(
    not(desktop),
    allow(dead_code, reason = "a phone's sessions only carry its types")
)]
mod other_vpns;
/// macOS' userspace WireGuard runs on it; tested on every desktop.
#[cfg(any(target_os = "macos", all(test, desktop)))]
mod packet_runtime;
/// How the Windows pipe takes connections, tested on every host.
#[cfg(any(windows, all(test, desktop)))]
mod pipe_windows;
#[cfg(all(unix, desktop))]
mod private_file;
#[cfg(desktop)]
mod refusals;
#[cfg(networked)]
pub mod remote_access;
/// The macOS remote-access engine's pure parts, tested on every Unix host.
#[cfg(any(target_os = "macos", all(test, unix)))]
mod remote_access_macos;
/// The Windows remote-access engine's pure parts, tested on every host.
#[cfg(any(windows, test))]
mod remote_access_windows;
#[cfg(any(windows, all(test, desktop)))]
mod restore_windows;
/// The macOS routing socket's messages, tested on every Unix host.
#[cfg(any(target_os = "macos", all(test, unix)))]
mod route_messages;
/// What a session's link holds on macOS, tested on every host.
#[cfg(any(target_os = "macos", all(test, desktop)))]
mod routes_macos;
#[cfg(any(windows, test))]
mod routes_windows;
#[cfg(networked)]
mod session_age;
#[cfg(any(windows, target_os = "macos", mobile, test))]
mod session_config;
#[cfg(any(windows, target_os = "macos", all(test, desktop)))]
mod session_journal;
#[cfg(networked)]
#[cfg_attr(
    not(desktop),
    allow(dead_code, reason = "a phone's sessions only carry its types")
)]
mod sign_in;
/// Decisions of `windows/sign_in.rs`, compiled on every host for its tests.
#[cfg(any(windows, all(test, desktop)))]
mod sign_in_windows;
#[cfg(desktop)]
mod slots;
/// The SSTP engine of the Linux, macOS and phone controllers.
#[cfg(any(target_os = "linux", target_os = "macos", mobile))]
mod sstp;
#[cfg(any(target_os = "linux", target_os = "macos", mobile))]
mod stop_signal;
#[cfg(any(windows, all(test, desktop)))]
mod store_windows;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod strongswan_vici;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix_socket;
/// gotatun, the userspace WireGuard of the macOS and phone controllers.
#[cfg(any(target_os = "macos", mobile))]
mod userspace_wireguard;
#[cfg(desktop)]
mod vital;
#[cfg(desktop)]
mod watchdog;
/// What the Windows and macOS engines do next in a web sign-in.
#[cfg(any(windows, target_os = "macos", test))]
mod web_sign_in_step;
#[cfg(target_os = "linux")]
pub mod wireguard;
#[cfg(target_os = "linux")]
pub use wireguard::openvpn;
/// Windows service; see docs/windows.md.
#[cfg(windows)]
pub mod windows;

/// macOS LaunchDaemon. UNVERIFIED on a real Mac; see docs/macos.md.
#[cfg(target_os = "macos")]
pub mod macos;

/// What each platform's executor carries for a WireGuard connection.
#[cfg(target_os = "linux")]
type WireGuardConfiguration = wireguard::Configuration;
#[cfg(windows)]
type WireGuardConfiguration = windows::Configuration;
#[cfg(target_os = "macos")]
type WireGuardConfiguration = macos::Configuration;
#[cfg(target_os = "linux")]
type OpenVpnConfiguration = openvpn::Configuration;
#[cfg(windows)]
type OpenVpnConfiguration = windows::OpenVpnConfiguration;
#[cfg(target_os = "macos")]
type OpenVpnConfiguration = macos::OpenVpnConfiguration;
/// IKEv2, L2TP, PPTP and SSTP share one executor per platform.
#[cfg(desktop)]
type RemoteAccessConfiguration = remote_access::Request;

#[cfg(desktop)]
type SystemNetworks =
    Networks<WireGuardConfiguration, OpenVpnConfiguration, RemoteAccessConfiguration>;

/// Identity from the transport's peer credentials, never from a request field.
#[cfg(desktop)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// Names the caller in logs, and on Unix is who they are. On Windows it is
    /// only the last part of the user's SID.
    pub uid: u32,
    /// Who the caller is, where [`Self::uid`] does not say.
    #[cfg(windows)]
    pub account: Account,
    /// Absent when the transport cannot name the process; shared access then
    /// refuses every command that changes networking.
    pub pid: Option<u32>,
}

#[cfg(desktop)]
impl Peer {
    /// Who the caller is, for what only one user may do.
    fn account(&self) -> Account {
        #[cfg(windows)]
        return self.account;
        #[cfg(not(windows))]
        Account::Uid(self.uid)
    }
}

/// Who a caller is, whole, to tell callers apart by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Account {
    Uid(u32),
    Sid(Sid),
}

/// On Windows a number names no account: two domains can use the same.
#[cfg(any(not(windows), test))]
impl From<u32> for Account {
    fn from(uid: u32) -> Self {
        Self::Uid(uid)
    }
}

/// The bytes of a Windows security identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Sid {
    bytes: [u8; Sid::MAX_BYTES],
    length: usize,
}

impl Sid {
    /// `SECURITY_MAX_SID_SIZE`.
    pub const MAX_BYTES: usize = 68;

    pub fn new(sid: &[u8]) -> Option<Self> {
        let mut bytes = [0; Self::MAX_BYTES];
        bytes.get_mut(..sid.len())?.copy_from_slice(sid);
        (!sid.is_empty()).then_some(Self {
            bytes,
            length: sid.len(),
        })
    }
}

/// Decides whether a peer may change networking. Status needs no decision.
#[cfg(desktop)]
pub type Authorize = fn(Peer) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>;

/// How log lines name a caller, and what decides under [`Access::Shared`].
#[cfg(desktop)]
struct Callers {
    authority: &'static str,
    /// What [`Peer::uid`] is here.
    label: &'static str,
}

#[cfg(desktop)]
const LINUX_CALLERS: Callers = Callers {
    authority: "polkit",
    label: "UID",
};
/// `windows::authorization`. The label is the last part of the user's SID.
#[cfg(desktop)]
const WINDOWS_CALLERS: Callers = Callers {
    authority: "The rule for the console user and LocalSystem",
    label: "RID",
};
/// `macos::authorization`.
#[cfg(desktop)]
const MACOS_CALLERS: Callers = Callers {
    authority: "The rule for the console user and root",
    label: "UID",
};
#[cfg(desktop)]
const CALLERS: Callers = if cfg!(windows) {
    WINDOWS_CALLERS
} else if cfg!(target_os = "macos") {
    MACOS_CALLERS
} else {
    LINUX_CALLERS
};

#[cfg(desktop)]
impl Callers {
    fn decision(&self, authorized: bool, command: &str, caller: u32) -> String {
        let Self { authority, label } = self;
        let decision = if authorized { "authorized" } else { "refused" };
        format!("{authority} {decision} {command} for {label} {caller}.")
    }
}

/// Sessions under shared access belong to this principal rather than to the
/// requesting user, so any authorized user can disconnect them, as with
/// NetworkManager's system connections, and a restarted controller recovers
/// them whoever connected. It is not a real account: 0xFFFFFFFE is (uid_t)-2.
#[cfg(desktop)]
pub const SHARED_OWNER: u32 = u32::MAX - 1;

/// Who may reach a controller over a socket or pipe.
#[cfg(desktop)]
#[derive(Clone, Copy)]
enum Access {
    /// One ordinary OS user, chosen by an administrator (lab and headless use).
    User(u32),
    /// Any local user may read status; each change is authorized per request.
    Shared(Authorize),
    /// Nobody: only the app around the controller asks, by a function call
    /// (`Controller::handle_in_app`). Sessions belong to this user, the app's.
    #[cfg(mobile)]
    App(u32),
}

pub struct Controller {
    #[cfg(desktop)]
    access: Access,
    #[cfg(desktop)]
    refusals: std::sync::Mutex<refusals::Refusals>,
    #[cfg(desktop)]
    networks: SystemNetworks,
    #[cfg(mobile)]
    phone: Option<mobile::Phone>,
    #[cfg(networked)]
    last_connect: std::sync::Mutex<Option<std::time::Instant>>,
}

/// Every way of stopping ends here, once no request is left.
#[cfg(desktop)]
impl Drop for Controller {
    fn drop(&mut self) {
        let left = self.refusals().end();
        log_counts(left);
    }
}

#[cfg(desktop)]
fn log_counts(counts: Vec<refusals::Count>) {
    for refusals::Count { caller, more } in counts {
        let caller = caller.map_or("other callers".into(), |caller| {
            format!("{} {caller}", CALLERS.label)
        });
        log_warn!("request", "{more} more refused or failed from {caller}.");
    }
}

/// The engines one controller offers. At most one of them holds a session that
/// owns host networking; the other must be idle before it may connect.
///
/// The types are what this system's executors carry for a WireGuard, an
/// OpenVPN and a remote-access connection.
#[cfg(networked)]
struct Networks<W, O, R> {
    wireguard: Option<executor::Handle<W>>,
    openvpn: Option<executor::Handle<O>>,
    /// The remote-access protocols, with those this host can run.
    remote: Option<executor::Handle<R>>,
    remote_protocols: RemoteProtocols,
    /// Protocols whose bundled engine did not load or was refused. An executor
    /// they still have only recovers a saved session.
    unavailable: Vec<mastervpn_core::model::UnavailableProtocol>,
    /// Absent in tests and on the read-only controller.
    changes: Option<changes::NetworkCounter>,
    // Serializes the idle check of one engine with the other's connect acceptance.
    connect: std::sync::Arc<tokio::sync::Mutex<()>>,
    /// Edits of this computer's own connections, on the system controller.
    #[cfg(target_os = "linux")]
    host: Option<host_network::HostNetwork>,
    // Shown while all are idle, so the last outcome (such as a failure) stays visible.
    last: std::sync::Mutex<Option<Engine>>,
}

#[cfg(networked)]
impl<W, O, R> Default for Networks<W, O, R> {
    fn default() -> Self {
        Self {
            wireguard: None,
            openvpn: None,
            remote: None,
            remote_protocols: RemoteProtocols::default(),
            unavailable: Vec::new(),
            changes: None,
            connect: Default::default(),
            #[cfg(target_os = "linux")]
            host: None,
            last: Default::default(),
        }
    }
}

/// Which protocols a host can run, and why each of the others is not.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Availability {
    pub(crate) available: Vec<mastervpn_core::model::Protocol>,
    pub(crate) unavailable: Vec<mastervpn_core::model::UnavailableProtocol>,
}

/// The remote-access protocols: fixed when the controller starts (Windows,
/// macOS), or checked again for each request (Linux), so installing a
/// distribution package needs no restart.
#[cfg(networked)]
pub(crate) enum RemoteProtocols {
    Fixed(Availability),
    #[cfg(target_os = "linux")]
    Detected(fn() -> Availability),
}

#[cfg(networked)]
impl Default for RemoteProtocols {
    fn default() -> Self {
        Self::Fixed(Availability::default())
    }
}

#[cfg(networked)]
impl RemoteProtocols {
    fn current(&self) -> Availability {
        match self {
            Self::Fixed(availability) => availability.clone(),
            #[cfg(target_os = "linux")]
            Self::Detected(detect) => detect(),
        }
    }
}

/// One executor; the remote-access one serves several protocols.
#[cfg(networked)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Engine {
    WireGuard,
    OpenVpn,
    RemoteAccess,
}

#[cfg(networked)]
fn engaged(snapshot: &ConnectionSnapshot) -> bool {
    use mastervpn_core::connection::model::{ConnectionPhase, ProtectionState};
    snapshot.cleanup_required
        || snapshot.protection != ProtectionState::Off
        || !matches!(
            snapshot.phase,
            ConnectionPhase::Disconnected | ConnectionPhase::Failed
        )
}

/// Whether an executor's session is the one named.
#[cfg(networked)]
fn holds(snapshots: &tokio::sync::watch::Receiver<ConnectionSnapshot>, session: &str) -> bool {
    let snapshot = snapshots.borrow();
    let identity = snapshot.session.as_ref();
    identity.is_some_and(|identity| identity.id == session)
}

#[cfg(networked)]
impl<W, O, R> Networks<W, O, R> {
    fn snapshots(
        &self,
    ) -> impl Iterator<Item = (Engine, &tokio::sync::watch::Receiver<ConnectionSnapshot>)> {
        let wireguard = self
            .wireguard
            .as_ref()
            .map(|handle| (Engine::WireGuard, &handle.snapshots));
        let openvpn = self
            .openvpn
            .as_ref()
            .map(|handle| (Engine::OpenVpn, &handle.snapshots));
        let remote = self
            .remote
            .as_ref()
            .map(|handle| (Engine::RemoteAccess, &handle.snapshots));
        wireguard.into_iter().chain(openvpn).chain(remote)
    }

    /// Whether a session holds networking or its guard, readable from outside
    /// the controller. An executor that stopped keeps its last answer.
    #[cfg(target_os = "linux")]
    fn engagement(&self) -> impl Fn() -> bool + Send + Sync + 'static {
        let snapshots: Vec<_> = self
            .snapshots()
            .map(|(_, snapshots)| snapshots.clone())
            .collect();
        move || snapshots.iter().any(|snapshot| engaged(&snapshot.borrow()))
    }

    #[cfg(desktop)]
    fn any(&self) -> bool {
        self.wireguard.is_some() || self.openvpn.is_some() || self.remote.is_some()
    }

    /// Whether the bundled engine of `protocol` did not load or was refused.
    fn lacks_engine(&self, protocol: &mastervpn_core::model::Protocol) -> bool {
        self.unavailable
            .iter()
            .any(|unavailable| unavailable.protocol == *protocol)
    }

    fn protocols(&self) -> Availability {
        use mastervpn_core::model::Protocol;
        let mut result = Availability {
            unavailable: self.unavailable.clone(),
            ..Availability::default()
        };
        for (engine, _) in self.snapshots() {
            match engine {
                Engine::WireGuard => result.available.push(Protocol::WireGuard),
                Engine::OpenVpn if self.lacks_engine(&Protocol::OpenVPN) => {}
                Engine::OpenVpn => result.available.push(Protocol::OpenVPN),
                Engine::RemoteAccess => {
                    let remote = self.remote_protocols.current();
                    result.available.extend(remote.available);
                    result.unavailable.extend(remote.unavailable);
                }
            }
        }
        result
    }

    fn current(&self) -> Result<ConnectionSnapshot, ErrorCode> {
        let mut chosen = None;
        for (engine, snapshots) in self.snapshots() {
            // A closed sender means the executor stopped: never report it as idle.
            snapshots
                .has_changed()
                .map_err(|_| ErrorCode::NetworkingUnavailable)?;
            let snapshot = snapshots.borrow().clone();
            if engaged(&snapshot) {
                return Ok(snapshot);
            }
            let last = *self
                .last
                .lock()
                .map_err(|_| ErrorCode::NetworkingUnavailable)?;
            if chosen.is_none() || last == Some(engine) {
                chosen = Some(snapshot);
            }
        }
        chosen.ok_or(ErrorCode::NetworkingUnavailable)
    }

    /// Hold the returned guard until the chosen engine has accepted or refused.
    async fn begin_connect(
        &self,
        engine: Engine,
    ) -> Result<tokio::sync::MutexGuard<'_, ()>, ErrorCode> {
        let guard = self.connect.lock().await;
        #[cfg(target_os = "linux")]
        if self
            .host
            .as_ref()
            .is_some_and(host_network::HostNetwork::blocks_connect)
        {
            return Err(ErrorCode::HostChangePending);
        }
        for (other, snapshots) in self.snapshots() {
            if other != engine && engaged(&snapshots.borrow()) {
                return Err(ErrorCode::Busy);
            }
        }
        *self
            .last
            .lock()
            .map_err(|_| ErrorCode::NetworkingUnavailable)? = Some(engine);
        Ok(guard)
    }

    async fn disconnect(
        &self,
        owner: u32,
        session: String,
    ) -> Result<ConnectionSnapshot, executor::Error> {
        if let Some(handle) = &self.openvpn
            && holds(&handle.snapshots, &session)
        {
            return handle.disconnect(owner, session).await;
        }
        if let Some(handle) = &self.remote
            && holds(&handle.snapshots, &session)
        {
            return handle.disconnect(owner, session).await;
        }
        // No owner: the first engine answers with its own stale-session error.
        if let Some(handle) = &self.wireguard {
            handle.disconnect(owner, session).await
        } else if let Some(handle) = &self.openvpn {
            handle.disconnect(owner, session).await
        } else if let Some(handle) = &self.remote {
            handle.disconnect(owner, session).await
        } else {
            Err(executor::Error::Unavailable)
        }
    }

    /// What an OpenVPN server asks the user before it goes on.
    async fn authentication(
        &self,
        owner: u32,
        session_id: String,
    ) -> Result<mastervpn_core::model::AuthenticationPrompt, ErrorCode> {
        let handle = self
            .openvpn
            .as_ref()
            .ok_or(ErrorCode::NetworkingUnavailable)?;
        let offer = handle
            .authentication(owner, session_id.clone())
            .await
            .map_err(control_error)?;
        Ok(mastervpn_core::model::AuthenticationPrompt {
            session_id,
            challenge_id: offer.id.to_string(),
            prompt: offer.challenge.prompt().to_owned().into(),
            echo: offer.challenge.echo(),
            response_required: offer.challenge.response_required(),
            expires_in_millis: offer
                .expires_in
                .as_millis()
                .max(1)
                .try_into()
                .map_err(|_| ErrorCode::NetworkingUnavailable)?,
        })
    }

    async fn open_sign_in(
        &self,
        owner: u32,
        caller: Account,
        session: String,
        host: String,
        approve: bool,
    ) -> Result<mastervpn_core::openvpn::web_sign_in::SignInPage, executor::Error> {
        if let Some(handle) = &self.remote
            && holds(&handle.snapshots, &session)
        {
            handle
                .open_sign_in(owner, caller, session, host, approve)
                .await
        } else if let Some(handle) = &self.openvpn {
            handle
                .open_sign_in(owner, caller, session, host, approve)
                .await
        } else {
            Err(executor::Error::Unavailable)
        }
    }
}

#[cfg(desktop)]
impl Controller {
    pub fn new(allowed_uid: u32) -> Result<Self, &'static str> {
        if allowed_uid == 0 || allowed_uid >= SHARED_OWNER {
            return Err("Configure the numeric UID of the ordinary desktop user, not root.");
        }
        Ok(Self::with_access(Access::User(allowed_uid)))
    }

    /// Shared access: see [`SHARED_OWNER`]. Executors must use that owner.
    pub fn shared(authorize: Authorize) -> Self {
        Self::with_access(Access::Shared(authorize))
    }

    /// The owner that executors serving this controller must be created with.
    pub fn executor_owner(&self) -> u32 {
        match self.access {
            Access::User(uid) => uid,
            Access::Shared(_) => SHARED_OWNER,
            #[cfg(mobile)]
            Access::App(uid) => uid,
        }
    }

    fn with_access(access: Access) -> Self {
        Self {
            access,
            refusals: Default::default(),
            networks: Networks::default(),
            #[cfg(mobile)]
            phone: None,
            last_connect: std::sync::Mutex::new(None),
        }
    }

    /// Whether a peer may hold a connection to the controller at all.
    pub fn permits(&self, peer_uid: u32) -> bool {
        match self.access {
            Access::User(uid) => peer_uid == uid,
            Access::Shared(_) => true,
            #[cfg(mobile)]
            Access::App(_) => false,
        }
    }

    pub async fn handle(&self, peer_uid: u32, request: Request) -> Response {
        self.handle_peer(
            Peer {
                uid: peer_uid,
                #[cfg(windows)]
                account: Account::Uid(peer_uid),
                pid: None,
            },
            request,
        )
        .await
    }

    /// Logs why a request of `peer` was not carried out. Callers decide how
    /// often that happens, so each has only so many lines and then a count.
    fn log_refusal(&self, peer: Peer, reason: std::fmt::Arguments<'_>) {
        self.log_refusal_of(Some(peer), reason);
    }

    /// Without a `peer`, for a connection whose caller is not yet identified:
    /// all of those share their lines.
    fn log_refusal_of(&self, peer: Option<Peer>, reason: std::fmt::Arguments<'_>) {
        self.log_refusal_counts();
        let caller = peer.map(|peer| (peer.account(), peer.uid));
        if self.refusals().admit(caller, std::time::Instant::now()) {
            log_warn!("request", "{reason}");
        }
    }

    /// Logs the counts that are due. Every request asks, so no timer has to;
    /// what is not due when the controller stops, its drop logs.
    fn log_refusal_counts(&self) {
        let due = self.refusals().due(std::time::Instant::now());
        log_counts(due);
    }

    fn refusals(&self) -> std::sync::MutexGuard<'_, refusals::Refusals> {
        self.refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub async fn handle_peer(&self, peer: Peer, request: Request) -> Response {
        let name = command_name(&request.command);
        self.log_refusal_counts();
        let result = if !self.permits(peer.uid) {
            self.log_refusal(
                peer,
                format_args!(
                    "Refused a request from {} {}: not the allowed user.",
                    CALLERS.label, peer.uid
                ),
            );
            Err(ErrorCode::PermissionDenied)
        } else if request.protocol_version != PROTOCOL_VERSION {
            self.log_refusal(
                peer,
                format_args!(
                    "Refused a request from {} {}: protocol version {}, this controller speaks {}.",
                    CALLERS.label, peer.uid, request.protocol_version, PROTOCOL_VERSION
                ),
            );
            Err(ErrorCode::UnsupportedVersion)
        } else if let Command::HostNetwork { request } = request.command {
            // Authorized on its own: connecting needs no administrator.
            self.host_network(peer, request).await
        } else {
            match self.access {
                Access::User(uid) => self.command(uid, peer, request.command).await,
                Access::Shared(authorize) => {
                    if matches!(request.command, Command::Status {}) {
                        self.command(SHARED_OWNER, peer, request.command).await
                    } else if authorize(peer).await {
                        // Log reads repeat every second while someone watches.
                        if !matches!(request.command, Command::Logs { .. }) {
                            log_debug!("request", "{}", CALLERS.decision(true, name, peer.uid));
                        }
                        self.command(SHARED_OWNER, peer, request.command).await
                    } else {
                        let refused = CALLERS.decision(false, name, peer.uid);
                        self.log_refusal(peer, format_args!("{refused}"));
                        Err(ErrorCode::PermissionDenied)
                    }
                }
                #[cfg(mobile)]
                Access::App(_) => Err(ErrorCode::PermissionDenied),
            }
        };
        // Refusals of who and which version are logged where they happen.
        if let Err(code) = &result
            && !matches!(
                code,
                ErrorCode::PermissionDenied
                    | ErrorCode::UnsupportedVersion
                    // How the desktop learns that editing is locked.
                    | ErrorCode::Locked
            )
        {
            if *code == ErrorCode::AdministratorRequired {
                let refused = CALLERS.decision(false, name, peer.uid);
                self.log_refusal(peer, format_args!("{refused}"));
            } else {
                self.log_refusal(peer, format_args!("The {name} request failed: {code:?}."));
            }
        }
        Response {
            protocol_version: PROTOCOL_VERSION,
            request_id: request.request_id,
            result,
        }
    }

    #[cfg(target_os = "linux")]
    async fn host_network(
        &self,
        peer: Peer,
        request: mastervpn_ipc::HostNetworkRequest,
    ) -> Result<Reply, ErrorCode> {
        match &self.networks.host {
            Some(host) => host.handle(peer, request).await,
            None => Err(ErrorCode::NetworkingUnavailable),
        }
    }

    #[cfg(not(target_os = "linux"))]
    async fn host_network(
        &self,
        _peer: Peer,
        _request: mastervpn_ipc::HostNetworkRequest,
    ) -> Result<Reply, ErrorCode> {
        Err(ErrorCode::NetworkingUnavailable)
    }

    /// Whether this computer's connections can be edited now.
    async fn edits_host_network(&self) -> bool {
        #[cfg(target_os = "linux")]
        if let Some(host) = &self.networks.host {
            return host.available().await;
        }
        false
    }

    /// `owner` is whose session it is, `caller` who asks.
    async fn command(
        &self,
        owner: u32,
        caller: Peer,
        command: Command,
    ) -> Result<Reply, ErrorCode> {
        if let Command::Logs { after } = command {
            return Ok(Reply::Logs(logging::read(after)));
        }
        if self.networks.any() {
            use mastervpn_core::connection::{ProfileRef, model::ProtectionMode};
            let networks = &self.networks;
            let snapshot = match command {
                Command::Status {} => networks.current()?,
                Command::Connect {
                    profile_id,
                    profile_revision,
                    source,
                    allow_bootstrap_dns,
                    destinations,
                    allow_lan,
                    allow_incoming,
                    other_vpns,
                    app_rules,
                    apps,
                    domains,
                    dns,
                } => {
                    let Some(handle) = &networks.wireguard else {
                        return Err(ErrorCode::NetworkingUnavailable);
                    };
                    self.throttle()?;
                    if !apps.is_empty() {
                        return Err(ErrorCode::AppRulesUnavailable);
                    }
                    let profile = ProfileRef::new(&profile_id, profile_revision)
                        .map_err(|_| ErrorCode::InvalidProfile)?;
                    let local = if allow_lan {
                        local_networks()
                    } else {
                        Vec::new()
                    };
                    let app_rules = app_rules
                        .map(|mode| request_app_rules(mode, caller.uid, &local))
                        .transpose()?;
                    let summary = format!(
                        "Connect WireGuard profile {profile_id} revision {profile_revision}: {}, local networks {}, incoming {}, {} other VPNs, {} name rules.",
                        destinations
                            .as_ref()
                            .map_or("profile routes".into(), |d| format!(
                                "{} destinations",
                                d.len()
                            )),
                        if allow_lan { "direct" } else { "tunneled" },
                        incoming_word(allow_incoming),
                        other_vpns.len(),
                        domains
                            .as_ref()
                            .map_or(0, |d| d.tunnel.len() + d.direct.len()),
                    );
                    let config = parse_wireguard(
                        source,
                        allow_bootstrap_dns,
                        destinations,
                        &local,
                        domains,
                        dns,
                        other_vpns,
                    )
                    .map_err(|error| {
                        self.log_refusal(
                            caller,
                            format_args!("Refused the WireGuard profile: {error}"),
                        );
                        ErrorCode::InvalidProfile
                    })?;
                    let config = config.with_incoming(allow_incoming);
                    #[cfg(target_os = "linux")]
                    let config = config.with_app_rules(app_rules);
                    #[cfg(not(target_os = "linux"))]
                    let _ = app_rules;
                    let _exclusive = networks.begin_connect(Engine::WireGuard).await?;
                    log_info!("request", "{summary}");
                    handle
                        .connect(owner, profile, ProtectionMode::WhileActive, config)
                        .await
                        .map_err(control_error)?
                }
                Command::ConnectOpenVpn {
                    profile_id,
                    profile_revision,
                    configuration,
                } => {
                    let Some(handle) = &networks.openvpn else {
                        return Err(ErrorCode::NetworkingUnavailable);
                    };
                    if networks.lacks_engine(&mastervpn_core::model::Protocol::OpenVPN) {
                        self.log_refusal(
                            caller,
                            format_args!("Refused OpenVPN: this controller cannot run it."),
                        );
                        return Err(ErrorCode::NetworkingUnavailable);
                    }
                    self.throttle()?;
                    if !configuration.apps.is_empty() {
                        return Err(ErrorCode::AppRulesUnavailable);
                    }
                    let profile = ProfileRef::new(&profile_id, profile_revision)
                        .map_err(|_| ErrorCode::InvalidProfile)?;
                    let local = if configuration.allow_lan {
                        local_networks()
                    } else {
                        Vec::new()
                    };
                    let app_rules = configuration
                        .app_rules
                        .map(|mode| request_app_rules(mode, caller.uid, &local))
                        .transpose()?;
                    let summary = format!(
                        "Connect OpenVPN profile {profile_id} revision {profile_revision}: remote {}, {} destinations, local networks {}, incoming {}, {} other VPNs, {} name rules.",
                        configuration
                            .remote
                            .map_or("random".into(), |index| index.to_string()),
                        configuration.destinations.len(),
                        if configuration.allow_lan {
                            "direct"
                        } else {
                            "tunneled"
                        },
                        incoming_word(configuration.allow_incoming),
                        configuration.other_vpns.len(),
                        configuration
                            .domains
                            .as_ref()
                            .map_or(0, |d| d.tunnel.len() + d.direct.len()),
                    );
                    let config = parse_openvpn(configuration, &local, caller.account(), app_rules)
                        .map_err(|error| {
                            self.log_refusal(
                                caller,
                                format_args!("Refused the OpenVPN profile: {error}"),
                            );
                            ErrorCode::InvalidProfile
                        })?;
                    let _exclusive = networks.begin_connect(Engine::OpenVpn).await?;
                    log_info!("request", "{summary}");
                    handle
                        .connect(owner, profile, ProtectionMode::WhileActive, config)
                        .await
                        .map_err(control_error)?
                }
                Command::ConnectRemoteAccess {
                    profile_id,
                    profile_revision,
                    configuration,
                } => {
                    let Some(handle) = &networks.remote else {
                        return Err(ErrorCode::NetworkingUnavailable);
                    };
                    self.throttle()?;
                    if !configuration.apps.is_empty() {
                        return Err(ErrorCode::AppRulesUnavailable);
                    }
                    let profile = ProfileRef::new(&profile_id, profile_revision)
                        .map_err(|_| ErrorCode::InvalidProfile)?;
                    let local = if configuration.allow_lan {
                        local_networks()
                    } else {
                        Vec::new()
                    };
                    let app_rules = configuration
                        .app_rules
                        .map(|mode| request_app_rules(mode, caller.uid, &local))
                        .transpose()?;
                    let request =
                        parse_remote_access(configuration, &local, caller.account(), app_rules)
                            .map_err(|error| {
                                self.log_refusal(
                                    caller,
                                    format_args!("Refused the remote-access profile: {error}"),
                                );
                                ErrorCode::InvalidProfile
                            })?;
                    let protocol = request.protocol().model();
                    if !networks
                        .remote_protocols
                        .current()
                        .available
                        .contains(&protocol)
                    {
                        self.log_refusal(
                            caller,
                            format_args!(
                                "Refused {}: this controller cannot run it.",
                                request.protocol().label()
                            ),
                        );
                        return Err(ErrorCode::NetworkingUnavailable);
                    }
                    let summary = format!(
                        "Connect {} profile {profile_id} revision {profile_revision}: {} destinations, local networks {}, incoming {}, {} other VPNs.",
                        request.protocol().label(),
                        request.routes.destinations().len(),
                        if request.local.is_empty() {
                            "tunneled"
                        } else {
                            "direct"
                        },
                        incoming_word(request.routes.admits_incoming()),
                        request.other_vpns.allowed().len(),
                    );
                    let _exclusive = networks.begin_connect(Engine::RemoteAccess).await?;
                    log_info!("request", "{summary}");
                    handle
                        .connect(owner, profile, ProtectionMode::WhileActive, request)
                        .await
                        .map_err(control_error)?
                }
                Command::Disconnect { session_id } => {
                    // The caller's text: only a session's own ID enters the log.
                    let session = uuid::Uuid::parse_str(&session_id);
                    let snapshot = networks
                        .disconnect(owner, session_id)
                        .await
                        .map_err(control_error)?;
                    if let Ok(session) = session {
                        log_info!("request", "Disconnect session {session}.");
                    }
                    snapshot
                }
                Command::Authentication { session_id } => {
                    let prompt = networks.authentication(owner, session_id).await?;
                    return Ok(Reply::Authentication(prompt));
                }
                Command::AnswerAuthentication {
                    session_id,
                    challenge_id,
                    response,
                } => {
                    let Some(handle) = &networks.openvpn else {
                        return Err(ErrorCode::NetworkingUnavailable);
                    };
                    handle
                        .answer_authentication(owner, session_id, challenge_id, response)
                        .await
                        .map_err(control_error)?
                }
                Command::OpenSignIn {
                    session_id,
                    host,
                    approve,
                } => {
                    let page = networks
                        .open_sign_in(owner, caller.account(), session_id, host, approve)
                        .await
                        .map_err(control_error)?;
                    return Ok(Reply::SignIn(mastervpn_ipc::SignInUrl {
                        url: page.url().to_owned().into(),
                    }));
                }
                Command::Logs { after } => return Ok(Reply::Logs(logging::read(after))),
                Command::SetLockdown { enabled, allow_lan } => {
                    set_lockdown(enabled, allow_lan).await?;
                    networks.current()?
                }
                Command::PauseLockdown { seconds } => {
                    pause_lockdown(seconds).await?;
                    networks.current()?
                }
                Command::EnsureAppRules {} => {
                    ensure_app_rules(caller.uid)?;
                    networks.current()?
                }
                Command::HostNetwork { .. } => return Err(ErrorCode::NetworkingUnavailable),
            };
            return Ok(Reply::Status(Box::new(status(
                snapshot,
                networks.protocols(),
                networks
                    .changes
                    .as_ref()
                    .map_or(0, changes::NetworkCounter::value),
                self.edits_host_network().await,
            ))));
        }
        let _ = (owner, caller);
        match command {
            Command::Status {} => Ok(Reply::Status(Box::new(status(
                ConnectionSnapshot::default(),
                Availability::default(),
                0,
                false,
            )))),
            _ => Err(ErrorCode::NetworkingUnavailable),
        }
    }

    fn request_limit(&self) -> usize {
        if self.networks.any() {
            mastervpn_ipc::frame::MAX_MESSAGE_BYTES
        } else {
            mastervpn_ipc::frame::MAX_STATUS_BYTES
        }
    }
}

#[cfg(networked)]
impl Controller {
    fn throttle(&self) -> Result<(), ErrorCode> {
        // Bound parsing independently of the socket's byte/time limits.
        let mut last = self
            .last_connect
            .lock()
            .map_err(|_| ErrorCode::NetworkingUnavailable)?;
        if last.is_some_and(|at| at.elapsed() < std::time::Duration::from_millis(500)) {
            return Err(ErrorCode::RateLimited);
        }
        *last = Some(std::time::Instant::now());
        Ok(())
    }
}

/// A command's name for the log, without any of its fields.
fn command_name(command: &Command) -> &'static str {
    match command {
        Command::Status {} => "status",
        Command::Connect { .. } => "connect",
        Command::ConnectOpenVpn { .. } => "connect-openvpn",
        Command::ConnectRemoteAccess { .. } => "connect-remote-access",
        Command::Disconnect { .. } => "disconnect",
        Command::Authentication { .. } => "authentication",
        Command::AnswerAuthentication { .. } => "answer-authentication",
        Command::OpenSignIn { .. } => "open-sign-in",
        Command::Logs { .. } => "logs",
        Command::SetLockdown { .. } => "set-lockdown",
        Command::PauseLockdown { .. } => "pause-lockdown",
        Command::EnsureAppRules {} => "ensure-app-rules",
        Command::HostNetwork { .. } => "host-network",
    }
}

#[cfg(target_os = "linux")]
async fn set_lockdown(enabled: bool, allow_lan: bool) -> Result<(), ErrorCode> {
    wireguard::lockdown::set(enabled, allow_lan)
        .await
        .map_err(|error| {
            log_warn!("lockdown", "The setting could not be changed: {error}");
            ErrorCode::NetworkingUnavailable
        })
}

#[cfg(target_os = "linux")]
async fn pause_lockdown(seconds: u32) -> Result<(), ErrorCode> {
    wireguard::lockdown::pause(seconds)
        .await
        .map_err(|_| ErrorCode::NetworkingUnavailable)
}

#[cfg(target_os = "linux")]
fn lockdown_status() -> Option<mastervpn_ipc::LockdownStatus> {
    wireguard::lockdown::status()
}

#[cfg(windows)]
async fn set_lockdown(enabled: bool, allow_lan: bool) -> Result<(), ErrorCode> {
    change_lockdown(move || windows::lockdown::set(enabled, allow_lan))
        .await
        .map_err(|error| {
            log_warn!("lockdown", "The setting could not be changed: {error}");
            ErrorCode::NetworkingUnavailable
        })
}

#[cfg(windows)]
async fn pause_lockdown(seconds: u32) -> Result<(), ErrorCode> {
    change_lockdown(move || windows::lockdown::pause(seconds))
        .await
        .map_err(|_| ErrorCode::NetworkingUnavailable)
}

/// Off the pipe's thread, which everybody's requests share: a change may wait
/// for the filtering engine. Once begun it ends, also if the request does not.
#[cfg(windows)]
async fn change_lockdown(
    change: impl FnOnce() -> std::io::Result<()> + Send + 'static,
) -> std::io::Result<()> {
    tokio::task::spawn_blocking(change)
        .await
        .map_err(std::io::Error::other)?
}

#[cfg(windows)]
fn lockdown_status() -> Option<mastervpn_ipc::LockdownStatus> {
    windows::lockdown::status()
}

#[cfg(target_os = "macos")]
async fn set_lockdown(enabled: bool, allow_lan: bool) -> Result<(), ErrorCode> {
    macos::lockdown::set(enabled, allow_lan)
        .await
        .map_err(|error| {
            log_warn!("lockdown", "The setting could not be changed: {error}");
            ErrorCode::NetworkingUnavailable
        })
}

#[cfg(target_os = "macos")]
async fn pause_lockdown(seconds: u32) -> Result<(), ErrorCode> {
    macos::lockdown::pause(seconds)
        .await
        .map_err(|_| ErrorCode::NetworkingUnavailable)
}

#[cfg(target_os = "macos")]
fn lockdown_status() -> Option<mastervpn_ipc::LockdownStatus> {
    macos::lockdown::status()
}

/// What each platform's engine takes for the apps of a connection.
#[cfg(target_os = "linux")]
type SessionApps = mastervpn_core::app_rules::AppRules;
#[cfg(any(windows, target_os = "macos"))]
enum SessionApps {}

/// The apps `mode` sets apart for `user`, whose slice is looked up here.
#[cfg(target_os = "linux")]
fn request_app_rules(
    mode: mastervpn_ipc::AppMode,
    user: u32,
    local: &[ipnet::IpNet],
) -> Result<SessionApps, ErrorCode> {
    wireguard::app_rules::request(mode, user, local).map_err(app_rules_error)
}

#[cfg(target_os = "linux")]
fn ensure_app_rules(user: u32) -> Result<(), ErrorCode> {
    wireguard::app_rules::ensure(user).map_err(app_rules_error)
}

#[cfg(target_os = "linux")]
fn app_rules_error(refused: wireguard::app_rules::Refused) -> ErrorCode {
    use wireguard::app_rules::Refused;
    match refused {
        Refused::Unsupported => ErrorCode::AppRulesUnavailable,
        Refused::SliceMissing => ErrorCode::AppSliceMissing,
        Refused::OtherUser => ErrorCode::AppRulesOtherUser,
    }
}

#[cfg(target_os = "linux")]
fn app_rules_status() -> Option<mastervpn_ipc::AppRulesStatus> {
    wireguard::app_rules::status()
}

#[cfg(target_os = "linux")]
fn sets_apps_apart() -> bool {
    wireguard::app_rules::supported()
}

#[cfg(any(windows, target_os = "macos"))]
fn request_app_rules(
    _: mastervpn_ipc::AppMode,
    _: u32,
    _: &[ipnet::IpNet],
) -> Result<SessionApps, ErrorCode> {
    Err(ErrorCode::AppRulesUnavailable)
}

#[cfg(any(windows, target_os = "macos"))]
fn ensure_app_rules(_: u32) -> Result<(), ErrorCode> {
    Err(ErrorCode::AppRulesUnavailable)
}

#[cfg(any(windows, target_os = "macos"))]
fn app_rules_status() -> Option<mastervpn_ipc::AppRulesStatus> {
    None
}

#[cfg(any(windows, target_os = "macos"))]
fn sets_apps_apart() -> bool {
    false
}

/// Linux builds every feature; the Windows and macOS controllers report and
/// enforce the lists in `session_config`.
#[cfg(target_os = "linux")]
const SUPPORTED_FEATURES: &[mastervpn_ipc::ControllerFeature] =
    mastervpn_ipc::ControllerFeature::ALL;
#[cfg(any(windows, target_os = "macos"))]
const SUPPORTED_FEATURES: &[mastervpn_ipc::ControllerFeature] = session_config::FEATURES;

#[cfg(desktop)]
fn status(
    connection: ConnectionSnapshot,
    protocols: Availability,
    network_changes: u32,
    edits_host_network: bool,
) -> ControllerStatus {
    let lockdown = lockdown_status();
    ControllerStatus {
        version: env!("CARGO_PKG_VERSION").into(),
        tunnel_available: !protocols.available.is_empty(),
        supported_protocols: protocols.available,
        unavailable_protocols: protocols.unavailable,
        // Lockdown only where this controller enforces it (not in labs), edits
        // only while NetworkManager runs, and app rules only where the kernel
        // took the program.
        supported_features: SUPPORTED_FEATURES
            .iter()
            .copied()
            .filter(|feature| match feature {
                mastervpn_ipc::ControllerFeature::Lockdown => lockdown.is_some(),
                mastervpn_ipc::ControllerFeature::HostNetwork => edits_host_network,
                mastervpn_ipc::ControllerFeature::AppRules => sets_apps_apart(),
                _ => true,
            })
            .collect(),
        checks: host_checks(),
        connection,
        lockdown,
        app_rules: app_rules_status(),
        network_changes,
    }
}

#[cfg(target_os = "linux")]
fn local_networks() -> Vec<ipnet::IpNet> {
    mastervpn_core::policy::local_networks(&linux::interface_addresses())
}

#[cfg(windows)]
fn local_networks() -> Vec<ipnet::IpNet> {
    mastervpn_core::policy::local_networks(&windows::interface_addresses())
}

#[cfg(target_os = "macos")]
fn local_networks() -> Vec<ipnet::IpNet> {
    mastervpn_core::policy::local_networks(&macos::interface_addresses())
}

/// For the log's line about a connect request.
#[cfg(desktop)]
fn incoming_word(allowed: bool) -> &'static str {
    if allowed { "allowed" } else { "blocked" }
}

#[cfg(target_os = "linux")]
fn parse_openvpn(
    input: mastervpn_ipc::OpenVpnInput,
    local: &[ipnet::IpNet],
    caller: Account,
    app_rules: Option<SessionApps>,
) -> Result<OpenVpnConfiguration, Box<dyn std::error::Error>> {
    let mut config = openvpn::Configuration::parse_excluding(input, local)?;
    config.app_rules = app_rules;
    if let Some(sign_in) = config.sign_in() {
        sign_in.started_by(caller);
    }
    Ok(config)
}

#[cfg(any(windows, target_os = "macos"))]
fn parse_openvpn(
    input: mastervpn_ipc::OpenVpnInput,
    local: &[ipnet::IpNet],
    caller: Account,
    app_rules: Option<SessionApps>,
) -> Result<OpenVpnConfiguration, Box<dyn std::error::Error>> {
    let _ = app_rules;
    let config = OpenVpnConfiguration::parse_excluding(input, local)?;
    if let Some(sign_in) = config.sign_in() {
        sign_in.started_by(caller);
    }
    Ok(config)
}

#[cfg(target_os = "linux")]
fn parse_wireguard(
    source: zeroize::Zeroizing<String>,
    allow_bootstrap_dns: bool,
    destinations: Option<Vec<String>>,
    local: &[ipnet::IpNet],
    domains: Option<mastervpn_ipc::DomainSelection>,
    dns: Option<mastervpn_core::model::DnsChoice>,
    other_vpns: Vec<String>,
) -> Result<WireGuardConfiguration, Box<dyn std::error::Error>> {
    wireguard::Configuration::parse_excluding(
        source,
        allow_bootstrap_dns,
        destinations,
        local,
        domains,
    )
    .and_then(|config| config.with_dns_choice(dns))
    .and_then(|config| config.with_other_vpns(other_vpns))
}

#[cfg(any(windows, target_os = "macos"))]
fn parse_wireguard(
    source: zeroize::Zeroizing<String>,
    allow_bootstrap_dns: bool,
    destinations: Option<Vec<String>>,
    local: &[ipnet::IpNet],
    domains: Option<mastervpn_ipc::DomainSelection>,
    dns: Option<mastervpn_core::model::DnsChoice>,
    other_vpns: Vec<String>,
) -> Result<WireGuardConfiguration, Box<dyn std::error::Error>> {
    WireGuardConfiguration::parse_excluding(
        source,
        allow_bootstrap_dns,
        destinations,
        local,
        domains,
        dns,
    )
    .and_then(|config| config.with_other_vpns(other_vpns))
}

#[cfg(desktop)]
fn parse_remote_access(
    input: mastervpn_ipc::RemoteAccessInput,
    local: &[ipnet::IpNet],
    caller: Account,
    app_rules: Option<SessionApps>,
) -> Result<RemoteAccessConfiguration, remote_access::RequestError> {
    let request = remote_access::Request::parse(
        input,
        local,
        mastervpn_core::remote_access::Platform::current(),
    )?;
    if let Some(sign_in) = &request.sign_in {
        sign_in.started_by(caller);
    }
    #[cfg(target_os = "linux")]
    let request = remote_access::Request {
        app_rules,
        ..request
    };
    #[cfg(not(target_os = "linux"))]
    let _ = app_rules;
    Ok(request)
}

#[cfg(networked)]
fn control_error(error: executor::Error) -> ErrorCode {
    use mastervpn_core::connection::ControlError;
    match error {
        executor::Error::Unavailable => ErrorCode::NetworkingUnavailable,
        executor::Error::Control(error) => match error {
            ControlError::PermissionDenied => ErrorCode::PermissionDenied,
            ControlError::Busy => ErrorCode::Busy,
            ControlError::StaleSession => ErrorCode::StaleSession,
            ControlError::StaleChallenge => ErrorCode::StaleChallenge,
            ControlError::ChallengeExpired => ErrorCode::ChallengeExpired,
            ControlError::RecoveryRequired => ErrorCode::RecoveryRequired,
            ControlError::InvalidProfile => ErrorCode::InvalidProfile,
            ControlError::InvalidResponse => ErrorCode::InvalidAuthenticationResponse,
        },
        executor::Error::SignInNotApproved => ErrorCode::SignInNotApproved,
    }
}

#[cfg(all(test, target_os = "linux"))]
mod controller_tests;

#[cfg(all(test, desktop))]
mod tests {
    use super::*;

    fn logs(after: Option<u64>) -> Request {
        Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: 11,
            command: Command::Logs { after },
        }
    }

    #[test]
    fn the_log_names_what_decides_on_each_platform() {
        for (callers, authorized, line) in [
            (LINUX_CALLERS, true, "polkit authorized connect for UID 7."),
            (LINUX_CALLERS, false, "polkit refused connect for UID 7."),
            (
                WINDOWS_CALLERS,
                true,
                "The rule for the console user and LocalSystem authorized connect for RID 7.",
            ),
            (
                MACOS_CALLERS,
                false,
                "The rule for the console user and root refused connect for UID 7.",
            ),
        ] {
            assert_eq!(callers.decision(authorized, "connect", 7), line);
        }
    }

    #[tokio::test]
    async fn the_log_is_read_by_authorized_users_only() {
        let controller = Controller::new(1000).unwrap();
        // A refused request is itself logged.
        let refused = controller.handle(1001, logs(None)).await;
        assert!(matches!(refused.result, Err(ErrorCode::PermissionDenied)));
        let Ok(Reply::Logs(batch)) = controller.handle(1000, logs(None)).await.result else {
            panic!("expected log records");
        };
        assert!(batch.records.iter().any(|record| record.source == "request"
            && record.level == mastervpn_core::logs::LogLevel::Warn
            && record.message.contains(&format!("{} 1001", CALLERS.label))));
        let next: u64 = batch.next.parse().unwrap();
        let Ok(Reply::Logs(later)) = controller.handle(1000, logs(Some(next))).await.result else {
            panic!("expected log records");
        };
        assert!(
            later
                .records
                .iter()
                .all(|record| record.sequence.parse::<u64>().unwrap() > next)
        );

        // Shared access asks polkit, as for any networking command.
        let deny: Authorize = |_| Box::pin(async { false });
        let allow: Authorize = |_| Box::pin(async { true });
        let peer = Peer {
            uid: 1000,
            #[cfg(windows)]
            account: Account::Uid(1000),
            pid: Some(1),
        };
        assert!(matches!(
            Controller::shared(deny)
                .handle_peer(peer, logs(None))
                .await
                .result,
            Err(ErrorCode::PermissionDenied)
        ));
        assert!(matches!(
            Controller::shared(allow)
                .handle_peer(peer, logs(None))
                .await
                .result,
            Ok(Reply::Logs(_))
        ));
    }

    #[tokio::test]
    async fn denies_other_users_before_inspecting_requests() {
        let controller = Controller::new(1000).unwrap();
        for uid in [0, 1001, u32::MAX] {
            assert!(!controller.permits(uid));
            let mut request = Request::status(4);
            request.protocol_version += 1;
            let response = controller.handle(uid, request).await;
            assert!(matches!(response.result, Err(ErrorCode::PermissionDenied)));
            assert_eq!(response.request_id, 4);
        }
        assert!(Controller::new(0).is_err());
        assert!(Controller::new(u32::MAX).is_err());
    }

    #[tokio::test]
    async fn authorized_status_never_claims_tunnel_support() {
        let controller = Controller::new(1000).unwrap();
        let status = controller
            .handle(1000, Request::status(7))
            .await
            .result
            .unwrap()
            .into_status()
            .unwrap();
        assert!(!status.tunnel_available);
        assert!(!status.checks.is_empty());
        let mut request = Request::status(8);
        request.protocol_version += 1;
        assert!(matches!(
            controller.handle(1000, request).await.result,
            Err(ErrorCode::UnsupportedVersion)
        ));
        for command in [
            Command::Connect {
                dns: None,
                profile_id: "invalid".into(),
                profile_revision: 0,
                source: zeroize::Zeroizing::new("secret".into()),
                allow_bootstrap_dns: false,
                destinations: None,
                allow_lan: false,
                allow_incoming: false,
                other_vpns: Vec::new(),
                app_rules: None,
                apps: Vec::new(),
                domains: None,
            },
            Command::Disconnect {
                session_id: "any".into(),
            },
            Command::Authentication {
                session_id: "any".into(),
            },
            Command::AnswerAuthentication {
                session_id: "any".into(),
                challenge_id: "any".into(),
                response: "secret".to_owned().into(),
            },
        ] {
            assert!(matches!(
                controller
                    .handle(
                        1000,
                        Request {
                            protocol_version: PROTOCOL_VERSION,
                            request_id: 9,
                            command
                        }
                    )
                    .await
                    .result,
                Err(ErrorCode::NetworkingUnavailable)
            ));
        }
    }
}

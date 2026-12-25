//! A connection that a phone's system starts, without a window: the chosen
//! profile, with the request the window prepared for it. Only the window knows
//! the routing map, so nothing here makes up a request, and one that no longer
//! fits its profile is not sent.
use super::{ControllerClient, connect_with_input, openvpn, remote_access};
use crate::{SharedState, access, auto_connect, store::CredentialStore, store::ProfileStore};
#[cfg(any(target_os = "android", test))]
use mastervpn_core::{
    auto_connect::made_session,
    connection::model::{ConnectionPhase, ConnectionSnapshot, SessionIdentity},
};
use mastervpn_core::{
    auto_connect::{Hold, SignIns},
    connection::model::FailureCode,
    import::ImportedProfile,
    model::{
        AutoConnectBlock, AutoConnectInput, AutoConnectSettings, OpenVpnConnectInput,
        ProfileRecord, Protocol, RemoteAccessConnectInput, RuntimeStatus, WireGuardConnectInput,
    },
    openvpn::proxy::HttpProxy,
};
use mastervpn_ipc::{Command, ControllerStatus, client::ClientError};
#[cfg(any(target_os = "android", test))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(target_os = "ios", test))]
use std::sync::{Mutex, PoisonError};
#[cfg(any(target_os = "android", test))]
pub(crate) mod runner;

/// Why the system's start does not connect.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotConnected {
    /// Only the user can change it.
    User(String),
    #[cfg(any(target_os = "android", test))]
    Held(Hold),
    /// The user's session came first.
    #[cfg(any(target_os = "android", test))]
    Taken,
    /// This attempt failed; a later one may not.
    Failed(String),
}

/// A request for one profile, as its window sends it.
enum Input {
    WireGuard(WireGuardConnectInput),
    OpenVpn(OpenVpnConnectInput),
    RemoteAccess(RemoteAccessConnectInput),
}

impl Input {
    /// `None` for what is no request for `protocol`, or carries a sign-in,
    /// which comes from the vault alone.
    fn parse(protocol: &Protocol, json: &str) -> Option<Self> {
        match protocol {
            Protocol::WireGuard => serde_json::from_str(json).ok().map(Self::WireGuard),
            Protocol::OpenVPN => {
                let input: OpenVpnConnectInput = serde_json::from_str(json).ok()?;
                let sign_ins = [
                    &input.username,
                    &input.password,
                    &input.response,
                    &input.proxy_username,
                    &input.proxy_password,
                ];
                let empty = sign_ins.iter().all(|entered| entered.is_empty());
                empty.then_some(Self::OpenVpn(input))
            }
            protocol if protocol.is_remote_access() => {
                let input: RemoteAccessConnectInput = serde_json::from_str(json).ok()?;
                let empty =
                    input.username.is_empty() && input.password.is_empty() && input.code.is_empty();
                empty.then_some(Self::RemoteAccess(input))
            }
            _ => None,
        }
    }

    fn revision(&self) -> u32 {
        match self {
            Self::WireGuard(input) => input.expected_revision,
            Self::OpenVpn(input) => input.expected_revision,
            Self::RemoteAccess(input) => input.expected_revision,
        }
    }

    /// The standing approval and the profile decide, whatever the window put
    /// there. `keeps_login`: what is in the vault signs in, and stays there.
    fn settle(&mut self, lookup_approved: bool, keeps_login: bool) {
        match self {
            Self::WireGuard(input) => input.allow_bootstrap_dns = lookup_approved,
            Self::OpenVpn(input) => {
                input.allow_bootstrap_dns = lookup_approved;
                input.remember_credentials = keeps_login;
            }
            Self::RemoteAccess(input) => {
                input.allow_bootstrap_dns = lookup_approved;
                input.remember_credentials = keeps_login;
            }
        }
    }
}

/// The chosen profile and the request for it.
pub(crate) struct Prepared {
    record: ProfileRecord,
    input: Input,
}

fn user(reason: impl Into<String>) -> NotConnected {
    NotConnected::User(reason.into())
}

/// Stores the window's request for the chosen profile; `None` if its routing
/// has none.
pub(crate) fn store_input<V: CredentialStore>(
    profiles: &mut ProfileStore<V>,
    profile_id: &str,
    input: Option<&str>,
) -> Result<(), String> {
    if let Some(input) = input {
        let protocol = profiles.record(profile_id)?.summary.protocol;
        Input::parse(&protocol, input).ok_or("This is no request for this profile.")?;
    }
    profiles.set_system_start_input(profile_id, input)
}

/// What a system start connects with now, if it can do so without the user.
pub(crate) fn prepare<V: CredentialStore>(
    profiles: &ProfileStore<V>,
) -> Result<Prepared, NotConnected> {
    let settings = auto_connect::settings(profiles)
        .map_err(user)?
        .ok_or_else(|| user("No profile is chosen."))?;
    let AutoConnectSettings {
        profile_id,
        server_names,
        lookup_approved,
        block,
        ..
    } = settings;
    match block {
        None => {}
        // It may open the next time.
        Some(AutoConnectBlock::KeychainLocked) => {
            return Err(NotConnected::Failed(
                "The profile could not be read.".into(),
            ));
        }
        Some(block) => return Err(user(format!("The profile needs the user: {block:?}."))),
    }
    if !server_names.is_empty() && !lookup_approved {
        return Err(user("The lookup of the server is not approved."));
    }
    let record = profiles.record(&profile_id).map_err(user)?;
    let input = profiles.system_start_input(&profile_id).map_err(user)?;
    let mut input = input
        .and_then(|json| Input::parse(&record.summary.protocol, &json))
        .filter(|input| input.revision() == record.revision)
        .ok_or_else(|| user("The routing for this profile has to be chosen again."))?;
    let profile = profiles.load(&profile_id).map_err(NotConnected::Failed)?;
    let keeps_login = match profile.profile {
        ImportedProfile::WireGuard(_) => false,
        ImportedProfile::OpenVpn(profile) => {
            if profile.has_static_challenge() {
                return Err(user("The profile asks for a code each time."));
            }
            let proxy = profile.proxy();
            profile.requires_password() || proxy.is_some_and(HttpProxy::requires_password)
        }
        ImportedProfile::RemoteAccess(profile) => profile.requires_password(),
    };
    input.settle(lookup_approved, keeps_login);
    Ok(Prepared { record, input })
}

/// Connects as the window does.
async fn send(
    state: SharedState,
    Prepared { record, input }: Prepared,
    client: &impl ControllerClient,
) -> Result<RuntimeStatus, String> {
    match input {
        Input::WireGuard(input) => connect_with_input(state, record.id, Some(input), client).await,
        Input::OpenVpn(input) => openvpn::connect_using(state, record.id, input, client).await,
        Input::RemoteAccess(input) => {
            remote_access::connect_using(state, record.id, input, client).await
        }
    }
}

/// Keeps a Connect in place of sending it.
#[cfg(any(target_os = "ios", test))]
struct Kept<S> {
    status: S,
    connect: Mutex<Option<Command>>,
}

#[cfg(any(target_os = "ios", test))]
impl<S: Fn() -> Result<ControllerStatus, ClientError> + Sync> ControllerClient for Kept<S> {
    async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
        if !matches!(command, Command::Status {}) {
            let mut connect = self.connect.lock().unwrap_or_else(PoisonError::into_inner);
            *connect = Some(command);
        }
        (self.status)()
    }
}

/// The Connect for the chosen profile, for a controller whose `status` has no
/// session. Holds the profile and its sign-in.
#[cfg(any(target_os = "ios", test))]
pub(crate) async fn request(
    state: &SharedState,
    status: impl Fn() -> Result<ControllerStatus, ClientError> + Sync,
) -> Result<Command, NotConnected> {
    let prepared = with_profiles(state, |profiles| prepare(profiles)).await?;
    let kept = Kept {
        status,
        connect: Mutex::default(),
    };
    // Nothing is contacted, so a refusal is about the profile or the request.
    send(state.clone(), prepared, &kept).await.map_err(user)?;
    let connect = kept.connect.into_inner();
    connect
        .unwrap_or_else(PoisonError::into_inner)
        .ok_or_else(|| user("There was nothing to connect."))
}

/// Runs `work` with the profiles, on a thread that can wait.
async fn with_profiles<T: Send + 'static>(
    state: &SharedState,
    work: impl FnOnce(&mut Profiles) -> Result<T, NotConnected> + Send + 'static,
) -> Result<T, NotConnected> {
    access(state.clone(), move |state| Ok(work(&mut state.profiles)))
        .await
        .map_err(NotConnected::Failed)?
}

type Profiles = ProfileStore<crate::store::SystemKeychain>;

/// Notes whether anything but Status was asked.
#[cfg(any(target_os = "android", test))]
struct Noted<'a, C> {
    client: &'a C,
    asked: AtomicBool,
}

#[cfg(any(target_os = "android", test))]
impl<C: ControllerClient> ControllerClient for Noted<'_, C> {
    async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
        if !matches!(command, Command::Status {}) {
            self.asked.store(true, Ordering::Relaxed);
        }
        self.client.request(command).await
    }
}

/// One automatic attempt with the chosen profile, and the session it made. The
/// server is asked nothing that it, or anyone in its place, has refused for
/// good.
#[cfg(any(target_os = "android", test))]
pub(crate) async fn connect(
    state: &SharedState,
    client: &impl ControllerClient,
    now: u64,
) -> Result<SessionIdentity, NotConnected> {
    let prepared = with_profiles(state, move |profiles| {
        let prepared = prepare(profiles)?;
        let mut sign_ins = sign_ins(profiles, &prepared.record).map_err(user)?;
        if let Some(hold) = sign_ins.hold(now) {
            return Err(NotConnected::Held(hold));
        }
        // Stored first, so that an end of the process does not forget it.
        sign_ins.attempt(now);
        memory::save(profiles, &sign_ins).map_err(NotConnected::Failed)?;
        Ok(prepared)
    })
    .await?;
    let noted = Noted {
        client,
        asked: AtomicBool::new(false),
    };
    let status = send(state.clone(), prepared, &noted)
        .await
        .map_err(NotConnected::Failed)?;
    // A session that is there already is an answer too. It is the user's.
    status
        .connection
        .as_ref()
        .and_then(made_session)
        .filter(|_| noted.asked.into_inner())
        .cloned()
        .ok_or(NotConnected::Taken)
}

/// How earlier sign-ins with the chosen profile went. Unreadable ones are an
/// error: they may hold a refusal.
fn sign_ins(profiles: &Profiles, record: &ProfileRecord) -> Result<SignIns, String> {
    Ok(current(memory::load(profiles)?, record))
}

/// What of the stored ones counts for the profile as it is now.
fn current(stored: Option<SignIns>, record: &ProfileRecord) -> SignIns {
    let protocol = record.summary.protocol.clone();
    match stored {
        Some(sign_ins) => sign_ins.of(&record.id, record.revision, protocol),
        None => SignIns::new(record.id.clone(), record.revision, protocol),
    }
}

/// Where the sign-ins are kept.
#[cfg(not(target_os = "ios"))]
mod memory {
    use super::{Profiles, SignIns};

    pub(super) fn load(profiles: &Profiles) -> Result<Option<SignIns>, String> {
        profiles.sign_ins()
    }
    pub(super) fn save(profiles: &mut Profiles, sign_ins: &SignIns) -> Result<(), String> {
        profiles.set_sign_ins(sign_ins)
    }
    /// The first for a new choice.
    pub(super) fn begin(profiles: &mut Profiles, sign_ins: &SignIns) -> Result<(), String> {
        save(profiles, sign_ins)
    }
}

#[cfg(target_os = "ios")]
mod memory {
    //! In the keychain that the tunnel extension reads: it decides there.
    use super::{Profiles, SignIns};
    use mastervpn_mobile::ios::on_demand;

    pub(super) fn load(_: &Profiles) -> Result<Option<SignIns>, String> {
        on_demand::sign_ins().map_err(|error| error.to_string())
    }
    pub(super) fn save(_: &mut Profiles, sign_ins: &SignIns) -> Result<(), String> {
        on_demand::store_sign_ins(sign_ins).map_err(|error| error.to_string())
    }
    /// The first for a new choice. Nothing of the last one stays, also not that
    /// the user paused it.
    pub(super) fn begin(profiles: &mut Profiles, sign_ins: &SignIns) -> Result<(), String> {
        on_demand::clear().map_err(|error| error.to_string())?;
        save(profiles, sign_ins)
    }
}

/// Changes how the sign-ins with the chosen profile went, if there is one. What
/// stays the same is not stored again: another process can have noted more.
async fn change_sign_ins(
    state: &SharedState,
    change: impl FnOnce(&mut SignIns) + Send + 'static,
) -> Result<(), String> {
    access(state.clone(), move |state| {
        let profiles = &mut state.profiles;
        let Some(settings) = profiles.auto_connect()? else {
            return Ok(());
        };
        let record = profiles.record(&settings.profile_id)?;
        let stored = memory::load(profiles)?;
        let mut sign_ins = current(stored.clone(), &record);
        change(&mut sign_ins);
        if stored.as_ref() == Some(&sign_ins) {
            return Ok(());
        }
        memory::save(profiles, &sign_ins)
    })
    .await
}

/// Stores how the sign-ins went for the profile as it is now, before the
/// extension gets a request.
#[cfg(any(target_os = "ios", test))]
pub(crate) async fn keep_sign_ins(state: &SharedState) -> Result<(), String> {
    change_sign_ins(state, |_| {}).await
}

/// Stores the user's choice of a profile, or of its traffic. One that the
/// system could not act on is none.
#[cfg(any(mobile, test))]
pub(crate) fn choose(
    profiles: &mut Profiles,
    input: Option<&AutoConnectInput>,
) -> Result<(), String> {
    profiles.set_auto_connect(input)?;
    let chosen = begin(profiles, input.map(|input| input.profile_id.as_str()));
    if chosen.is_err() {
        profiles.set_auto_connect(None)?;
        profiles.choose_system_start(None)?;
    }
    chosen
}

/// As on a desktop, other traffic for the chosen profile forgives no refusal
/// and renews no attempts. Another profile, or one chosen after none, starts
/// over.
fn begin(profiles: &mut Profiles, profile_id: Option<&str>) -> Result<(), String> {
    let another = profiles.choose_system_start(profile_id)?;
    let Some(id) = profile_id else {
        return Ok(());
    };
    let record = profiles.record(id)?;
    if another {
        memory::begin(profiles, &current(None, &record))
    } else {
        sign_ins(profiles, &record).map(drop)
    }
}

/// The user saved another sign-in for a profile: a refusal of the last one
/// says nothing of it. Their own Connect goes on when that cannot be stored;
/// the system's start then stays refused.
pub(super) fn new_login(profiles: &mut Profiles, profile_id: &str) {
    if let Err(reason) = forgive(profiles, profile_id) {
        eprintln!("{reason}");
    }
}

fn forgive(profiles: &mut Profiles, profile_id: &str) -> Result<(), String> {
    let chosen = profiles.auto_connect()?;
    if chosen.is_none_or(|chosen| chosen.profile_id != profile_id) {
        return Ok(());
    }
    match memory::load(profiles)? {
        Some(mut sign_ins) if sign_ins.is_for(profile_id) => {
            sign_ins.forgive();
            memory::save(profiles, &sign_ins)
        }
        _ => Ok(()),
    }
}

/// Takes in what a session came to, whoever started it: a sign-in refused to
/// the user would be refused to the system too. On iOS the extension does.
#[cfg(any(target_os = "android", test))]
pub(crate) async fn observe(
    state: &SharedState,
    connection: &ConnectionSnapshot,
) -> Result<(), String> {
    if !matches!(
        connection.phase,
        ConnectionPhase::Connected | ConnectionPhase::Failed
    ) {
        return Ok(());
    }
    let connection = connection.clone();
    change_sign_ins(state, move |sign_ins| sign_ins.observe(&connection)).await
}

/// Before the user is asked something in a session of the system's start.
#[cfg(any(target_os = "android", test))]
pub(super) async fn needs_answer(
    state: &SharedState,
    connection: &ConnectionSnapshot,
) -> Result<(), String> {
    let connection = connection.clone();
    change_sign_ins(state, move |sign_ins| sign_ins.needs_answer(&connection)).await
}

/// What keeps the system's start from connecting the chosen profile.
pub(crate) async fn hold(state: &SharedState, now: u64) -> Result<Option<Hold>, String> {
    access(state.clone(), move |state| {
        let profiles = &state.profiles;
        let Some(settings) = profiles.auto_connect()? else {
            return Ok(None);
        };
        let record = profiles.record(&settings.profile_id)?;
        Ok(sign_ins(profiles, &record)?.hold(now))
    })
    .await
}

/// The refusal that lasts until the user acts.
pub(crate) async fn refused(state: &SharedState) -> Result<Option<FailureCode>, String> {
    Ok(match hold(state, 0).await? {
        Some(Hold::Refused(failure)) => Some(failure),
        _ => None,
    })
}

#[cfg(test)]
mod tests;

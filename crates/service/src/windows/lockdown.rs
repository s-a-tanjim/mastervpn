//! Windows lockdown ("Block traffic without VPN"): the standing guard's
//! state, shared by the controller's commands, every session's guard and a
//! task that keeps the guard in place. The Linux counterpart is
//! `crate::wireguard::lockdown`.
//!
//! Order is what keeps traffic blocked: the standing guard lets everything
//! through only after a session's own guard is armed ([`arm_session`]), and
//! blocks again before that guard is released ([`release_session`]). The
//! standing guard's persistent filters survive a reboot on their own, so
//! Windows needs no boot step.
use super::{
    names,
    wfp::{
        self, Guard, GuardError, Persistence, Policy,
        standing::{StandingGuard, StandingPolicy},
    },
};
use crate::lockdown::{self as setting, Settings};
use mastervpn_core::model::{LockdownStatus, MAX_LOCKDOWN_PAUSE_SECONDS};
use std::{
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    os::windows::io::AsRawSocket,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::{net::UdpSocket, sync::Notify, time::Instant};

/// How often the standing guard is checked and local networks and DNS
/// servers read again.
const CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// WFP calls are short and synchronous, so a plain mutex; it is never held
/// across an await.
static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));
/// Wakes the maintenance task when a pause starts or ends early.
static WAKE: Notify = Notify::const_new();

#[derive(Default)]
struct State {
    /// The service's data directory: `None` until the service starts, so
    /// tests never enforce lockdown.
    directory: Option<PathBuf>,
    guard: Option<StandingGuard>,
    settings: Option<Settings>,
    /// A session's own guard is armed and decides.
    session: bool,
    paused_until: Option<Instant>,
    enforced: bool,
}

fn state() -> MutexGuard<'static, State> {
    // A panic while holding the lock leaves the guard as it was: blocking or
    // open exactly as the last change put it, so carry on.
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The saved setting. Only a missing file means lockdown was never turned
/// on; a setting that cannot be read blocks.
fn saved_settings(directory: &Path) -> Option<Settings> {
    match setting::load(directory) {
        Ok(settings) => settings,
        Err(error) => {
            crate::log_warn!(
                "lockdown",
                "The saved setting could not be read ({error}); blocking traffic without VPN."
            );
            Some(Settings::FAIL_CLOSED)
        }
    }
}

impl State {
    fn paused(&self) -> bool {
        self.paused_until.is_some_and(|end| Instant::now() < end)
    }

    fn guard(&mut self) -> io::Result<&mut StandingGuard> {
        if self.guard.is_none() {
            self.guard = Some(StandingGuard::open(names::application_id()?)?);
        }
        Ok(self.guard.as_mut().expect("just opened"))
    }

    /// Puts the guard the setting asks for in place, or takes it away.
    /// Returns whether the filters had to be added or replaced.
    fn apply(&mut self) -> io::Result<bool> {
        let result = match self.settings {
            None => self.guard().and_then(StandingGuard::remove).map(|()| false),
            Some(settings) => {
                // A session guard someone else removed never keeps this one open.
                self.session &= wfp::retained().unwrap_or(false);
                let policy = StandingPolicy {
                    local: if settings.allow_lan {
                        crate::local_networks()
                    } else {
                        Vec::new()
                    },
                    resolvers: server_addresses(),
                    open: self.session || self.paused(),
                };
                self.guard().and_then(|guard| guard.install(&policy))
            }
        };
        self.enforced = result.is_ok();
        result
    }
}

/// This computer's DNS servers, for the lookup permit. None found means no
/// lookup passes, which blocks rather than opens.
fn server_addresses() -> Vec<IpAddr> {
    let mut addresses: Vec<IpAddr> = names::host_servers()
        .unwrap_or_default()
        .into_iter()
        .map(|server| server.address)
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

/// Enforces the saved setting from now on: called once by the service,
/// after it has opened its data directory and before it serves requests.
pub(super) fn start(directory: PathBuf) {
    let mut state = state();
    state.settings = saved_settings(&directory);
    state.directory = Some(directory);
    match state.apply() {
        Err(error) => crate::log_error!(
            "lockdown",
            "The standing guard could not be put in place: {error}"
        ),
        Ok(_) => {
            if let Some(settings) = state.settings {
                crate::log_info!(
                    "lockdown",
                    "Blocking traffic without VPN; local networks {}.",
                    if settings.allow_lan {
                        "reachable"
                    } else {
                        "blocked"
                    }
                );
            }
        }
    }
    drop(state);
    tokio::spawn(maintain());
}

/// Ends pauses on time, re-reads local networks and DNS servers, and puts
/// the guard back if anything changed it.
async fn maintain() {
    loop {
        let wait = state().paused_until.map_or(CHECK_INTERVAL, |end| {
            end.saturating_duration_since(Instant::now())
                .min(CHECK_INTERVAL)
        });
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = WAKE.notified() => {}
        }
        let mut state = state();
        let pause_ended = state.paused_until.is_some() && !state.paused();
        if pause_ended {
            state.paused_until = None;
            crate::log_info!(
                "lockdown",
                "The pause ended; blocking traffic without VPN again."
            );
        }
        // Off and removed: nothing to check.
        if state.settings.is_none() && state.enforced {
            continue;
        }
        let was_enforced = state.enforced;
        match state.apply() {
            Err(error) if was_enforced => {
                crate::log_error!(
                    "lockdown",
                    "The standing guard could not be checked: {error}"
                );
            }
            Ok(_) if !was_enforced && state.enforced => {
                crate::log_info!("lockdown", "The standing guard is in place again.");
            }
            // Ending a pause replaces the filters on purpose; otherwise they
            // were changed by something else, or the networks changed.
            Ok(true) if !pause_ended => {
                crate::log_info!(
                    "lockdown",
                    "The standing guard no longer matched the setting, local networks or DNS servers; replaced it."
                );
            }
            _ => {}
        }
    }
}

/// The current setting and guard, `None` when this process does not enforce
/// lockdown (tests, command-line use).
pub(crate) fn status() -> Option<LockdownStatus> {
    let state = state();
    state.directory.as_ref()?;
    let paused_seconds = state.settings.and(state.paused_until).and_then(|end| {
        let left = end.saturating_duration_since(Instant::now());
        (!left.is_zero()).then(|| left.as_secs_f64().ceil() as u32)
    });
    Some(LockdownStatus {
        enabled: state.settings.is_some(),
        allow_lan: state.settings.is_some_and(|settings| settings.allow_lan),
        paused_seconds,
        enforced: state.enforced,
    })
}

/// Whether the setting is on: server names are then looked up by the
/// service itself ([`lookup`]).
pub(crate) fn enabled() -> bool {
    state().settings.is_some()
}

/// Applies a change and reports a failure in the log and in Status
/// (`enforced`), not to the request: the choice itself was kept.
fn apply_change(state: &mut State) {
    if let Err(error) = state.apply() {
        crate::log_error!(
            "lockdown",
            "The standing guard could not be changed: {error}"
        );
    }
    WAKE.notify_one();
}

/// Turns lockdown on or off, saving the choice first. Fails only when the
/// choice could not be saved.
pub(crate) fn set(enabled: bool, allow_lan: bool) -> io::Result<()> {
    let mut state = state();
    let directory = state
        .directory
        .clone()
        .ok_or_else(|| io::Error::other("The service has not started lockdown."))?;
    if enabled {
        let settings = Settings { allow_lan };
        setting::save(&directory, settings)?;
        state.settings = Some(settings);
    } else {
        setting::clear(&directory)?;
        state.settings = None;
        state.paused_until = None;
    }
    crate::log_info!(
        "lockdown",
        "Blocking traffic without VPN {}{}.",
        if enabled { "turned on" } else { "turned off" },
        match (enabled, allow_lan) {
            (true, true) => "; local networks reachable",
            (true, false) => "; local networks blocked",
            _ => "",
        }
    );
    apply_change(&mut state);
    Ok(())
}

/// Lets traffic through for `seconds` (0 ends a pause). The maintenance task
/// ends it on time, even with the app closed.
pub(crate) fn pause(seconds: u32) -> io::Result<()> {
    if seconds > MAX_LOCKDOWN_PAUSE_SECONDS {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut state = state();
    if state.settings.is_none() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    state.paused_until =
        (seconds > 0).then(|| Instant::now() + Duration::from_secs(seconds.into()));
    if seconds > 0 {
        crate::log_info!("lockdown", "Traffic without VPN allowed for {seconds} s.");
    } else {
        crate::log_info!("lockdown", "The pause was ended early.");
    }
    apply_change(&mut state);
    Ok(())
}

/// Arms a session's guard, then lets it decide alone. If the standing guard
/// cannot step aside, traffic stays blocked and the error says so; the
/// caller keeps the armed guard either way, for its cleanup.
pub(super) fn arm_session(
    policy: &Policy,
    persistence: Persistence,
    armed: &mut Option<Guard>,
) -> Result<(), GuardError> {
    *armed = Some(Guard::arm(policy, persistence)?);
    let mut state = state();
    state.session = true;
    if state.settings.is_some() {
        state.apply()?;
    }
    Ok(())
}

/// Releases a session's protection: the standing guard blocks again first.
/// On error the session's guard stays. `guard` is `None` for a restarted
/// service, which has only the filters left.
pub(super) fn release_session(guard: Option<Guard>) -> io::Result<()> {
    {
        let mut state = state();
        if std::mem::take(&mut state.session)
            && state.settings.is_some()
            && let Err(error) = state.apply()
        {
            state.session = true;
            return Err(error);
        }
    }
    match guard {
        Some(guard) => guard.release(),
        None => wfp::remove_owned(),
    }
}

/// For the uninstaller and administrators with the service stopped: forgets
/// the setting, when the data directory can be trusted, and removes the
/// standing guard.
pub(super) fn turn_off(directory: Option<&Path>) -> io::Result<()> {
    if let Some(directory) = directory {
        setting::clear(directory)?;
    }
    wfp::standing::remove_standing()
}

/// Under lockdown, the service's own lookup of a server's name: this
/// computer's DNS servers, asked in turn from sockets bound to their
/// adapter. The standing guard lets these out and no one else's.
pub(crate) async fn lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    for server in names::host_servers()? {
        let target = match server.address {
            // A link-local server is only meaningful on its own link.
            IpAddr::V6(address) if address.is_unicast_link_local() => {
                SocketAddr::V6(SocketAddrV6::new(address, 53, 0, server.index))
            }
            address => SocketAddr::new(address, 53),
        };
        let Ok(addresses) = ask(target, server.index, host).await else {
            continue;
        };
        if !addresses.is_empty() {
            return Ok(addresses
                .into_iter()
                .map(|address| SocketAddr::new(address, port))
                .collect());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "No DNS server of this computer answered.",
    ))
}

async fn ask(target: SocketAddr, index: u32, host: &str) -> io::Result<Vec<IpAddr>> {
    let socket = UdpSocket::bind(SocketAddr::new(
        crate::names::forwarder::unspecified(target.ip()),
        0,
    ))
    .await?;
    names::bind_to_index(socket.as_raw_socket(), index, target.is_ipv6())?;
    socket.connect(target).await?;
    crate::bootstrap::ask_server(&socket, host).await
}

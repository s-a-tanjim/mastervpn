//! Windows lockdown ("Block traffic without VPN"): the standing guard's
//! state, shared by the controller's commands, every session's guard and a
//! task that keeps the guard in place. The Linux counterpart is
//! `crate::wireguard::lockdown`.
//!
//! Order is what keeps traffic blocked: the standing guard lets everything
//! through only after a session's own guard is armed ([`arm_session`]), and
//! blocks again before that guard is released ([`release_session`]). What lets
//! everything through ends with the service's process, so a session or a pause
//! that this process did not begin opens nothing. The standing guard's
//! persistent filters survive a reboot on their own, so Windows needs no boot
//! step.
use super::{
    names,
    record::{self, Fact},
    wfp::{
        self, Guard, GuardError, Persistence, Policy,
        standing::{StandingGuard, StandingPolicy},
    },
};
use crate::{
    clock::boot_time,
    lockdown::{
        self as setting, AtStart, Held, Pause, Publish, Published, Settings, Shared, next_check,
    },
};
use mastervpn_core::model::{LockdownStatus, MAX_LOCKDOWN_PAUSE_SECONDS};
use std::{
    convert::Infallible,
    io,
    net::{IpAddr, SocketAddr},
    os::windows::io::AsRawSocket,
    path::{Path, PathBuf},
    sync::LazyLock,
    time::Duration,
};
use tokio::sync::Notify;

/// How often the standing guard is checked and local networks and DNS
/// servers read again.
const CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// WFP calls are synchronous, so a plain mutex; it is never held across an
/// await. A change may wait 5 s for another program's transaction, so Status
/// reads the copy.
static STATE: LazyLock<Shared<State>> = LazyLock::new(Shared::default);
/// Wakes the maintenance task when a pause starts or ends early, and on resume
/// from sleep.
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
    pause: Option<Pause>,
    enforced: bool,
    /// Lockdown is on although its saved setting is gone.
    setting_lost: bool,
}

impl Publish for State {
    fn published(&self) -> Option<Published> {
        self.directory.as_ref()?;
        Some(Published {
            settings: self.settings,
            pause: self.pause,
            enforced: self.enforced,
            setting_lost: self.setting_lost,
        })
    }
}

fn state() -> Held<'static, State> {
    STATE.lock()
}

/// The saved setting and whether it was lost. A setting that is on and
/// missing or unreadable blocks.
fn saved_settings(directory: &Path) -> (Option<Settings>, bool) {
    match setting::at_start(record::holds(Fact::Lockdown), || setting::load(directory)) {
        AtStart::Off => (None, false),
        AtStart::On(settings) => (Some(settings), false),
        AtStart::Unreadable(error) => {
            crate::log_warn!(
                "lockdown",
                "The saved setting could not be read ({error}); blocking traffic without VPN."
            );
            (Some(Settings::FAIL_CLOSED), false)
        }
        AtStart::Lost => {
            crate::log_warn!(
                "lockdown",
                "Lockdown is on, but its saved setting was replaced or removed; blocking traffic without VPN, local networks too. To clear this, turn it off or on anew (\"mastervpn-service lockdown off\"), or run \"mastervpn-service windows-restore-networking\" as an administrator with the service stopped."
            );
            (Some(Settings::FAIL_CLOSED), true)
        }
    }
}

impl State {
    fn paused(&self) -> bool {
        self.pause.is_some_and(|pause| !pause.over(boot_time()))
    }

    fn guard(&mut self) -> io::Result<&mut StandingGuard> {
        if self.guard.is_none() {
            self.guard = Some(StandingGuard::open()?);
        }
        Ok(self.guard.as_mut().expect("just opened"))
    }

    /// Puts the guard the setting asks for in place, or takes it away.
    /// Returns whether the filters had to be added or replaced. An error may
    /// leave a guard that blocks more than it should, server names' lookups too.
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
                };
                let open = self.session || self.paused();
                self.guard()
                    .and_then(|guard| guard.install(&policy, open, names::application_id))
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
    (state.settings, state.setting_lost) = saved_settings(&directory);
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
                log_forwarding();
            }
        }
    }
    drop(state);
    crate::vital::spawn("lockdown check", maintain());
}

/// Checks the standing guard now rather than at the next interval.
pub(super) fn check_now() {
    WAKE.notify_one();
}

/// Ends pauses on time, re-reads local networks and DNS servers, and puts
/// the guard back if anything changed it.
async fn maintain() -> Infallible {
    loop {
        let pause = state().pause;
        tokio::select! {
            () = next_check(pause, CHECK_INTERVAL, boot_time) => {}
            () = WAKE.notified() => {}
        }
        let mut state = state();
        let pause_ended = state.pause.is_some() && !state.paused();
        if pause_ended {
            state.pause = None;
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

/// The setting and guard as of the last change, `None` when this process does
/// not enforce lockdown (tests, command-line use). Waits for no change.
pub(crate) fn status() -> Option<LockdownStatus> {
    Some(STATE.read()?.status(boot_time()))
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
    // The record decides, so it is written last and removed first: whatever
    // fails or is cut off in between, a restart blocks or finds the old choice.
    if enabled {
        let settings = Settings { allow_lan };
        setting::save(&directory, settings)?;
        record::set(Fact::Lockdown, true)?;
        state.settings = Some(settings);
    } else {
        record::set(Fact::Lockdown, false)?;
        if let Err(error) = setting::clear(&directory) {
            crate::log_warn!("lockdown", "The setting's file stays, unused: {error}");
        }
        state.settings = None;
        state.pause = None;
    }
    state.setting_lost = false;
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
    if enabled && state.enforced {
        log_forwarding();
    }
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
    if seconds > 0 {
        let pause = Pause::begin(seconds, boot_time());
        state.pause = Some(pause.ok_or(io::ErrorKind::TimedOut)?);
        crate::log_info!("lockdown", "Traffic without VPN allowed for {seconds} s.");
    } else {
        state.pause = None;
        crate::log_info!("lockdown", "The pause was ended early.");
    }
    apply_change(&mut state);
    Ok(())
}

/// Says why devices that use this computer as their gateway lose the network,
/// once for each guard.
fn log_forwarding() {
    crate::log_info!(
        "guard",
        "Traffic this computer forwards for other devices is blocked."
    );
}

/// Arms a session's guard and, once it reads back whole, lets it decide alone.
/// If the standing guard cannot step aside, traffic stays blocked and the error
/// says so; the caller keeps the armed guard either way, for its cleanup.
pub(super) fn arm_session(
    policy: &Policy,
    persistence: Persistence,
    armed: &mut Option<Guard>,
) -> Result<(), GuardError> {
    let guard = armed.insert(Guard::arm(policy, persistence)?);
    if !guard.whole()? {
        return Err(io::Error::other("the armed guard is not whole").into());
    }
    log_forwarding();
    let mut state = state();
    state.session = true;
    if state.settings.is_some() {
        state.apply().map_err(|error| {
            io::Error::other(format!(
                "the standing guard could not let the session's guard decide: {error}"
            ))
        })?;
    }
    Ok(())
}

/// Releases a session's protection: the standing guard blocks again first.
/// On error the session's guard stays, and the standing guard lets nothing
/// through for it any more. `guard` is `None` for a restarted service, which has
/// only the filters left.
pub(super) fn release_session(guard: Option<Guard>) -> io::Result<()> {
    {
        let mut state = state();
        state.session = false;
        // Whenever lockdown is on, even for a session this process never
        // armed: an older service may have left its pass in place.
        if state.settings.is_some() {
            state.apply()?;
        }
    }
    match guard {
        Some(guard) => guard.release(),
        None => wfp::remove_owned(),
    }
}

/// Under lockdown, the service's own lookup of a server's name: the hosts
/// file first, as the system resolver would; otherwise this computer's DNS
/// servers, asked in turn from sockets bound to their adapter. The standing guard lets these out and no one else's.
pub(crate) async fn lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    // A name the hosts file gives is answered there alone, as the system
    // resolver would; a stale pin of our own is never an answer.
    let hosts = super::ras::hosts_path()
        .map_err(|error| io::Error::other(format!("the hosts file was not found: {error}")))?;
    let mut addresses = crate::bootstrap::hosts_file_addresses(
        move || super::ras::read_hosts(&hosts, crate::bootstrap::MAX_FILE_BYTES + 1),
        host,
        Some(crate::remote_access_windows::HOSTS_MARKER),
    )
    .await?;
    if addresses.is_empty() {
        addresses =
            crate::bootstrap::ask_servers(&names::host_servers()?, host, |socket, server, ipv6| {
                names::bind_to_index(socket.as_raw_socket(), server.index, ipv6)
            })
            .await?;
    }
    Ok(addresses
        .into_iter()
        .map(|address| SocketAddr::new(address, port))
        .collect())
}

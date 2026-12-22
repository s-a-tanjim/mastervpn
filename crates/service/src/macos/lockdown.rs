//! macOS lockdown ("Block traffic without VPN"): the standing guard's state,
//! shared by the controller's commands, every session's guard and a task
//! that keeps the guard in place. UNVERIFIED on a real Mac. The Linux
//! counterpart is `crate::wireguard::lockdown`.
//!
//! Order is what keeps traffic blocked: the standing guard lets everything
//! through only after a session's own guard is armed ([`session_armed`]),
//! and blocks again before that guard is released ([`release_session`]).
use super::{
    guard::{
        self,
        standing::{StandingGuard, StandingPolicy, remove_standing},
    },
    names,
};
use crate::lockdown::{self as setting, Settings};
use mastervpn_core::model::{LockdownStatus, MAX_LOCKDOWN_PAUSE_SECONDS};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::LazyLock,
    time::Duration,
};
use tokio::{
    sync::{Mutex, Notify},
    time::Instant,
};

/// How often the standing guard is checked and local networks and DNS
/// servers read again.
const CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// The setting file belongs to root.
const ROOT: u32 = 0;

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));
/// What Status and the lookups read, without waiting for a pfctl run.
static PUBLISHED: std::sync::Mutex<Option<Published>> = std::sync::Mutex::new(None);
/// Wakes the maintenance task when a pause starts or ends early.
static WAKE: Notify = Notify::const_new();

#[derive(Default)]
struct State {
    /// The data directory: `None` until the daemon starts, so tests and
    /// command-line use never enforce lockdown.
    directory: Option<PathBuf>,
    guard: Option<StandingGuard>,
    settings: Option<Settings>,
    /// A session's own guard is armed and decides.
    session: bool,
    paused_until: Option<Instant>,
    enforced: bool,
}

#[derive(Clone, Copy)]
struct Published {
    settings: Option<Settings>,
    paused_until: Option<Instant>,
    enforced: bool,
}

/// The saved setting. Only a missing file means lockdown was never turned
/// on; a setting that cannot be read blocks.
fn saved_settings(directory: &Path) -> Option<Settings> {
    match setting::load(directory, ROOT) {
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

/// This computer's DNS servers, for the lookup pass. None found means no
/// lookup passes, which blocks rather than opens.
fn server_addresses() -> Vec<IpAddr> {
    let mut addresses: Vec<IpAddr> = names::ordinary()
        .map(|(servers, _)| servers)
        .unwrap_or_default()
        .into_iter()
        .map(|server| server.address)
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

impl State {
    fn paused(&self) -> bool {
        self.paused_until.is_some_and(|end| Instant::now() < end)
    }

    /// Puts the guard the setting asks for in place, or takes it away.
    /// Returns whether the anchor had to be loaded.
    async fn apply(&mut self) -> io::Result<bool> {
        let Some(directory) = self.directory.clone() else {
            return Ok(false);
        };
        let policy = match self.settings {
            None => None,
            Some(settings) => {
                // A session guard someone else removed never keeps this one open.
                self.session &= guard::retained().await.unwrap_or(false);
                Some(StandingPolicy {
                    local: if settings.allow_lan {
                        crate::local_networks()
                    } else {
                        Vec::new()
                    },
                    resolvers: server_addresses(),
                    open: self.session || self.paused(),
                })
            }
        };
        let standing = self
            .guard
            .get_or_insert_with(|| StandingGuard::new(directory));
        let result = match policy {
            None => standing.remove().await.map(|()| false),
            Some(policy) => standing.install(&policy).await,
        };
        self.enforced = result.is_ok();
        self.publish();
        result
    }

    fn publish(&self) {
        if let Ok(mut published) = PUBLISHED.lock() {
            *published = Some(Published {
                settings: self.settings,
                paused_until: self.paused_until,
                enforced: self.enforced,
            });
        }
    }
}

/// Enforces the saved setting from now on: called once by the daemon,
/// before it recovers a session or serves requests.
pub(super) async fn start(directory: PathBuf) {
    let mut state = STATE.lock().await;
    state.settings = saved_settings(&directory);
    state.directory = Some(directory);
    match state.apply().await {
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
        let wait = {
            let state = STATE.lock().await;
            state.paused_until.map_or(CHECK_INTERVAL, |end| {
                end.saturating_duration_since(Instant::now())
                    .min(CHECK_INTERVAL)
            })
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = WAKE.notified() => {}
        }
        let mut state = STATE.lock().await;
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
        match state.apply().await {
            Err(error) if was_enforced => {
                crate::log_error!(
                    "lockdown",
                    "The standing guard could not be checked: {error}"
                );
            }
            Ok(_) if !was_enforced && state.enforced => {
                crate::log_info!("lockdown", "The standing guard is in place again.");
            }
            // Ending a pause reloads the anchor on purpose; otherwise it was
            // changed by something else, or the networks changed.
            Ok(true) if !pause_ended => {
                crate::log_info!(
                    "lockdown",
                    "The standing guard no longer matched the setting, local networks or DNS servers; reloaded it."
                );
            }
            _ => {}
        }
    }
}

/// The current setting and guard, `None` when this process does not enforce
/// lockdown.
pub(crate) fn status() -> Option<LockdownStatus> {
    let published = (*PUBLISHED.lock().ok()?)?;
    let paused_seconds = published
        .settings
        .and(published.paused_until)
        .and_then(|end| {
            let left = end.saturating_duration_since(Instant::now());
            (!left.is_zero()).then(|| left.as_secs_f64().ceil() as u32)
        });
    Some(LockdownStatus {
        enabled: published.settings.is_some(),
        allow_lan: published
            .settings
            .is_some_and(|settings| settings.allow_lan),
        paused_seconds,
        enforced: published.enforced,
    })
}

/// Whether the setting is on: server names are then looked up by the
/// daemon itself ([`lookup`]).
pub(crate) fn enabled() -> bool {
    PUBLISHED
        .lock()
        .map(|published| published.is_some_and(|published| published.settings.is_some()))
        // A poisoned lock means a panic elsewhere; assume blocking.
        .unwrap_or(true)
}

/// Applies a change and reports a failure in the log and in Status
/// (`enforced`), not to the request: the choice itself was kept.
async fn apply_change(state: &mut State) {
    if let Err(error) = state.apply().await {
        crate::log_error!(
            "lockdown",
            "The standing guard could not be changed: {error}"
        );
    }
    WAKE.notify_one();
}

/// Turns lockdown on or off, saving the choice first. Fails only when the
/// choice could not be saved.
pub(crate) async fn set(enabled: bool, allow_lan: bool) -> io::Result<()> {
    let mut state = STATE.lock().await;
    let directory = state
        .directory
        .clone()
        .ok_or_else(|| io::Error::other("The daemon has not started lockdown."))?;
    if enabled {
        let settings = Settings { allow_lan };
        setting::save(&directory, ROOT, settings)?;
        state.settings = Some(settings);
    } else {
        setting::clear(&directory, ROOT)?;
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
    apply_change(&mut state).await;
    Ok(())
}

/// Lets traffic through for `seconds` (0 ends a pause). The maintenance task
/// ends it on time, even with the app closed.
pub(crate) async fn pause(seconds: u32) -> io::Result<()> {
    if seconds > MAX_LOCKDOWN_PAUSE_SECONDS {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut state = STATE.lock().await;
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
    apply_change(&mut state).await;
    Ok(())
}

/// Called after a session's own guard is armed: that guard decides from
/// now on. If the standing guard cannot step aside, traffic stays blocked
/// and the error says so.
pub(super) async fn session_armed() -> io::Result<()> {
    let mut state = STATE.lock().await;
    state.session = true;
    if state.settings.is_some() {
        state.apply().await?;
    }
    Ok(())
}

/// Releases a session's protection: the standing guard blocks again first.
/// On error the session's guard stays. `guard` is `None` for a restarted
/// daemon, which has only the anchor's rules left.
pub(super) async fn release_session(
    session_guard: Option<guard::Guard>,
    directory: &Path,
) -> io::Result<()> {
    {
        let mut state = STATE.lock().await;
        // Whenever lockdown is on, even for a session this process never
        // armed: a crashed run may have left its pass in place.
        let was_open = std::mem::take(&mut state.session);
        if state.settings.is_some()
            && let Err(error) = state.apply().await
        {
            state.session = was_open;
            return Err(error);
        }
    }
    match session_guard {
        Some(session_guard) => session_guard.release().await,
        None => guard::remove_owned(directory).await,
    }
}

/// For the uninstaller and administrators with the daemon stopped: forgets
/// the setting and removes the standing guard.
pub(super) async fn turn_off(directory: &Path) -> io::Result<()> {
    match setting::clear(directory, ROOT) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    remove_standing(directory).await
}

/// Under lockdown, the daemon's own lookup of a server's name: `/etc/hosts`
/// first, as the system resolver would; otherwise this computer's DNS
/// servers, asked in turn from root's sockets bound to their interface. The
/// standing guard lets these out and no one else's.
pub(crate) async fn lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    let mut addresses =
        crate::bootstrap::hosts_file_addresses(PathBuf::from("/etc/hosts"), host, None).await;
    if addresses.is_empty() {
        let (servers, _) = names::ordinary()?;
        addresses = crate::bootstrap::ask_servers(&servers, host, |socket, server, ipv6| {
            crate::names::bind_to_index(socket.as_raw_fd(), server.index, ipv6)
        })
        .await?;
    }
    Ok(addresses
        .into_iter()
        .map(|address| SocketAddr::new(address, port))
        .collect())
}

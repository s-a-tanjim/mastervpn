//! Linux lockdown ("Block traffic without VPN"): the standing guard's state,
//! shared by the controller's commands, every session's guard and a task
//! that keeps the guard in place.
//!
//! Order is what keeps traffic blocked: a session's rule joins the standing
//! guard only after that session's own guard is armed, and leaves it before
//! that guard is released. Rules for sessions whose guard table no longer
//! exists are dropped at every change and check, so a guard removed by
//! someone else never leaves the standing guard open.
use super::{
    EngineError,
    firewall::{
        LinuxNft, Nft,
        standing::{StandingGuard, StandingPolicy},
    },
    routing::LinuxRoutes,
};
use crate::{
    clock::boot_time,
    lockdown::{self as setting, Pause, Published, Settings, next_check},
};
use mastervpn_core::model::{LockdownStatus, MAX_LOCKDOWN_PAUSE_SECONDS};
use std::{
    collections::BTreeSet,
    convert::Infallible,
    path::{Path, PathBuf},
    sync::LazyLock,
    time::Duration,
};
use tokio::sync::{Mutex, Notify, watch};
use uuid::Uuid;

/// How often the standing guard is checked and local networks read again.
const CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// How often, and how far apart, the boot unit tries again.
const BOOT_RETRIES: u32 = 3;
const BOOT_RETRY: Duration = Duration::from_secs(1);
/// The setting file belongs to root.
const ROOT: u32 = 0;

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));
/// What Status reports, readable without waiting for an nft run.
static PUBLISHED: std::sync::Mutex<Option<Published>> = std::sync::Mutex::new(None);
/// Wakes the maintenance task when a pause starts or ends early.
static WAKE: Notify = Notify::const_new();

#[derive(Default)]
struct State {
    /// Where the setting is kept: `None` until the system controller starts,
    /// so lab controllers and tests never enforce lockdown.
    directory: Option<PathBuf>,
    settings: Option<Settings>,
    /// Sessions whose own guard is armed.
    sessions: BTreeSet<Uuid>,
    pause: Option<Pause>,
    enforced: bool,
    /// The policy could not be built, so everything is blocked: no pause or
    /// session passes, whatever was asked.
    blocking_all: bool,
}

fn guard() -> StandingGuard<LinuxNft> {
    // Standing-guard runs are never cancelled.
    let (_sender, never) = watch::channel(false);
    StandingGuard::new(LinuxNft::new(never))
}

/// The saved setting. Only a missing directory or file means lockdown was
/// never turned on; a setting that cannot be read blocks.
fn saved_settings(directory: &Path) -> Option<Settings> {
    match setting::load(directory, ROOT) {
        Ok(settings) => settings,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            crate::log_warn!(
                "lockdown",
                "The saved setting could not be read ({error}); blocking traffic without VPN. {}",
                remedy(directory)
            );
            Some(Settings::FAIL_CLOSED)
        }
    }
}

/// Users whose sockets may send DHCP under lockdown: root (NetworkManager,
/// dhclient) and systemd-networkd's own user, when the system has one.
fn dhcp_client_users() -> Vec<u32> {
    let mut users = vec![0];
    users.extend(system_user_id("systemd-network"));
    users
}

fn system_user_id(name: &str) -> Option<u32> {
    system_user(name).map(|(uid, _)| uid)
}

/// A user's ID and its group's from `/etc/passwd`, which only root can change.
pub(super) fn system_user(name: &str) -> Option<(u32, u32)> {
    use std::io::Read;
    let mut passwd = Vec::new();
    std::fs::File::open("/etc/passwd")
        .ok()?
        .take(1024 * 1024)
        .read_to_end(&mut passwd)
        .ok()?;
    passwd.split(|&byte| byte == b'\n').find_map(|line| {
        let mut fields = line.split(|&byte| byte == b':');
        if fields.next()? != name.as_bytes() {
            return None;
        }
        fields.next()?;
        let mut id = || std::str::from_utf8(fields.next()?).ok()?.parse().ok();
        Some((id()?, id()?))
    })
}

/// The links that attach this computer to a local network, by index.
pub(crate) async fn lan_links() -> Option<Vec<u32>> {
    let (mut connection, handle, _) = rtnetlink::new_connection_with_strict_check().ok()?;
    connection.set_forward_done(true);
    let connection = tokio::spawn(connection);
    let links = read_lan_links(handle).await;
    connection.abort();
    links
}

/// `None` when they could not be read, so that nothing counts as local.
async fn read_lan_links(handle: rtnetlink::Handle) -> Option<Vec<u32>> {
    let (_sender, never) = watch::channel(false);
    LinuxRoutes::new(handle, never)
        .lan_links()
        .await
        .inspect_err(|error| {
            crate::log_warn!(
                "lockdown",
                "The links to local networks could not be read ({error}); none counts as one."
            );
        })
        .ok()
}

fn local_networks() -> Vec<ipnet::IpNet> {
    mastervpn_core::policy::local_networks(&crate::linux::interface_addresses())
}

impl State {
    fn paused(&self) -> bool {
        self.pause.is_some_and(|pause| !pause.over(boot_time()))
    }

    /// Puts the guard the setting asks for in place, or takes it away.
    /// Returns whether the table had to be created or replaced.
    async fn apply(&mut self) -> Result<bool, EngineError> {
        let result = self.apply_with(&guard()).await;
        self.publish();
        result
    }

    async fn apply_with<N: Nft>(&mut self, guard: &StandingGuard<N>) -> Result<bool, EngineError> {
        let result = match self.settings {
            None => guard.remove().await.map(|()| (true, false)),
            Some(settings) => {
                self.blocking_all = false;
                let policy = match guard.existing_sessions(&self.sessions).await {
                    Ok(sessions) => {
                        self.sessions = sessions;
                        StandingPolicy::new(
                            settings.allow_lan,
                            &local_networks(),
                            &self.sessions,
                            self.paused(),
                            &dhcp_client_users(),
                        )
                    }
                    Err(error) => Err(error),
                };
                match policy {
                    Ok(policy) => match guard.install(&policy).await {
                        Ok(replaced) => guard.check(&policy).await.map(|exact| (exact, replaced)),
                        Err(error) => Err(error),
                    },
                    // The policy could not be built (too many local networks,
                    // or the sessions could not be read): block everything a
                    // standing guard may block, never keep an older pass.
                    Err(error) => {
                        crate::log_warn!(
                            "lockdown",
                            "The local networks or sessions could not be listed ({error}); blocking them too."
                        );
                        self.blocking_all = true;
                        if let Ok(blocking) = StandingPolicy::new(
                            false,
                            &[],
                            &BTreeSet::new(),
                            false,
                            &dhcp_client_users(),
                        ) {
                            let _ = guard.install(&blocking).await;
                        }
                        Err(error)
                    }
                }
            }
        };
        self.enforced = matches!(result, Ok((true, _)));
        result.map(|(_, replaced)| replaced)
    }

    /// Removes the guard first and then the saved setting, whether or not the
    /// guard went: what makes the setting unreadable also blocks, so it must
    /// not keep an administrator from ending that. The guard's removal is tried
    /// again by [`maintain`]; the error is about the setting alone.
    async fn turn_off<N: Nft>(
        &mut self,
        guard: &StandingGuard<N>,
        directory: &Path,
        owner: u32,
    ) -> Result<(), String> {
        self.settings = None;
        self.pause = None;
        if let Err(error) = self.apply_with(guard).await {
            log_unchanged(&error);
        }
        forget(directory, owner)
    }

    fn publish(&self) {
        if let Ok(mut published) = PUBLISHED.lock() {
            *published = Some(Published {
                settings: self.settings,
                // A pause the fallback does not let through is not reported.
                pause: self.pause.filter(|_| !self.blocking_all),
                enforced: self.enforced,
                setting_lost: false,
            });
        }
    }
}

/// Enforces the saved setting from now on: called once by the system
/// controller before it serves requests.
pub(crate) async fn start(directory: PathBuf) {
    use std::os::unix::fs::DirBuilderExt;
    // systemd creates it (StateDirectory=); a controller started by hand may not.
    let _ = std::fs::DirBuilder::new().mode(0o700).create(&directory);
    let mut state = STATE.lock().await;
    state.settings = saved_settings(&directory);
    state.directory = Some(directory);
    if let Err(error) = state.apply().await {
        crate::log_error!(
            "lockdown",
            "The standing guard could not be put in place: {error}"
        );
    } else if let Some(settings) = state.settings {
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
    drop(state);
    crate::vital::spawn("lockdown check", maintain());
}

/// Ends pauses on time, re-reads local networks, and puts the guard back if
/// anything changed it.
async fn maintain() -> Infallible {
    loop {
        let pause = STATE.lock().await.pause;
        tokio::select! {
            () = next_check(pause, CHECK_INTERVAL, boot_time) => {}
            () = WAKE.notified() => {}
        }
        let mut state = STATE.lock().await;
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
            // Ending a pause replaces the table on purpose; otherwise it was
            // changed by something else or the local networks changed.
            Ok(true) if !pause_ended => {
                crate::log_warn!(
                    "lockdown",
                    "The standing guard no longer matched the setting or local networks; replaced it."
                );
            }
            _ => {}
        }
    }
}

/// The current setting and guard, `None` when lockdown is not enforced by
/// this controller (lab controllers).
pub(crate) fn status() -> Option<LockdownStatus> {
    Some((*PUBLISHED.lock().ok()?)?.status(boot_time()))
}

/// Whether the setting is on: server names are then looked up by the
/// controller itself (`bootstrap::SystemLookup`).
pub(super) fn enabled() -> bool {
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
        log_unchanged(&error);
    }
    WAKE.notify_one();
}

fn log_unchanged(error: &EngineError) {
    crate::log_error!(
        "lockdown",
        "The standing guard could not be changed: {error}"
    );
}

/// Turns lockdown on, once the choice is saved, or off ([`State::turn_off`]).
/// Fails only when the choice could not be saved.
pub(crate) async fn set(enabled: bool, allow_lan: bool) -> Result<(), EngineError> {
    let mut state = STATE.lock().await;
    let directory = state.directory.clone().ok_or(EngineError::NotRunning)?;
    if enabled {
        let settings = Settings { allow_lan };
        setting::save(&directory, ROOT, settings).map_err(|_| EngineError::JournalIo)?;
        state.settings = Some(settings);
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
    if enabled {
        apply_change(&mut state).await;
        return Ok(());
    }
    let forgotten = state.turn_off(&guard(), &directory, ROOT).await;
    state.publish();
    WAKE.notify_one();
    forgotten.map_err(|error| {
        crate::log_error!("lockdown", "{error}");
        EngineError::JournalIo
    })
}

/// Removes the saved setting. The error says what stays, and how to end it.
fn forget(directory: &Path, owner: u32) -> Result<(), String> {
    match setting::clear(directory, owner) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(format!(
            "The saved setting could not be removed ({error}). Traffic without VPN is blocked again at the next start. {}",
            remedy(directory)
        )),
        _ => Ok(()),
    }
}

/// How root ends a block that a damaged state directory causes.
fn remedy(directory: &Path) -> String {
    let directory = directory.display();
    format!(
        "Make {directory} a directory of root's with mode 0700, then run as root: mastervpn-service lockdown off"
    )
}

/// Lets traffic through for `seconds` (0 ends a pause). The maintenance task
/// ends it on time, even with the app closed.
pub(crate) async fn pause(seconds: u32) -> Result<(), EngineError> {
    if seconds > MAX_LOCKDOWN_PAUSE_SECONDS {
        return Err(EngineError::InvalidConfiguration);
    }
    let mut state = STATE.lock().await;
    if state.settings.is_none() {
        return Err(EngineError::InvalidConfiguration);
    }
    if seconds > 0 {
        let pause = Pause::begin(seconds, boot_time());
        state.pause = Some(pause.ok_or(EngineError::Timeout)?);
        crate::log_info!("lockdown", "Traffic without VPN allowed for {seconds} s.");
    } else {
        state.pause = None;
        crate::log_info!("lockdown", "The pause was ended early.");
    }
    apply_change(&mut state).await;
    Ok(())
}

/// Called after a session's own guard is armed: that guard decides from now on.
pub(super) async fn session_armed(id: Uuid) -> Result<(), EngineError> {
    let mut state = STATE.lock().await;
    state.sessions.insert(id);
    if state.settings.is_some() {
        state.apply().await.map(|_| ())
    } else {
        Ok(())
    }
}

/// Called before a session's own guard is released: the standing guard
/// blocks again first. On error the session's guard must stay. Applied
/// whenever lockdown is on, even for a session this process never armed: a
/// crashed run may have left its pass in the table.
pub(super) async fn session_releasing(id: Uuid) -> Result<(), EngineError> {
    let mut state = STATE.lock().await;
    state.sessions.remove(&id);
    if state.settings.is_none() {
        return Ok(());
    }
    state.apply().await.map(|_| ())
}

/// For the boot unit, before any network is up: puts the saved setting in
/// place, blocking, with no session. Returns whether lockdown is on.
pub async fn restore(directory: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let Some(settings) = saved_settings(directory) else {
        return Ok(false);
    };
    let policy = |allow_lan, local: &[_]| {
        StandingPolicy::new(
            allow_lan,
            local,
            &BTreeSet::new(),
            false,
            &dhcp_client_users(),
        )
    };
    let blocking = policy(false, &[])?;
    // Too many local networks to list: block them too rather than nothing.
    let wanted = policy(settings.allow_lan, &local_networks()).unwrap_or_else(|_| blocking.clone());
    install_at_boot(&guard(), &wanted, &blocking)
        .await
        .map_err(|error| {
            format!(
                "Traffic without VPN is NOT blocked: {error} mastervpn.service tries again when it starts."
            )
        })?;
    Ok(true)
}

/// The network waits for the boot unit, so a failure is worth another try, and
/// a guard without local networks is better than none.
async fn install_at_boot<N: Nft>(
    guard: &StandingGuard<N>,
    wanted: &StandingPolicy,
    blocking: &StandingPolicy,
) -> Result<(), EngineError> {
    let mut result = guard.install(wanted).await;
    for _ in 0..BOOT_RETRIES {
        let Err(error) = result else { break };
        crate::log_error!(
            "lockdown",
            "The standing guard could not be put in place: {error} Trying again without local networks."
        );
        tokio::time::sleep(BOOT_RETRY).await;
        result = guard.install(blocking).await;
    }
    result.map(|_| ())
}

/// For an administrator or the package's removal while no controller runs:
/// removes the standing guard and forgets the setting. Neither waits for the
/// other to succeed, and either failure is reported.
pub async fn turn_off(directory: &Path) -> Result<(), Box<dyn std::error::Error>> {
    turn_off_with(&guard(), directory, ROOT)
        .await
        .map_err(Into::into)
}

async fn turn_off_with<N: Nft>(
    guard: &StandingGuard<N>,
    directory: &Path,
    owner: u32,
) -> Result<(), String> {
    let removed = guard.remove().await;
    outcome(removed, forget(directory, owner))
}

fn outcome(removed: Result<(), EngineError>, forgotten: Result<(), String>) -> Result<(), String> {
    match (removed, forgotten) {
        (Ok(()), forgotten) => forgotten,
        (Err(error), Ok(())) => Err(format!("The standing guard could not be removed: {error}")),
        (Err(error), Err(kept)) => Err(format!(
            "The standing guard could not be removed: {error} {kept}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::super::firewall::{Listing, tests::FakeNft};
    use super::*;
    use std::{cell::RefCell, os::unix::fs::MetadataExt};

    /// Lockdown as it is on: a guard, and the setting in a directory of this
    /// test's user.
    struct TurnedOn {
        guard: StandingGuard<Watched>,
        directory: PathBuf,
        owner: u32,
    }

    /// Notes at each change of the guard whether the setting was still there.
    struct Watched {
        nft: FakeNft,
        setting: PathBuf,
        saved: RefCell<Vec<bool>>,
    }

    impl Nft for Watched {
        async fn run(
            &self,
            commands: serde_json::Value,
            cancellable: bool,
        ) -> Result<Vec<u8>, EngineError> {
            self.saved.borrow_mut().push(self.setting.exists());
            self.nft.run(commands, cancellable).await
        }
        async fn check(&self, commands: serde_json::Value) -> Result<(), EngineError> {
            self.nft.check(commands).await
        }
        async fn list(
            &self,
            listing: Listing<'_>,
            cancellable: bool,
        ) -> Result<Vec<u8>, EngineError> {
            self.nft.list(listing, cancellable).await
        }
    }

    impl TurnedOn {
        const SETTINGS: Settings = Settings { allow_lan: false };

        async fn new() -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let directory =
                std::env::temp_dir().join(format!("mastervpn-lockdown-{}", Uuid::new_v4()));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
            let owner = std::fs::metadata(&directory).unwrap().uid();
            setting::save(&directory, owner, Self::SETTINGS).unwrap();
            let guard = StandingGuard::new(Watched {
                nft: FakeNft::default(),
                setting: directory.join(setting::FILE),
                saved: RefCell::default(),
            });
            let policy = StandingPolicy::new(false, &[], &BTreeSet::new(), false, &[0]).unwrap();
            guard.install(&policy).await.unwrap();
            guard.nft().saved.borrow_mut().clear();
            Self {
                guard,
                directory,
                owner,
            }
        }

        fn state(&self) -> State {
            State {
                settings: Some(Self::SETTINGS),
                enforced: true,
                ..State::default()
            }
        }

        async fn guarded(&self) -> bool {
            let listed = self.guard.nft().list(Listing::Tables, false).await.unwrap();
            let listed: serde_json::Value = serde_json::from_slice(&listed).unwrap();
            !listed["nftables"].as_array().unwrap().is_empty()
        }

        fn saved(&self) -> bool {
            self.guard.nft().setting.exists()
        }

        /// As a damaged state directory: the setting in it cannot be trusted.
        fn open_directory(&self, mode: u32) {
            let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
            std::fs::set_permissions(&self.directory, mode).unwrap();
        }
    }

    impl Drop for TurnedOn {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    #[tokio::test]
    async fn turning_off_removes_the_guard_and_then_the_setting() {
        let on = TurnedOn::new().await;
        let mut state = on.state();
        assert_eq!(
            state.turn_off(&on.guard, &on.directory, on.owner).await,
            Ok(())
        );
        assert_eq!((state.settings, state.enforced), (None, true));
        assert_eq!(*on.guard.nft().saved.borrow(), [true]);
        assert!(!on.guarded().await && !on.saved());

        // The same without a controller.
        let on = TurnedOn::new().await;
        assert_eq!(
            turn_off_with(&on.guard, &on.directory, on.owner).await,
            Ok(())
        );
        assert_eq!(*on.guard.nft().saved.borrow(), [true]);
        assert!(!on.guarded().await && !on.saved());
    }

    #[tokio::test]
    async fn a_guard_that_stays_is_reported_and_the_setting_goes() {
        let on = TurnedOn::new().await;
        let mut state = on.state();
        on.guard.nft().nft.reject.set(true);
        assert_eq!(
            state.turn_off(&on.guard, &on.directory, on.owner).await,
            Ok(())
        );
        // In Status, until the maintenance task's next try removes it.
        assert!(on.guarded().await && !state.enforced && !on.saved());
        state.apply_with(&on.guard).await.unwrap();
        assert!(!on.guarded().await && state.enforced);

        let on = TurnedOn::new().await;
        on.guard.nft().nft.reject.set(true);
        let error = turn_off_with(&on.guard, &on.directory, on.owner).await;
        assert!(error.unwrap_err().contains("guard could not be removed"));
        assert!(on.guarded().await && !on.saved());
    }

    #[tokio::test]
    async fn a_setting_that_stays_is_reported_and_the_guard_goes() {
        for without_controller in [false, true] {
            let on = TurnedOn::new().await;
            on.open_directory(0o755);
            let result = if without_controller {
                turn_off_with(&on.guard, &on.directory, on.owner).await
            } else {
                on.state()
                    .turn_off(&on.guard, &on.directory, on.owner)
                    .await
            };
            assert!(result.unwrap_err().contains("setting could not be removed"));
            assert!(!on.guarded().await && on.saved());
        }
    }

    #[tokio::test]
    async fn links_that_cannot_be_read_are_not_local() {
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        // Nobody answers.
        drop(connection);
        assert_eq!(read_lan_links(handle).await, None);
    }

    #[test]
    fn only_a_missing_setting_means_off_and_anything_unreadable_blocks() {
        let missing = std::env::temp_dir().join(format!("mastervpn-lockdown-{}", Uuid::new_v4()));
        // A boot before the controller ever ran: never locked out.
        assert_eq!(saved_settings(&missing), None);
        // A directory others can read, or root does not own, cannot be trusted.
        std::fs::create_dir(&missing).unwrap();
        std::fs::set_permissions(
            &missing,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let untrusted = saved_settings(&missing);
        std::fs::remove_dir(&missing).unwrap();
        assert_eq!(untrusted, Some(Settings::FAIL_CLOSED));
    }

    #[tokio::test(start_paused = true)]
    async fn the_boot_unit_tries_again_and_rather_blocks_local_networks_too() {
        let policy = |allow_lan| {
            let local = ["192.168.1.0/24".parse().unwrap()];
            StandingPolicy::new(allow_lan, &local, &BTreeSet::new(), false, &[0]).unwrap()
        };
        let (wanted, blocking) = (policy(true), policy(false));
        let guard = StandingGuard::new(FakeNft::default());
        install_at_boot(&guard, &wanted, &blocking).await.unwrap();
        assert!(guard.check(&wanted).await.unwrap());

        let guard = StandingGuard::new(FakeNft::default());
        guard.nft().reject.set(true);
        // The fake refuses once.
        install_at_boot(&guard, &wanted, &blocking).await.unwrap();
        assert!(guard.check(&blocking).await.unwrap());

        let guard = StandingGuard::new(FakeNft::default());
        guard.nft().reject.set(true);
        let refuse = async {
            tokio::time::sleep(BOOT_RETRY / 2).await;
            for _ in 0..BOOT_RETRIES {
                guard.nft().reject.set(true);
                tokio::time::sleep(BOOT_RETRY).await;
            }
        };
        let (_, installed) = tokio::join!(refuse, install_at_boot(&guard, &wanted, &blocking));
        assert!(installed.is_err());
    }

    #[test]
    fn a_setting_that_cannot_be_removed_is_reported_with_the_way_out() {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::temp_dir().join(format!("mastervpn-lockdown-{}", Uuid::new_v4()));
        // Nothing was ever saved.
        assert_eq!(forget(&directory, ROOT), Ok(()));
        std::fs::create_dir(&directory).unwrap();
        let owner = std::fs::metadata(&directory).unwrap().uid();
        let mode = |mode| {
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o755);
        let kept = forget(&directory, owner).unwrap_err();
        assert!(kept.contains("blocked again at the next start"), "{kept}");
        assert!(kept.contains(&*directory.to_string_lossy()) && kept.contains("0700"));
        mode(0o700);
        assert_eq!(forget(&directory, owner), Ok(()));
        std::fs::remove_dir(&directory).unwrap();

        // The guard's removal does not wait for the file's, and neither
        // failure hides the other.
        assert_eq!(outcome(Ok(()), Err(kept.clone())), Err(kept.clone()));
        let both = outcome(Err(EngineError::FirewallVerification), Err(kept.clone())).unwrap_err();
        assert!(both.ends_with(&kept) && both.len() > kept.len());
        assert!(outcome(Err(EngineError::FirewallVerification), Ok(())).is_err());
        assert_eq!(outcome(Ok(()), Ok(())), Ok(()));
    }
}

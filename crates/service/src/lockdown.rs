//! "Block traffic without VPN": the setting the controller keeps across
//! restarts and reboots. Each platform's standing guard enforces it
//! (Linux: `wireguard::lockdown`, Windows: `windows::lockdown`).
//!
//! The setting file exists only while lockdown is on, so removing it (or the
//! whole state directory, as a package purge does) turns lockdown off at the
//! next start. A file that cannot be read safely counts as lockdown on without
//! local networks: an error never opens traffic.
//!
//! Linux keeps it in a root-only directory and checks ownership and mode
//! itself. Windows keeps it in the service's data directory, which the
//! service opens and protects before reading (`windows::store`). There a
//! value in the registry (`windows::record`) says whether lockdown is on, and
//! the file only how: a file alone, whoever put it there, turns nothing on, and
//! while the value stands a file that is gone blocks ([`at_start`]).
#[cfg(unix)]
use crate::private_file;
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
};
use std::{io, path::Path, time::Duration};
#[cfg(any(windows, test))]
use std::{
    ops::{Deref, DerefMut},
    sync::{Mutex, MutexGuard, PoisonError},
};
#[cfg(networked)]
use {mastervpn_core::model::LockdownStatus, tokio::time::Instant};

/// Root-only state that must survive reboots (`StateDirectory=` in the unit).
#[cfg(target_os = "linux")]
pub const STATE_DIRECTORY: &str = "/var/lib/mastervpn";
pub(crate) const FILE: &str = "lockdown.json";
pub(crate) const MAX_BYTES: u64 = 1024;
/// How often a pause is compared with the clock.
#[cfg(networked)]
const PAUSE_STEP: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    /// The networks this computer is attached to stay reachable.
    pub allow_lan: bool,
}

impl Settings {
    /// What an unreadable setting file means: blocking, local networks too.
    pub const FAIL_CLOSED: Self = Self { allow_lan: false };
}

/// A time during which traffic passes with lockdown on. It ends at a time of
/// the boot clock (`crate::clock`), which counts suspended time and ignores
/// wall-clock changes. A clock that cannot be read ends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(networked)]
pub(crate) struct Pause {
    ends: Duration,
}

#[cfg(networked)]
impl Pause {
    /// `None` without a clock to end it by.
    pub fn begin(seconds: u32, now: Option<Duration>) -> Option<Self> {
        let ends = now?.checked_add(Duration::from_secs(seconds.into()))?;
        Some(Self { ends })
    }

    /// Nothing is left once it is over.
    pub fn left(self, now: Option<Duration>) -> Duration {
        now.map_or(Duration::ZERO, |now| self.ends.saturating_sub(now))
    }

    pub fn over(self, now: Option<Duration>) -> bool {
        self.left(now).is_zero()
    }

    /// For Status, rounded up; `None` once it is over.
    pub fn seconds_left(self, now: Option<Duration>) -> Option<u32> {
        let left = self.left(now);
        (!left.is_zero()).then(|| left.as_secs_f64().ceil() as u32)
    }
}

/// Returns after `interval`, or as soon as `pause` is over. In short steps:
/// timers stand still while the computer sleeps, so a pause that ends in a
/// sleep ends within a second of the wake-up.
#[cfg(networked)]
pub(crate) async fn next_check(
    pause: Option<Pause>,
    interval: Duration,
    clock: impl Fn() -> Option<Duration>,
) {
    let check = Instant::now() + interval;
    let Some(pause) = pause else {
        return tokio::time::sleep_until(check).await;
    };
    loop {
        let left = pause.left(clock());
        let now = Instant::now();
        if left.is_zero() || now >= check {
            return;
        }
        tokio::time::sleep(left.min(check - now).min(PAUSE_STEP)).await;
    }
}

/// What Status tells about lockdown, copied from the state of the guard so that
/// nobody waits for a change of the guard to learn it.
#[cfg(networked)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Published {
    pub settings: Option<Settings>,
    pub pause: Option<Pause>,
    pub enforced: bool,
    pub setting_lost: bool,
}

#[cfg(networked)]
impl Published {
    pub fn status(self, now: Option<Duration>) -> LockdownStatus {
        LockdownStatus {
            enabled: self.settings.is_some(),
            allow_lan: self.settings.is_some_and(|settings| settings.allow_lan),
            paused_seconds: self
                .settings
                .and(self.pause)
                .and_then(|pause| pause.seconds_left(now)),
            enforced: self.enforced,
            setting_lost: self.setting_lost,
        }
    }
}

/// A state whose lock is held while the system changes, with the copy that
/// Status reads meanwhile. `None` is published until lockdown has started.
#[cfg(any(windows, test))]
#[derive(Default)]
pub(crate) struct Shared<S> {
    state: Mutex<S>,
    copy: Mutex<Option<Published>>,
}

#[cfg(any(windows, test))]
pub(crate) trait Publish {
    fn published(&self) -> Option<Published>;
}

#[cfg(any(windows, test))]
impl<S: Publish> Shared<S> {
    pub fn lock(&self) -> Held<'_, S> {
        // A panic while holding the lock leaves the guard as it was: blocking
        // or open exactly as the last change put it, so carry on.
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Held {
            state,
            copy: &self.copy,
        }
    }

    /// As of the last time the state was let go. Waits for no change.
    pub fn read(&self) -> Option<Published> {
        *self.copy.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The locked state. Letting it go publishes it, however that happens.
#[cfg(any(windows, test))]
pub(crate) struct Held<'a, S: Publish> {
    state: MutexGuard<'a, S>,
    copy: &'a Mutex<Option<Published>>,
}

#[cfg(any(windows, test))]
impl<S: Publish> Deref for Held<'_, S> {
    type Target = S;
    fn deref(&self) -> &S {
        &self.state
    }
}

#[cfg(any(windows, test))]
impl<S: Publish> DerefMut for Held<'_, S> {
    fn deref_mut(&mut self) -> &mut S {
        &mut self.state
    }
}

#[cfg(any(windows, test))]
impl<S: Publish> Drop for Held<'_, S> {
    fn drop(&mut self) {
        let published = self.state.published();
        *self.copy.lock().unwrap_or_else(PoisonError::into_inner) = published;
    }
}

/// What a start of the Windows service finds.
#[cfg(any(windows, test))]
#[derive(Debug)]
pub(crate) enum AtStart {
    Off,
    On(Settings),
    /// On, and how cannot be read: blocks, local networks too.
    Unreadable(io::Error),
    /// On, and the file is gone: replaced by something that was moved aside, or
    /// removed. Blocks like an unreadable one.
    Lost,
}

/// `on`: whether lockdown was left on, from the registry. Only administrators
/// write there, so a file alone turns nothing on.
#[cfg(any(windows, test))]
pub(crate) fn at_start(
    on: io::Result<bool>,
    file: impl FnOnce() -> io::Result<Option<Settings>>,
) -> AtStart {
    match on.and_then(|on| if on { file().map(Some) } else { Ok(None) }) {
        Ok(None) => AtStart::Off,
        Ok(Some(Some(settings))) => AtStart::On(settings),
        Ok(Some(None)) => AtStart::Lost,
        Err(error) => AtStart::Unreadable(error),
    }
}

/// The saved setting, `None` when lockdown is off. `owner` is the user the
/// directory and file must belong to: root, except in tests.
#[cfg(unix)]
pub fn load(directory: &Path, owner: u32) -> io::Result<Option<Settings>> {
    private_file::read(directory, FILE, owner, MAX_BYTES)?
        .map(|contents| parse(&contents))
        .transpose()
}

/// The saved setting in the service's data directory, `None` without a file.
/// The directory admits only LocalSystem and Administrators; a link
/// in place of the file is refused all the same.
#[cfg(windows)]
pub fn load(directory: &Path) -> io::Result<Option<Settings>> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(directory.join(FILE))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.is_symlink() || metadata.len() > MAX_BYTES {
        return Err(invalid(
            "The lockdown setting file is not a plain file of a sensible size.",
        ));
    }
    let mut contents = Vec::new();
    Read::take(&mut file, MAX_BYTES).read_to_end(&mut contents)?;
    parse(&contents).map(Some)
}

fn parse(contents: &[u8]) -> io::Result<Settings> {
    serde_json::from_slice(contents).map_err(|_| invalid("The lockdown setting file is not valid."))
}

/// Saves `settings`, replacing the file in one rename.
#[cfg(unix)]
pub fn save(directory: &Path, owner: u32, settings: Settings) -> io::Result<()> {
    let contents = serde_json::to_vec(&settings).map_err(io::Error::other)?;
    private_file::replace(directory, FILE, owner, &contents)
}

/// Saves `settings` in the service's data directory, replacing the file in
/// one rename. The file inherits the directory's protected access list.
#[cfg(windows)]
pub fn save(directory: &Path, settings: Settings) -> io::Result<()> {
    let contents = serde_json::to_vec(&settings).map_err(io::Error::other)?;
    replace_file(&directory.join(FILE), &contents)
}

/// Makes a new file at `path`, in place of any there, in one rename.
#[cfg(windows)]
pub(crate) fn replace_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".new");
    let temporary = Path::new(&temporary);
    remove_file(temporary)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temporary)?;
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, path)
}

/// Turns lockdown off for the next start: removes the setting file.
#[cfg(unix)]
pub fn clear(directory: &Path, owner: u32) -> io::Result<()> {
    private_file::remove(directory, FILE, owner)
}

/// Removes the setting file.
#[cfg(windows)]
pub fn clear(directory: &Path) -> io::Result<()> {
    remove_file(&directory.join(FILE))
}

#[cfg(windows)]
fn remove_file(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink},
    };

    struct Directory(std::path::PathBuf, u32);
    impl Directory {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("mastervpn-lockdown-{}", uuid::Uuid::new_v4()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            let owner = fs::metadata(&path).unwrap().uid();
            Self(path, owner)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn the_file_exists_only_while_lockdown_is_on() {
        let directory = Directory::new();
        let (path, owner) = (&directory.0, directory.1);
        assert_eq!(load(path, owner).unwrap(), None);
        let settings = Settings { allow_lan: true };
        save(path, owner, settings).unwrap();
        assert_eq!(load(path, owner).unwrap(), Some(settings));
        assert_eq!(fs::metadata(path.join(FILE)).unwrap().mode() & 0o777, 0o600);
        save(path, owner, Settings::FAIL_CLOSED).unwrap();
        assert_eq!(load(path, owner).unwrap(), Some(Settings::FAIL_CLOSED));
        assert_eq!(fs::read_dir(path).unwrap().count(), 1);
        clear(path, owner).unwrap();
        assert_eq!(load(path, owner).unwrap(), None);
        clear(path, owner).unwrap();
    }

    #[test]
    fn unsafe_or_unreadable_files_are_errors_not_off() {
        let directory = Directory::new();
        let (path, owner) = (&directory.0, directory.1);
        let file = path.join(FILE);
        for text in ["{}", "{\"allowLan\":true,\"extra\":1}", "not json"] {
            fs::write(&file, text).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(load(path, owner).is_err(), "{text}");
        }
        fs::write(&file, "{\"allowLan\":false}").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(path, owner).is_err());
        fs::remove_file(&file).unwrap();
        fs::write(path.join("elsewhere"), "{\"allowLan\":false}").unwrap();
        symlink(path.join("elsewhere"), &file).unwrap();
        assert!(load(path, owner).is_err());
        assert!(load(path, owner.wrapping_add(1)).is_err());
        fs::remove_file(&file).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(load(path, owner).is_err());
        assert!(save(path, owner, Settings::FAIL_CLOSED).is_err());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn the_file_exists_only_while_lockdown_is_on_and_rejects_garbage() {
        let path =
            std::env::temp_dir().join(format!("mastervpn-lockdown-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        assert_eq!(load(&path).unwrap(), None);
        let settings = Settings { allow_lan: true };
        save(&path, settings).unwrap();
        assert_eq!(load(&path).unwrap(), Some(settings));
        save(&path, Settings::FAIL_CLOSED).unwrap();
        assert_eq!(load(&path).unwrap(), Some(Settings::FAIL_CLOSED));
        assert!(!path.join("lockdown.json.new").exists());
        fs::write(path.join(FILE), "not json").unwrap();
        assert!(load(&path).is_err());
        fs::write(path.join(FILE), vec![b' '; MAX_BYTES as usize + 1]).unwrap();
        assert!(load(&path).is_err());
        clear(&path).unwrap();
        assert_eq!(load(&path).unwrap(), None);
        clear(&path).unwrap();
        fs::remove_dir(&path).unwrap();
    }
}

#[cfg(all(test, networked))]
mod pause_tests {
    use super::*;
    use std::cell::Cell;

    const fn at(seconds: u64) -> Option<Duration> {
        Some(Duration::from_secs(seconds))
    }

    #[test]
    fn a_pause_counts_a_sleep_and_ends_without_a_clock() {
        let pause = Pause::begin(300, at(1000)).unwrap();
        assert!(!pause.over(at(1299)));
        assert_eq!(pause.seconds_left(at(1299)), Some(1));
        assert_eq!(
            pause.seconds_left(Some(Duration::from_millis(1_000_500))),
            Some(300)
        );
        assert!(pause.over(at(1300)));
        assert_eq!(pause.seconds_left(at(9000)), None);
        assert!(pause.over(None));
        assert_eq!(Pause::begin(300, None), None);
    }

    /// Awake time is tokio's; a sleep moves only the boot clock.
    struct Computer {
        started: Instant,
        slept: Cell<Duration>,
    }

    impl Computer {
        fn new() -> Self {
            Self {
                started: Instant::now(),
                slept: Cell::default(),
            }
        }

        fn clock(&self) -> Option<Duration> {
            Some(self.started.elapsed() + self.slept.get())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_pause_that_ends_in_a_sleep_is_noticed_within_a_second_of_waking() {
        let computer = Computer::new();
        let interval = Duration::from_secs(5);
        let pause = Pause::begin(300, computer.clock()).unwrap();
        // A round while it lasts takes the ordinary time.
        next_check(Some(pause), interval, || computer.clock()).await;
        assert_eq!(computer.started.elapsed(), interval);
        let sleep = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            computer.slept.set(Duration::from_secs(3600));
        };
        tokio::join!(
            next_check(Some(pause), interval, || computer.clock()),
            sleep
        );
        assert!(pause.over(computer.clock()));
        assert!(computer.started.elapsed() <= interval + PAUSE_STEP);
    }

    #[tokio::test(start_paused = true)]
    async fn a_pause_ends_on_time_and_without_one_the_interval_decides() {
        let computer = Computer::new();
        let interval = Duration::from_secs(5);
        let pause = Pause::begin(2, computer.clock()).unwrap();
        next_check(Some(pause), interval, || computer.clock()).await;
        assert_eq!(computer.started.elapsed(), Duration::from_secs(2));
        next_check(None, interval, || computer.clock()).await;
        assert_eq!(computer.started.elapsed(), Duration::from_secs(7));
    }
}

#[cfg(all(test, networked))]
mod start_and_status_tests {
    use super::*;
    use std::{sync::mpsc, thread};

    #[test]
    fn only_the_registry_turns_it_on_and_then_every_doubt_blocks() {
        let lan = Settings { allow_lan: true };
        let error = || io::Error::other("damaged");
        let start = |on, file: io::Result<Option<Settings>>| at_start(on, move || file);
        for file in [Ok(None), Ok(Some(lan)), Err(error())] {
            assert!(matches!(start(Ok(false), file), AtStart::Off));
        }
        assert!(matches!(
            start(Ok(true), Ok(Some(lan))),
            AtStart::On(settings) if settings == lan
        ));
        assert!(matches!(start(Ok(true), Ok(None)), AtStart::Lost));
        assert!(matches!(
            start(Ok(true), Err(error())),
            AtStart::Unreadable(error) if error.to_string() == "damaged"
        ));
        for file in [Ok(None), Ok(Some(lan))] {
            assert!(matches!(start(Err(error()), file), AtStart::Unreadable(_)));
        }
    }

    #[derive(Default)]
    struct State(Option<Published>);

    impl Publish for State {
        fn published(&self) -> Option<Published> {
            self.0
        }
    }

    const ON: Published = Published {
        settings: Some(Settings { allow_lan: true }),
        pause: None,
        enforced: true,
        setting_lost: false,
    };

    #[test]
    fn status_is_read_while_a_change_holds_the_state() {
        static SHARED: Shared<State> = Shared {
            state: Mutex::new(State(None)),
            copy: Mutex::new(None),
        };
        assert!(SHARED.read().is_none());
        SHARED.lock().0 = Some(ON);
        let (began, begun) = mpsc::channel();
        let (end, ended) = mpsc::channel::<()>();
        let change = thread::spawn(move || {
            let mut state = SHARED.lock();
            state.0 = Some(Published {
                enforced: false,
                ..ON
            });
            began.send(()).unwrap();
            ended.recv().unwrap();
        });
        begun.recv().unwrap();
        assert!(SHARED.read().unwrap().enforced);
        end.send(()).unwrap();
        change.join().unwrap();
        assert!(!SHARED.read().unwrap().enforced);
    }

    #[test]
    fn a_change_that_panics_is_published_and_locks_nobody_out() {
        let shared = Shared::<State>::default();
        let change = thread::scope(|scope| {
            scope
                .spawn(|| {
                    shared.lock().0 = Some(ON);
                    let _held = shared.lock();
                    panic!("on purpose");
                })
                .join()
        });
        assert!(change.is_err());
        assert!(shared.read().unwrap().enforced);
        assert!(shared.lock().0.is_some());
    }

    #[test]
    fn a_pause_and_a_lost_setting_are_told_only_as_far_as_they_go() {
        let now = Some(Duration::from_secs(100));
        let pause = Pause::begin(60, now);
        let status = Published { pause, ..ON }.status(now);
        assert_eq!(status.paused_seconds, Some(60));
        assert!(status.enabled && status.allow_lan && !status.setting_lost);
        let off = Published {
            settings: None,
            pause,
            ..ON
        };
        assert_eq!(off.status(now).paused_seconds, None);
        let lost = Published {
            settings: Some(Settings::FAIL_CLOSED),
            setting_lost: true,
            ..ON
        };
        let status = lost.status(now);
        assert!(status.enabled && !status.allow_lan && status.setting_lost);
    }
}

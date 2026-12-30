//! Which processes have unlocked editing, and until when.
use super::Review;
use crate::{linux::polkit::Caller, private_file};
use mastervpn_core::host_edit::UNLOCK_SECONDS;
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    time::Duration,
};

const UNLOCK: Duration = Duration::from_secs(UNLOCK_SECONDS as u64);
/// Longer than polkit remembers a password entry.
const REMEMBER_SPENT: Duration = Duration::from_secs(3600);
const SPENT: &str = "spent.json";
/// Far above what a user enters in an hour. More are refused.
const MAX_SPENT: usize = 64;
const MAX_ENTRY_ID: usize = 128;
const MAX_BYTES: u64 = 16 * 1024;

struct Grant {
    caller: Caller,
    until: Duration,
    review: Option<Review>,
}

/// One of polkit's password entries that was used, and when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Entry {
    id: String,
    at: Duration,
}

/// The used entries. polkit keeps one for the whole login session; here it
/// unlocks one process, once, also when the controller restarts in between.
#[derive(Default)]
struct Spent {
    entries: Vec<Entry>,
    /// Where they are kept, and whose file it is; in memory only without it.
    kept: Option<(PathBuf, u32)>,
    /// An earlier run's could not be read: until then any entry may be used.
    unknown_until: Option<Duration>,
}

impl Spent {
    fn kept_in(directory: &Path, owner: u32, now: Duration) -> Self {
        let mut spent = Self {
            kept: Some((directory.to_owned(), owner)),
            ..Self::default()
        };
        match spent.load(directory, owner) {
            Ok(entries) => spent.entries = entries,
            Err(error) => {
                crate::log_error!(
                    "host-network",
                    "The used password entries cannot be read: {error}. Editing stays locked for an hour."
                );
                spent.unknown_until = Some(now.saturating_add(REMEMBER_SPENT));
            }
        }
        spent
    }

    fn load(&self, directory: &Path, owner: u32) -> io::Result<Vec<Entry>> {
        match fs::DirBuilder::new().mode(0o700).create(directory) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
        let Some(contents) = private_file::read(directory, SPENT, owner, MAX_BYTES)? else {
            return Ok(Vec::new());
        };
        serde_json::from_slice(&contents).map_err(io::Error::from)
    }

    fn prune(&mut self, now: Duration) {
        self.entries
            .retain(|entry| now < entry.at.saturating_add(REMEMBER_SPENT));
        self.unknown_until = self.unknown_until.filter(|until| now < *until);
    }

    fn contains(&self, id: &str) -> bool {
        self.entries.iter().any(|entry| entry.id == id)
    }

    /// Whether the entry `id` was unused and is now used, for later runs too.
    fn spend(&mut self, id: String, now: Duration) -> bool {
        if self.unknown_until.is_some()
            || self.contains(&id)
            || self.entries.len() >= MAX_SPENT
            || id.len() > MAX_ENTRY_ID
        {
            return false;
        }
        self.entries.push(Entry { id, at: now });
        let Some((directory, owner)) = &self.kept else {
            return true;
        };
        let saved = serde_json::to_vec(&self.entries)
            .map_err(io::Error::from)
            .and_then(|contents| private_file::replace(directory, SPENT, *owner, &contents));
        if let Err(error) = &saved {
            crate::log_error!(
                "host-network",
                "A used password entry cannot be saved: {error}. Editing stays locked."
            );
        }
        saved.is_ok()
    }
}

/// Times are the boot clock's, so a suspended computer's unlocks end too.
#[derive(Default)]
pub(super) struct Grants {
    held: Vec<Grant>,
    spent: Spent,
}

impl Grants {
    /// Remembers used password entries in `directory`, which belongs to
    /// `owner` alone and is made if missing. It must not outlive a reboot.
    pub(super) fn kept_in(directory: &Path, owner: u32, now: Duration) -> Self {
        Self {
            held: Vec::new(),
            spent: Spent::kept_in(directory, owner, now),
        }
    }

    pub(super) fn prune(&mut self, now: Duration, alive: impl Fn(Caller) -> bool) {
        self.held
            .retain(|grant| now < grant.until && alive(grant.caller));
        self.spent.prune(now);
    }

    /// Whether `caller` holds an unlock afterwards. `temporary` names the
    /// password entry polkit's answer rests on.
    pub(super) fn unlock(
        &mut self,
        caller: Caller,
        temporary: Option<String>,
        now: Duration,
    ) -> bool {
        if let Some(entry) = temporary {
            self.spent.prune(now);
            if self.spent.contains(&entry) {
                return self.remaining(caller, now).is_some();
            }
            if !self.spent.spend(entry, now) {
                return false;
            }
        }
        self.lock(caller);
        self.held.push(Grant {
            caller,
            until: now.saturating_add(UNLOCK),
            review: None,
        });
        true
    }

    pub(super) fn lock(&mut self, caller: Caller) -> bool {
        let before = self.held.len();
        self.held.retain(|grant| grant.caller != caller);
        self.held.len() != before
    }

    fn held(&mut self, caller: Caller, now: Duration) -> Option<&mut Grant> {
        self.held
            .iter_mut()
            .find(|grant| grant.caller == caller && now < grant.until)
    }

    pub(super) fn remaining(&mut self, caller: Caller, now: Duration) -> Option<Duration> {
        self.held(caller, now)
            .map(|grant| grant.until.saturating_sub(now))
    }

    /// Replaces the review this process may apply.
    pub(super) fn offer(&mut self, caller: Caller, now: Duration, review: Option<Review>) {
        if let Some(grant) = self.held(caller, now) {
            grant.review = review;
        }
    }

    /// The review with this ID, which is then used up.
    pub(super) fn take_review(
        &mut self,
        caller: Caller,
        now: Duration,
        id: &str,
    ) -> Option<Review> {
        self.held(caller, now)?
            .review
            .take_if(|review| review.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn at(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn process(pid: u32, started: u64) -> Caller {
        Caller {
            pid,
            started,
            uid: 1000,
        }
    }

    #[test]
    fn an_unlock_belongs_to_one_process_and_ends_after_five_minutes() {
        let mut grants = Grants::default();
        let app = process(10, 7);
        assert!(grants.unlock(app, Some("a".into()), at(100)));
        assert_eq!(grants.remaining(app, at(100)), Some(at(300)));
        assert_eq!(grants.remaining(app, at(399)), Some(at(1)));
        assert_eq!(grants.remaining(app, at(400)), None);
        // The same user's other process, and a later one with the same PID.
        assert_eq!(grants.remaining(process(11, 7), at(100)), None);
        assert_eq!(grants.remaining(process(10, 8), at(100)), None);
    }

    #[test]
    fn a_password_entry_unlocks_once() {
        let mut grants = Grants::default();
        let app = process(10, 7);
        let entry = || Some("a".to_owned());
        assert!(grants.unlock(app, entry(), at(100)));
        // Asked again, it neither extends the unlock nor serves another process.
        assert!(grants.unlock(app, entry(), at(200)));
        assert_eq!(grants.remaining(app, at(200)), Some(at(200)));
        assert!(!grants.unlock(process(11, 7), entry(), at(200)));
        assert!(grants.lock(app));
        assert!(!grants.unlock(app, entry(), at(201)));
        assert!(grants.unlock(app, Some("b".into()), at(202)));
        assert_eq!(grants.remaining(app, at(202)), Some(at(300)));
    }

    /// A private directory of the test's own.
    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            let name = format!("mastervpn-grants-{}", uuid::Uuid::new_v4());
            Self(std::env::temp_dir().join(name))
        }
        fn grants(&self, now: Duration) -> Grants {
            // SAFETY: geteuid has no arguments.
            Grants::kept_in(&self.0, unsafe { libc::geteuid() }, now)
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_restarted_controller_does_not_take_a_used_entry_again() {
        let directory = Directory::new();
        let app = process(10, 7);
        let entry = || Some("a".to_owned());
        assert!(directory.grants(at(100)).unlock(app, entry(), at(100)));
        let mut restarted = directory.grants(at(110));
        assert_eq!(restarted.remaining(app, at(110)), None);
        assert!(!restarted.unlock(app, entry(), at(110)));
        assert!(restarted.unlock(app, Some("b".into()), at(110)));
        // Dropped after an hour.
        let mut later = directory.grants(at(3701));
        assert!(later.unlock(app, entry(), at(3701)));
        assert!(!later.unlock(process(11, 9), Some("b".into()), at(3702)));
    }

    #[test]
    fn unreadable_or_unwritable_entries_keep_editing_locked() {
        let directory = Directory::new();
        let app = process(10, 7);
        drop(directory.grants(at(0)));
        // SAFETY: geteuid has no arguments.
        private_file::replace(&directory.0, SPENT, unsafe { libc::geteuid() }, b"[{").unwrap();
        let mut grants = directory.grants(at(100));
        assert!(!grants.unlock(app, Some("a".into()), at(100)));
        assert!(!grants.unlock(app, Some("a".into()), at(3699)));
        assert!(grants.unlock(app, Some("a".into()), at(3700)));

        fs::remove_dir_all(&directory.0).unwrap();
        assert!(!grants.unlock(app, Some("b".into()), at(3800)));
        assert_eq!(grants.remaining(app, at(3800)), Some(at(200)), "as before");
    }

    #[test]
    fn the_used_entries_are_bounded() {
        let mut grants = Grants::default();
        let app = process(10, 7);
        for number in 0..MAX_SPENT {
            assert!(grants.unlock(app, Some(number.to_string()), at(100)));
        }
        assert!(!grants.unlock(app, Some("more".into()), at(100)));
        assert!(!Grants::default().unlock(app, Some("x".repeat(129)), at(100)));
        // The largest list is within what a restarted controller reads.
        let entries = vec![
            Entry {
                id: "x".repeat(MAX_ENTRY_ID),
                at: Duration::MAX,
            };
            MAX_SPENT
        ];
        assert!(serde_json::to_vec(&entries).unwrap().len() as u64 <= MAX_BYTES);
    }

    #[test]
    fn exited_processes_lose_their_unlock() {
        let mut grants = Grants::default();
        let (app, other) = (process(10, 7), process(11, 7));
        grants.unlock(app, None, at(100));
        grants.unlock(other, None, at(100));
        grants.prune(at(101), |caller| caller == other);
        assert_eq!(grants.remaining(app, at(101)), None);
        assert!(grants.remaining(other, at(101)).is_some());
    }
}

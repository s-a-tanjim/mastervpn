//! Which processes have unlocked editing, and until when.
use super::Review;
use crate::linux::polkit::Caller;
use mastervpn_core::host_edit::UNLOCK_SECONDS;
use std::time::Duration;

const UNLOCK: Duration = Duration::from_secs(UNLOCK_SECONDS as u64);
/// Longer than polkit remembers a password entry.
const REMEMBER_SPENT: Duration = Duration::from_secs(3600);

struct Grant {
    caller: Caller,
    until: Duration,
    review: Option<Review>,
}

/// Times are the boot clock's, so a suspended computer's unlocks end too.
#[derive(Default)]
pub(super) struct Grants {
    held: Vec<Grant>,
    /// polkit's password entries that were used, and when. polkit keeps one
    /// for the whole login session; here it unlocks one process, once.
    spent: Vec<(String, Duration)>,
}

impl Grants {
    pub(super) fn prune(&mut self, now: Duration, alive: impl Fn(Caller) -> bool) {
        self.held
            .retain(|grant| now < grant.until && alive(grant.caller));
        self.spent
            .retain(|(_, at)| now < at.saturating_add(REMEMBER_SPENT));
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
            if self.spent.iter().any(|(spent, _)| *spent == entry) {
                return self.remaining(caller, now).is_some();
            }
            self.spent.push((entry, now));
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

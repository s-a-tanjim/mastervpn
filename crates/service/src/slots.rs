//! Connection slots per caller, shared by the Unix socket and the Windows
//! pipe: no ordinary user can take every slot and keep others (or the
//! administrator) from disconnecting.
use std::{
    collections::HashMap,
    fmt::{Arguments, Display},
    hash::Hash,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

/// Connections served at once; more are dropped until one finishes.
pub(crate) const MAX_CLIENTS: usize = 16;
/// Connections one ordinary user may hold. Room for the desktop's polls plus
/// a Disconnect while a slow authorization check is running, and never all
/// that ordinary users share: four are left for the others.
pub(crate) const PER_USER: usize = 8;
/// Slots only a privileged caller (root, LocalSystem) may use.
pub(crate) const PRIVILEGED_ONLY: usize = 4;
/// Callers decide how often they are refused, so at most one refusal in this
/// time is logged.
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admission {
    Admit,
    /// The user holds their whole share.
    RefuseUser,
    /// Nothing the caller may use is free.
    RefuseBusy,
}

/// `mine` counts the caller's connections, `ordinary` those of every
/// unprivileged user and `total` all of them.
fn admission(mine: usize, ordinary: usize, total: usize, privileged: bool) -> Admission {
    if !privileged && mine >= PER_USER {
        Admission::RefuseUser
    } else if total >= MAX_CLIENTS || (!privileged && ordinary >= MAX_CLIENTS - PRIVILEGED_ONLY) {
        Admission::RefuseBusy
    } else {
        Admission::Admit
    }
}

struct Held<K> {
    by_key: HashMap<K, usize>,
    privileged: usize,
    refusal_logged: Option<Instant>,
}

impl<K: Eq + Hash> Held<K> {
    fn admission(&self, key: &K, privileged: bool) -> Admission {
        let total: usize = self.by_key.values().sum();
        let mine = self.by_key.get(key).copied().unwrap_or(0);
        admission(mine, total - self.privileged, total, privileged)
    }

    fn occupy(&mut self, key: K, privileged: bool) {
        *self.by_key.entry(key).or_default() += 1;
        self.privileged += usize::from(privileged);
    }

    fn release(&mut self, key: &K, privileged: bool) {
        self.privileged -= usize::from(privileged);
        if let Some(count) = self.by_key.get_mut(key) {
            *count -= 1;
            if *count == 0 {
                self.by_key.remove(key);
            }
        }
    }
}

/// Connection slots by caller. A [`Slot`] gives its place back on drop.
pub(crate) struct Slots<K>(Arc<Mutex<Held<K>>>);

impl<K> Clone for Slots<K> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<K> Default for Slots<K> {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Held {
            by_key: HashMap::new(),
            privileged: 0,
            refusal_logged: None,
        })))
    }
}

pub(crate) struct Slot<K: Eq + Hash> {
    slots: Slots<K>,
    key: K,
    privileged: bool,
}

impl<K> Slots<K> {
    fn held(&self) -> MutexGuard<'_, Held<K>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Logs why a connection was closed unserved, unless one just was.
    pub(crate) fn log_refusal(&self, reason: Arguments<'_>) {
        let now = Instant::now();
        let last = self.held().refusal_logged;
        if last.is_none_or(|last| now.duration_since(last) >= REFUSAL_LOG_INTERVAL) {
            self.held().refusal_logged = Some(now);
            crate::log_warn!("request", "A connection was closed: {reason}.");
        }
    }
}

impl<K: Eq + Hash + Clone + Display> Slots<K> {
    /// A slot for `key`, or `None` (logged) when it must wait.
    pub(crate) fn take(&self, key: K, privileged: bool) -> Option<Slot<K>> {
        let admission = {
            let mut held = self.held();
            let admission = held.admission(&key, privileged);
            if admission == Admission::Admit {
                held.occupy(key.clone(), privileged);
            }
            admission
        };
        self.admitted(&key, admission).then(|| Slot {
            slots: self.clone(),
            key,
            privileged,
        })
    }

    /// Logs a refusal.
    fn admitted(&self, key: &K, admission: Admission) -> bool {
        match admission {
            Admission::Admit => return true,
            Admission::RefuseUser => {
                self.log_refusal(format_args!("user {key} has too many open"));
            }
            Admission::RefuseBusy => {
                self.log_refusal(format_args!("none is free for user {key}"));
            }
        }
        false
    }
}

#[cfg(any(windows, test))]
impl<K: Eq + Hash + Clone + Display> Slot<K> {
    /// Counts the connection for `key` from now on, for a caller whose identity
    /// was not final when it was let in. False (logged) when `key` has no place
    /// left; the slot then stays with its first key until it is dropped.
    pub(crate) fn hand_over(&mut self, key: K, privileged: bool) -> bool {
        if self.key == key {
            return true;
        }
        let admission = {
            let mut held = self.slots.held();
            held.release(&self.key, self.privileged);
            let admission = held.admission(&key, privileged);
            if admission == Admission::Admit {
                self.key = key.clone();
                self.privileged = privileged;
            }
            held.occupy(self.key.clone(), self.privileged);
            admission
        };
        self.slots.admitted(&key, admission)
    }
}

impl<K: Eq + Hash> Drop for Slot<K> {
    fn drop(&mut self) {
        self.slots.held().release(&self.key, self.privileged);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_by_the_users_share_and_what_is_left() {
        use Admission::{Admit, RefuseBusy, RefuseUser};
        for (mine, ordinary, total, privileged, expected) in [
            (0, 0, 0, false, Admit),
            (7, 7, 7, false, Admit),
            // A user at their share is told apart from a full service.
            (8, 8, 8, false, RefuseUser),
            (8, 12, 16, false, RefuseUser),
            // One user's whole share leaves four for the others, then none.
            (3, 11, 11, false, Admit),
            (0, 12, 12, false, RefuseBusy),
            // What ordinary users leave unused is not LocalSystem's reserve.
            (0, 8, 15, false, Admit),
            (0, 8, 16, false, RefuseBusy),
            // LocalSystem and root have no share of their own, only the total.
            (0, 12, 12, true, Admit),
            (3, 12, 15, true, Admit),
            (4, 12, 16, true, RefuseBusy),
            (16, 0, 16, true, RefuseBusy),
        ] {
            assert_eq!(
                admission(mine, ordinary, total, privileged),
                expected,
                "{mine} {ordinary} {total} {privileged}"
            );
        }
    }

    #[test]
    fn a_slot_changes_hands_only_into_a_free_share() {
        let slots = Slots::default();
        let mut slot = slots.take(0u32, true).unwrap();
        assert!(slot.hand_over(1000, false));
        let mut more: Vec<_> = (1..PER_USER)
            .map(|_| slots.take(1000, false).unwrap())
            .collect();
        assert!(slots.take(1000, false).is_none());
        let mut other = slots.take(0, true).unwrap();
        assert!(!other.hand_over(1000, false));
        assert_eq!(slots.held().by_key[&0], 1);
        assert_eq!(slots.held().privileged, 1);
        more.push(slot);
        assert!(more[0].hand_over(1000, false));
        drop((more, other));
        assert!(is_empty(&slots));
    }

    #[test]
    fn a_panic_gives_the_slot_back() {
        let slots = Slots::default();
        let held = slots.clone();
        let ended = std::thread::spawn(move || {
            let _slot = held.take(1000u32, false).unwrap();
            panic!("on purpose");
        })
        .join();
        assert!(ended.is_err());
        assert!(is_empty(&slots));
    }

    #[test]
    fn refusals_do_not_fill_the_log() {
        let slots = Slots::<u32>::default();
        slots.log_refusal(format_args!("first"));
        let logged = slots.held().refusal_logged;
        slots.log_refusal(format_args!("second"));
        assert!(logged.is_some());
        assert_eq!(slots.held().refusal_logged, logged);
    }

    fn is_empty<K>(slots: &Slots<K>) -> bool {
        let held = slots.held();
        held.by_key.is_empty() && held.privileged == 0
    }

    #[test]
    fn one_user_cannot_take_every_slot_and_root_keeps_its_own() {
        let slots = Slots::default();
        let first: Vec<_> = (0..PER_USER)
            .map(|_| slots.take(1000u32, false).unwrap())
            .collect();
        assert!(slots.take(1000, false).is_none());
        let others: Vec<_> = (0..MAX_CLIENTS - PRIVILEGED_ONLY - PER_USER)
            .map(|n| slots.take(2000 + n as u32, false).unwrap())
            .collect();
        assert!(slots.take(3000, false).is_none());
        let root: Vec<_> = (0..PRIVILEGED_ONLY)
            .map(|_| slots.take(0, true).unwrap())
            .collect();
        assert!(slots.take(0, true).is_none());
        drop(first);
        assert!(slots.take(1000, false).is_some());
        drop((others, root));
        assert!(is_empty(&slots));
    }

    #[test]
    fn string_keys_and_privilege_follow_the_caller() {
        let slots = Slots::default();
        let key = |sid: &str| sid.to_string();
        let mine: Vec<_> = (0..PER_USER)
            .map(|_| slots.take(key("S-1-5-21-1-2-3-1001"), false).unwrap())
            .collect();
        assert!(slots.take(key("S-1-5-21-1-2-3-1001"), false).is_none());
        let other: Vec<_> = (0..MAX_CLIENTS - PRIVILEGED_ONLY - PER_USER)
            .map(|_| slots.take(key("S-1-5-21-1-2-3-1002"), false).unwrap())
            .collect();
        assert!(slots.take(key("S-1-5-21-1-2-3-1003"), false).is_none());
        // A privileged caller may use the reserved slots, then nobody may.
        let system: Vec<_> = (0..PRIVILEGED_ONLY)
            .map(|_| slots.take(key("S-1-5-18"), true).unwrap())
            .collect();
        assert!(slots.take(key("S-1-5-18"), true).is_none());
        drop(system);
        // Freed privileged slots stay reserved for privileged callers.
        assert!(slots.take(key("S-1-5-21-1-2-3-1003"), false).is_none());
        drop((mine, other));
        assert!(is_empty(&slots));
    }
}

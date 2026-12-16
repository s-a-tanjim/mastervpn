//! Connection slots per caller, shared by the Unix socket and the Windows
//! pipe: no ordinary user can take every slot and keep others (or the
//! administrator) from disconnecting.
use std::{
    collections::HashMap,
    fmt::Display,
    hash::Hash,
    sync::{Arc, Mutex},
};

/// Connections served at once; more are dropped until one finishes.
pub(crate) const MAX_CLIENTS: usize = 16;
/// Connections one ordinary user may hold. Room for the desktop's polls plus
/// a Disconnect while a slow authorization check is running.
pub(crate) const PER_USER: usize = 8;
/// Slots only a privileged caller (root, LocalSystem) may use.
pub(crate) const PRIVILEGED_ONLY: usize = 4;

struct Held<K> {
    by_key: HashMap<K, usize>,
    privileged: usize,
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
        })))
    }
}

pub(crate) struct Slot<K: Eq + Hash> {
    slots: Slots<K>,
    key: K,
    privileged: bool,
}

impl<K: Eq + Hash + Clone + Display> Slots<K> {
    /// A slot for `key`, or `None` (logged) when it must wait.
    pub(crate) fn take(&self, key: K, privileged: bool) -> Option<Slot<K>> {
        let slot = self.try_take(key.clone(), privileged);
        if slot.is_none() {
            crate::log_warn!(
                "request",
                "A connection from user {key} was closed: too many are open."
            );
        }
        slot
    }

    fn try_take(&self, key: K, privileged: bool) -> Option<Slot<K>> {
        let mut held = self.0.lock().ok()?;
        let total: usize = held.by_key.values().sum();
        let ordinary = total - held.privileged;
        let mine = held.by_key.get(&key).copied().unwrap_or(0);
        let allowed = total < MAX_CLIENTS
            && (privileged || (ordinary < MAX_CLIENTS - PRIVILEGED_ONLY && mine < PER_USER));
        if !allowed {
            return None;
        }
        *held.by_key.entry(key.clone()).or_default() += 1;
        if privileged {
            held.privileged += 1;
        }
        Some(Slot {
            slots: self.clone(),
            key,
            privileged,
        })
    }
}

impl<K: Eq + Hash> Drop for Slot<K> {
    fn drop(&mut self) {
        if let Ok(mut held) = self.slots.0.lock() {
            if self.privileged {
                held.privileged -= 1;
            }
            if let Some(count) = held.by_key.get_mut(&self.key) {
                *count -= 1;
                if *count == 0 {
                    held.by_key.remove(&self.key);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_empty<K>(slots: &Slots<K>) -> bool {
        let held = slots.0.lock().unwrap();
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

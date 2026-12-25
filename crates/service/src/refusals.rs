//! How many refused and failed requests of one caller the log takes. Any local
//! user can send requests that fail, and would otherwise push every other
//! record out of the log.
use crate::Account;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

/// Lines of one caller within [`WINDOW`]; more are only counted.
const LINES: u32 = 10;
const WINDOW: Duration = Duration::from_secs(600);
/// Callers told apart. Further ones share one window: a user can have many
/// user IDs (subordinate ones on Linux).
const CALLERS: usize = 16;

struct Window {
    since: Instant,
    /// How logs name the caller; absent for the callers that share.
    caller: Option<u32>,
    lines: u32,
    more: u32,
}

/// What a caller sent beyond its lines.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Count {
    pub(crate) caller: Option<u32>,
    pub(crate) more: u32,
}

/// `None` is the window that further callers share.
#[derive(Default)]
pub(crate) struct Refusals(HashMap<Option<Account>, Window>);

impl Refusals {
    /// Whether another line about `account` may be logged; counts it if not.
    /// [`due`](Self::due) ends windows, so ask it first.
    pub(crate) fn admit(&mut self, account: Account, label: u32, now: Instant) -> bool {
        let known = self.0.contains_key(&Some(account)) || self.0.len() < CALLERS;
        let window = self
            .0
            .entry(known.then_some(account))
            .or_insert_with(|| Window {
                since: now,
                caller: known.then_some(label),
                lines: 0,
                more: 0,
            });
        let admitted = window.lines < LINES;
        if admitted {
            window.lines += 1;
        } else {
            window.more = window.more.saturating_add(1);
        }
        admitted
    }

    /// Ends the windows that are over and returns what they left out.
    pub(crate) fn due(&mut self, now: Instant) -> Vec<Count> {
        let mut counts = Vec::new();
        self.0.retain(|_, window| {
            let open = now.saturating_duration_since(window.since) < WINDOW;
            if !open && window.more > 0 {
                counts.push(Count {
                    caller: window.caller,
                    more: window.more,
                });
            }
            open
        });
        counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_caller_has_its_lines_and_then_a_count() {
        let mut refusals = Refusals::default();
        let start = Instant::now();
        let mut admitted = |uid: u32, times: u32| {
            (0..times)
                .filter(|_| refusals.admit(Account::Uid(uid), uid, start))
                .count() as u32
        };
        assert_eq!(admitted(1000, 5000), LINES);
        // Another caller's refusals are still logged.
        assert_eq!(admitted(1001, 2), 2);
        assert_eq!(refusals.due(start + WINDOW / 2), []);
        let count = |caller, more| Count { caller, more };
        assert_eq!(
            refusals.due(start + WINDOW),
            [count(Some(1000), 5000 - LINES)]
        );
        assert_eq!(refusals.due(start + WINDOW), []);
        assert!(refusals.admit(Account::Uid(1000), 1000, start + WINDOW));
    }

    #[test]
    fn many_user_ids_share_one_window() {
        let mut refusals = Refusals::default();
        let start = Instant::now();
        let admitted = (0..10_000u32)
            .filter(|uid| refusals.admit(Account::Uid(*uid), *uid, start))
            .count();
        assert_eq!(admitted, CALLERS + LINES as usize);
        assert_eq!(refusals.0.len(), CALLERS + 1);
        let due = refusals.due(start + WINDOW);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].caller, None);
        assert!(refusals.0.is_empty());
    }
}

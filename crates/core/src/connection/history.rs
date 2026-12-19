use super::model::{ConnectionHistory, ConnectionSnapshot, ConnectionTransition};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const MAX_TRANSITIONS: usize = 32;

/// A process-local state timeline. No identities, configuration, or traffic data enter it:
/// only states and when they began.
pub(super) struct History {
    origin: Instant,
    sequence: u64,
    snapshot: ConnectionHistory,
}

impl Default for History {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            sequence: 0,
            snapshot: ConnectionHistory::default(),
        }
    }
}

impl History {
    pub fn record(&mut self, state: &ConnectionSnapshot) -> ConnectionHistory {
        let previous = self.snapshot.events.last();
        if previous.is_none_or(|previous| {
            previous.phase != state.phase
                || previous.protection != state.protection
                || previous.cleanup_required != state.cleanup_required
                || previous.retry_count != state.retry_count
                || previous.failure != state.failure
        }) {
            self.sequence = self.sequence.saturating_add(1);
            if self.snapshot.events.len() == MAX_TRANSITIONS {
                self.snapshot.events.remove(0);
                self.snapshot.truncated = true;
            }
            self.snapshot.events.push(ConnectionTransition {
                sequence: self.sequence.to_string(),
                elapsed_millis: self.origin.elapsed().as_millis().to_string(),
                unix_millis: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .ok()
                    .map(|since| since.as_millis().to_string()),
                phase: state.phase,
                protection: state.protection,
                cleanup_required: state.cleanup_required,
                retry_count: state.retry_count,
                failure: state.failure,
            });
        }
        self.snapshot.clone()
    }
}

//! The longest a session may use the keys of one TLS handshake. SSTP never
//! renews them, and an OpenConnect server may leave renewal out, so such a
//! session ends as a lost connection and the controller connects again.
use crate::clock::boot_time;
use std::time::Duration;

/// Below a day by more than any delay in noticing it.
const LIMIT: Duration = Duration::from_secs(23 * 60 * 60);

/// What the log says when a session ends of age.
pub(crate) const RENEWAL: &str = "the session is 23 hours old and needs new keys";

/// When a session's keys were made, on a clock that runs through sleep.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SessionAge {
    started: Option<Duration>,
}

impl SessionAge {
    pub fn start() -> Self {
        Self {
            started: boot_time(),
        }
    }

    /// Whether the keys may be used no longer; so too when the clock cannot
    /// be read.
    pub fn expired(self) -> bool {
        self.expired_at(boot_time())
    }

    fn expired_at(self, now: Option<Duration>) -> bool {
        match (self.started, now) {
            (Some(started), Some(now)) => now.checked_sub(started).is_none_or(|age| age >= LIMIT),
            _ => true,
        }
    }

    /// One whose limit has passed.
    #[cfg(test)]
    pub fn past() -> Self {
        Self { started: None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_ends_within_a_day_or_when_its_age_is_unknown() {
        let started = Duration::from_secs(5);
        let age = SessionAge {
            started: Some(started),
        };
        let minute = Duration::from_secs(60);
        assert!(!age.expired_at(Some(started)));
        assert!(!age.expired_at(Some(started + LIMIT - minute)));
        assert!(age.expired_at(Some(started + LIMIT)));
        const { assert!(LIMIT.as_secs() < 24 * 60 * 60) };
        assert!(age.expired_at(None));
        assert!(
            age.expired_at(Some(Duration::ZERO)),
            "a clock that went back"
        );
        assert!(SessionAge::past().expired());
        assert!(!SessionAge::start().expired());
    }
}

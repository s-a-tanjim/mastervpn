//! The rules of automatic connections that every platform shares: what a
//! failure means for the next attempt, and how many attempts there are. A
//! desktop decides in its window (`auto-connect.ts`), which gets the constants
//! and what [`reach`] says generated; a phone without a window decides here.
//! `auto_connect/scenarios.json` runs against both.
use crate::{
    connection::model::{
        ConnectionHistory, ConnectionPhase, ConnectionSnapshot, ConnectionTransition, FailureCode,
        ProtectionState, SessionIdentity,
    },
    model::Protocol,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Waits before the second, third and fourth attempt; there is no fifth.
pub const RETRY_DELAYS: [u64; 3] = [30_000, 120_000, 300_000];
/// A session that was connected this long in all starts the attempts over when
/// it fails.
pub const STABLE_MILLIS: u64 = 300_000;
/// Attempts on one network, and the wait before the next, start over on another
/// network at most this often: whoever can disturb the network decides how
/// often it changes.
pub const ROUND_MILLIS: u64 = 900_000;
/// Attempts for one profile within an hour, whatever the network does.
pub const HOURLY_ATTEMPTS: usize = 12;
/// Sign-ins anyone on the network path could have refused, in a row, before
/// they stop for good: each sent the saved password once.
pub const MAX_UNPROVEN_REFUSALS: u32 = 3;
const HOUR_MILLIS: u64 = 3_600_000;

/// What a failure means for the next attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum Reach {
    /// The sign-in was refused, or the user has to take part. The same sign-in
    /// would fail again and can lock the account.
    Stop,
    /// Nothing more on this network, but another one may lead to the real
    /// server.
    StopHere,
    Retry,
}

/// Where a refused sign-in proves nothing: anyone on the network path can
/// refuse it in the server's name.
pub const UNPROVEN_REFUSAL: [Protocol; 3] = [Protocol::IKEv2, Protocol::PPTP, Protocol::L2TP];

/// What `failure` means where the server is proven.
pub fn reach(failure: FailureCode) -> Reach {
    use FailureCode::*;
    match failure {
        AuthenticationRejected
        | AuthenticationExpired
        | SignInDisabled
        | SignInUnsupported
        | SignInPageRefused
        | SignInTimedOut
        | SignInRejected => Reach::Stop,
        CertificateRejected | ProxyAuthenticationRejected => Reach::StopHere,
        Transport
        | EndpointResolutionFailed
        | PeerUnreachable
        | ProxyUnreachable
        | ProxyRefused
        | ServerSettingsChanged
        | UnsupportedConfiguration
        | EngineFailed
        | PolicyVerificationFailed
        | DnsMissing
        | TailscaleExitNode
        | TailscaleDns
        | OtherDns
        | OtherVpnInternet
        | OtherVpnChanged
        | OtherVpnTooWide
        | AppsMissing
        | ProtectionLost
        | CleanupIncomplete
        | AlwaysOnVpn
        | PrivateDns
        | ServerAuthorityNeeded
        | LocalNetworkDenied
        | ControllerStopped => Reach::Retry,
    }
}

pub fn reach_of(protocol: &Protocol, failure: FailureCode) -> Reach {
    if failure == FailureCode::AuthenticationRejected && UNPROVEN_REFUSAL.contains(protocol) {
        Reach::StopHere
    } else {
        reach(failure)
    }
}

/// The events of the latest session, without its start if that was dropped.
fn latest_session(history: &ConnectionHistory) -> &[ConnectionTransition] {
    let ended = history
        .events
        .iter()
        .rposition(|event| event.phase == ConnectionPhase::Disconnected);
    &history.events[ended.map_or(0, |last| last + 1)..]
}

/// The refusal a failed session met, also when a later failure hides it.
pub fn refusal(connection: &ConnectionSnapshot) -> Option<FailureCode> {
    if connection.phase != ConnectionPhase::Failed {
        return None;
    }
    let earlier = latest_session(&connection.history)
        .iter()
        .map(|event| event.failure);
    std::iter::once(connection.failure)
        .chain(earlier)
        .flatten()
        .find(|failure| reach(*failure) != Reach::Retry)
}

/// How long the latest session was connected in all; `None` if it never was.
/// One whose start fell out of the history counts as connected, which keeps its
/// guard, but not for any length of time, which keeps the attempts counted.
fn connected_millis(history: &ConnectionHistory) -> Option<u64> {
    let own = latest_session(history);
    let at = |event: &ConnectionTransition| event.elapsed_millis.parse::<u64>().unwrap_or(0);
    let connected = |event: &ConnectionTransition| event.phase == ConnectionPhase::Connected;
    let millis = own
        .windows(2)
        .filter(|pair| connected(&pair[0]))
        .map(|pair| at(&pair[1]).saturating_sub(at(&pair[0])))
        .sum();
    let unseen = own.len() == history.events.len() && history.truncated;
    (unseen || own.iter().any(connected)).then_some(millis)
}

/// Whether a failed session must stay: clearing one that worked would let its
/// traffic out until the next one is up. `lockdown`: nothing leaves without a
/// VPN either way.
pub fn is_guarded(connection: &ConnectionSnapshot, lockdown: bool) -> bool {
    let holds = connection.protection != ProtectionState::Off
        && !lockdown
        && connected_millis(&connection.history).is_some();
    connection.cleanup_required || holds
}

/// The session a Connect made, by the controller's answer to it. An answer can
/// also show a session that was there already, which has gone further.
pub fn made_session(connection: &ConnectionSnapshot) -> Option<&SessionIdentity> {
    let made = connection.phase == ConnectionPhase::Preparing
        && connection.retry_count == 0
        && latest_session(&connection.history).len() <= 1;
    connection.session.as_ref().filter(|_| made)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rejection {
    failure: FailureCode,
    /// Only until another network.
    here_only: bool,
}

/// What earlier attempts with one profile came to. Kept across restarts; holds
/// no secret. Times are Unix milliseconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignIns {
    profile_id: String,
    revision: u32,
    protocol: Protocol,
    rejection: Option<Rejection>,
    /// The last refused session, which counts once.
    refused_session: Option<String>,
    /// Refused sign-ins since the last connection that proved nothing.
    unproven: u32,
    /// Automatic attempts within the last hour.
    attempts: Vec<u64>,
    /// The last session seen connected and has not failed since.
    #[serde(default)]
    connected: bool,
}

/// Why no attempt is made now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    /// Until the user acts.
    Refused(FailureCode),
    /// Until another network.
    RefusedHere(FailureCode),
    /// Until an hour after the first of them.
    Attempts,
}

impl SignIns {
    pub fn new(profile_id: String, revision: u32, protocol: Protocol) -> Self {
        Self {
            profile_id,
            revision,
            protocol,
            rejection: None,
            refused_session: None,
            unproven: 0,
            attempts: Vec::new(),
            connected: false,
        }
    }

    /// These for this revision of a profile: an edit forgets the refusals, and
    /// another profile everything.
    pub fn of(self, profile_id: &str, revision: u32, protocol: Protocol) -> Self {
        if self.profile_id != profile_id {
            Self::new(profile_id.to_owned(), revision, protocol)
        } else if self.revision != revision {
            Self {
                attempts: self.attempts,
                ..Self::new(self.profile_id, revision, protocol)
            }
        } else {
            self
        }
    }

    pub fn is_for(&self, profile_id: &str) -> bool {
        self.profile_id == profile_id
    }

    /// The user acted, or the profile connected.
    pub fn forgive(&mut self) {
        self.rejection = None;
        self.refused_session = None;
        self.unproven = 0;
    }

    /// The device is on another network.
    pub fn moved(&mut self) {
        self.rejection.take_if(|rejection| rejection.here_only);
    }

    /// An automatic attempt is about to be made.
    pub fn attempt(&mut self, now: u64) {
        self.attempts = self.recent(now).collect();
        self.attempts.push(now);
        self.connected = false;
    }

    /// One from the future, before the clock was set back, counts from now on.
    fn recent(&self, now: u64) -> impl Iterator<Item = u64> {
        self.attempts
            .iter()
            .map(move |at| (*at).min(now))
            .filter(move |at| now - at < HOUR_MILLIS)
    }

    pub fn hold(&self, now: u64) -> Option<Hold> {
        if let Some(Rejection { failure, here_only }) = self.rejection {
            return Some(if here_only {
                Hold::RefusedHere(failure)
            } else {
                Hold::Refused(failure)
            });
        }
        (self.recent(now).count() >= HOURLY_ATTEMPTS).then_some(Hold::Attempts)
    }

    /// How long the next attempt has to wait after those that failed, where no
    /// process lasts that could keep a [`Round`]: the same waits, and after the
    /// last of them always that one. `None` when it need not. A clock set back
    /// makes no attempt wait; [`Self::hold`] still counts them.
    pub fn wait(&self, now: u64) -> Option<u64> {
        if self.connected {
            return None;
        }
        let since = now.saturating_sub(ROUND_MILLIS);
        let round = || self.attempts.iter().filter(|at| (since..=now).contains(at));
        let due = round().max()? + RETRY_DELAYS[round().count().min(RETRY_DELAYS.len()) - 1];
        (due > now).then(|| due - now)
    }

    /// Takes in what a session of this profile came to. Seeing it again changes
    /// nothing.
    pub fn observe(&mut self, connection: &ConnectionSnapshot) {
        let Some(session) = &connection.session else {
            return;
        };
        if !self.is_own(session) {
            return;
        }
        match connection.phase {
            ConnectionPhase::Connected => {
                self.forgive();
                self.connected = true;
            }
            ConnectionPhase::Failed => {
                self.connected = false;
                if let Some(failure) = refusal(connection) {
                    self.refused(session, failure);
                }
            }
            _ => {}
        }
    }

    /// A start by a phone's system waits for an answer that only the user has. The
    /// server got the password for it and may have sent a code, as it would for
    /// each further start: until the profile connects none is made, even if the
    /// process ends before the session does. Not for a desktop, whose window
    /// makes the attempts and shows the question.
    pub fn needs_answer(&mut self, connection: &ConnectionSnapshot) {
        if connection.phase == ConnectionPhase::AwaitingAuthentication
            && connection
                .session
                .as_ref()
                .is_some_and(|session| self.is_own(session))
        {
            self.rejection = Some(Rejection {
                failure: FailureCode::AuthenticationExpired,
                here_only: false,
            });
        }
    }

    fn is_own(&self, session: &SessionIdentity) -> bool {
        session.profile_id == self.profile_id && session.profile_revision == self.revision
    }

    fn refused(&mut self, session: &SessionIdentity, failure: FailureCode) {
        if self.refused_session.as_ref() == Some(&session.id) {
            return;
        }
        self.refused_session = Some(session.id.clone());
        let stops_here = reach_of(&self.protocol, failure) == Reach::StopHere;
        // A certificate is refused before any password is sent.
        if stops_here && failure != FailureCode::CertificateRejected {
            self.unproven += 1;
        }
        let here_only = stops_here && self.unproven < MAX_UNPROVEN_REFUSALS;
        let stopped = self.rejection.as_ref().is_some_and(|r| !r.here_only);
        // A stop for good outlasts what a network does later.
        if !(here_only && stopped) {
            self.rejection = Some(Rejection { failure, here_only });
        }
    }
}

/// The attempts since the last that worked, on one network. Kept only while the
/// process runs. Times are of any clock that does not go back.
#[derive(Debug, Default)]
pub struct Round {
    failures: usize,
    retry_at: u64,
    start: u64,
    renewal_due: bool,
}

impl Round {
    /// One more attempt did not work out. `connection` is its session's, if it
    /// had one.
    pub fn failed(&mut self, connection: Option<&ConnectionSnapshot>, now: u64) {
        let connected = connection.and_then(|connection| connected_millis(&connection.history));
        if connected.is_some_and(|millis| millis >= STABLE_MILLIS) {
            self.failures = 0;
        }
        if self.failures == 0 {
            self.start = now;
            self.renewal_due = false;
        }
        self.failures += 1;
        self.retry_at = now + RETRY_DELAYS[self.failures.min(RETRY_DELAYS.len()) - 1];
    }

    /// The device is on another network.
    pub fn moved(&mut self) {
        self.renewal_due = self.failures > 0;
    }

    /// How long to wait before the next attempt; `None` until another network.
    pub fn wait(&mut self, now: u64) -> Option<u64> {
        if self.renewal_due && now.saturating_sub(self.start) >= ROUND_MILLIS {
            *self = Self::default();
        }
        if self.failures <= RETRY_DELAYS.len() {
            Some(self.retry_at.saturating_sub(now))
        } else {
            self.renewal_due
                .then(|| (self.start + ROUND_MILLIS).saturating_sub(now))
        }
    }
}

#[cfg(test)]
mod tests;

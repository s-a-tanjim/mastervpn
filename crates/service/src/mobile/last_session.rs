//! What the app of iOS shows of a session whose controller is gone: the tunnel
//! extension ends with its session, and the reason of a failure with it.
use super::controller::idle_with;
use mastervpn_core::connection::model::{
    ConnectionPhase, ConnectionSnapshot, FailureCode, ProtectionState, SessionIdentity,
};
use mastervpn_ipc::ControllerStatus;
use std::sync::{Mutex, MutexGuard, PoisonError};
use uuid::Uuid;

/// The last session a controller told the app of, until the user ends it or
/// connects again.
#[derive(Default)]
pub struct LastSession(Mutex<Option<ConnectionSnapshot>>);

impl LastSession {
    pub const fn none() -> Self {
        Self(Mutex::new(None))
    }

    /// A controller answered with this connection.
    pub fn answered(&self, connection: &ConnectionSnapshot) {
        let shown =
            connection.session.is_some() && connection.phase != ConnectionPhase::Disconnecting;
        *self.lock() = shown.then(|| connection.clone());
    }

    /// The user connects or disconnects.
    pub fn forget(&self) {
        *self.lock() = None;
    }

    /// The status now that no controller runs. `reason` is the name of the
    /// [`FailureCode`] the extension last ended with, if iOS tells one: it can
    /// be an earlier session's, so without a known session it says nothing.
    pub fn status(&self, reason: Option<&str>) -> ControllerStatus {
        let mut last = self.lock();
        let Some(session) = last.as_ref() else {
            return idle_with(ConnectionSnapshot::default());
        };
        let over =
            session.phase == ConnectionPhase::Failed && session.protection == ProtectionState::Off;
        if over {
            return idle_with(ended(session.clone(), session.failure));
        }
        let Some(failure) = reason.and_then(failure) else {
            return idle_with(ConnectionSnapshot::default());
        };
        let failed = ended(session.clone(), Some(failure));
        *last = Some(failed.clone());
        idle_with(failed)
    }

    /// The status after a start that failed before the app could ask for one.
    /// `None` if `reason` is no [`FailureCode`].
    pub fn failed_start(
        &self,
        profile_id: String,
        profile_revision: u32,
        reason: &str,
    ) -> Option<ControllerStatus> {
        let attempt = ConnectionSnapshot {
            // The controller's own is not known, and nothing is left to end.
            session: Some(SessionIdentity {
                id: Uuid::new_v4().to_string(),
                profile_id,
                profile_revision,
            }),
            ..Default::default()
        };
        let failed = ended(attempt, Some(failure(reason)?));
        *self.lock() = Some(failed.clone());
        Some(idle_with(failed))
    }

    fn lock(&self) -> MutexGuard<'_, Option<ConnectionSnapshot>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A failed session of which nothing is in force: iOS takes an extension's
/// settings with it.
fn ended(session: ConnectionSnapshot, failure: Option<FailureCode>) -> ConnectionSnapshot {
    ConnectionSnapshot {
        phase: ConnectionPhase::Failed,
        protection: ProtectionState::Off,
        cleanup_required: false,
        failure,
        ..session
    }
}

fn failure(name: &str) -> Option<FailureCode> {
    serde_json::from_value(name.into()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(phase: ConnectionPhase, protection: ProtectionState) -> ConnectionSnapshot {
        ConnectionSnapshot {
            session: Some(SessionIdentity {
                id: "session".into(),
                profile_id: "profile".into(),
                profile_revision: 3,
            }),
            phase,
            protection,
            ..Default::default()
        }
    }

    fn assert_idle(status: &ControllerStatus) {
        assert_eq!(status.connection, ConnectionSnapshot::default());
    }

    #[test]
    fn a_failure_outlives_the_extension_until_the_user_acts() {
        let last = LastSession::default();
        last.answered(&session(
            ConnectionPhase::Connected,
            ProtectionState::Enforcing,
        ));
        // Before iOS has the reason, and where it tells none.
        assert_idle(&last.status(None));
        assert_idle(&last.status(Some("no such code")));
        for reason in [Some("peerUnreachable"), None] {
            let connection = last.status(reason).connection;
            assert_eq!(connection.phase, ConnectionPhase::Failed);
            assert_eq!(connection.protection, ProtectionState::Off);
            assert_eq!(connection.failure, Some(FailureCode::PeerUnreachable));
            assert_eq!(connection.session.unwrap().id, "session");
        }
        last.forget();
        assert_idle(&last.status(Some("peerUnreachable")));
    }

    #[test]
    fn a_failure_the_app_read_itself_needs_no_reason_from_ios() {
        let last = LastSession::default();
        let mut failed = session(ConnectionPhase::Failed, ProtectionState::Off);
        failed.failure = Some(FailureCode::EndpointResolutionFailed);
        failed.cleanup_required = true;
        last.answered(&failed);
        let connection = last.status(None).connection;
        assert_eq!(
            connection.failure,
            Some(FailureCode::EndpointResolutionFailed)
        );
        assert!(!connection.cleanup_required);
    }

    #[test]
    fn a_session_that_the_user_ended_leaves_nothing_to_show() {
        for after in [
            session(ConnectionPhase::Disconnecting, ProtectionState::Degraded),
            ConnectionSnapshot::default(),
        ] {
            let last = LastSession::default();
            last.answered(&session(
                ConnectionPhase::Connected,
                ProtectionState::Enforcing,
            ));
            last.answered(&after);
            assert_idle(&last.status(Some("peerUnreachable")));
        }
    }

    #[test]
    fn a_start_that_failed_unseen_is_shown_as_the_failure_it_was() {
        let last = LastSession::default();
        // An `ErrorCode`: the controller refused the request.
        assert!(last.failed_start("profile".into(), 3, "busy").is_none());
        let status = last
            .failed_start("profile".into(), 3, "protectionLost")
            .unwrap();
        for connection in [status.connection, last.status(None).connection] {
            assert_eq!(connection.phase, ConnectionPhase::Failed);
            assert_eq!(connection.failure, Some(FailureCode::ProtectionLost));
            assert_eq!(connection.session.unwrap().profile_id, "profile");
        }
    }
}

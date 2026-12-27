//! Which interface is that of the controller's own session. Only the
//! controller's Status says so: any user can dial a connection with the name
//! and GUID of ours, and RAS does not list the service's to other users.
use mastervpn_core::connection::model::{ConnectionPhase, ConnectionSnapshot};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum OwnSession {
    /// There is none, or the controller does not answer.
    Absent,
    /// Its interface may exist, but is not named: it is coming up or going
    /// away, or an earlier run of the service left it.
    Unnamed,
    Connected {
        id: String,
        /// The transition that connected it: a later one may have another
        /// interface with the same LUID.
        since: Option<String>,
        luid: u64,
    },
}

impl OwnSession {
    pub(super) fn of(connection: &ConnectionSnapshot) -> Self {
        let Some(session) = &connection.session else {
            return Self::Absent;
        };
        let luid = connection
            .interface_luid
            .as_ref()
            .and_then(|luid| luid.parse().ok());
        match (connection.phase, luid) {
            (ConnectionPhase::Connected, Some(luid)) => Self::Connected {
                id: session.id.clone(),
                since: connection
                    .history
                    .events
                    .last()
                    .map(|event| event.sequence.clone()),
                luid,
            },
            _ => Self::Unnamed,
        }
    }
}

/// Reads the links with `read`, which leaves out the interface it is given,
/// and says whether all of the session's own are left out. A LUID is one
/// interface's only while that exists, so the session must be connected over
/// it before and after.
pub(super) fn links_beside<T>(
    session: impl Fn() -> OwnSession,
    read: impl Fn(Option<u64>) -> T,
) -> (T, bool) {
    match session() {
        OwnSession::Absent => (read(None), true),
        OwnSession::Unnamed => (read(None), false),
        named @ OwnSession::Connected { luid, .. } => {
            let links = read(Some(luid));
            if session() == named {
                (links, true)
            } else {
                (read(None), false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::connection::model::{
        ConnectionHistory, ConnectionTransition, ProtectionState, SessionIdentity,
    };
    use std::cell::RefCell;

    const OURS: u64 = 7;
    const THEIRS: u64 = 8;

    fn connection(phase: ConnectionPhase, since: &str, luid: Option<&str>) -> ConnectionSnapshot {
        ConnectionSnapshot {
            session: Some(SessionIdentity {
                id: "11111111-1111-4111-8111-111111111111".into(),
                profile_id: "22222222-2222-4222-8222-222222222222".into(),
                profile_revision: 1,
            }),
            phase,
            interface_luid: luid.map(str::to_owned),
            history: ConnectionHistory {
                truncated: false,
                events: vec![ConnectionTransition {
                    sequence: since.into(),
                    elapsed_millis: "0".into(),
                    unix_millis: None,
                    phase,
                    protection: ProtectionState::Enforcing,
                    cleanup_required: true,
                    retry_count: 0,
                    failure: None,
                }],
            },
            ..Default::default()
        }
    }

    fn connected(since: &str) -> OwnSession {
        OwnSession::of(&connection(ConnectionPhase::Connected, since, Some("7")))
    }

    /// What is left of `links` when Status answers with `sessions` in turn.
    fn left(links: &[u64], sessions: &[OwnSession]) -> (Vec<u64>, bool) {
        let answers = RefCell::new(sessions.iter().cloned());
        links_beside(
            || answers.borrow_mut().next().expect("asked too often"),
            |own| {
                let links = links.iter().copied();
                links.filter(|link| Some(*link) != own).collect()
            },
        )
    }

    #[test]
    fn only_the_interface_status_names_is_the_sessions() {
        let same = [connected("4"), connected("4")];
        assert_eq!(left(&[1, OURS], &same), (vec![1], true));
        // Whatever its name and GUID, another interface has another LUID.
        assert_eq!(left(&[1, OURS, THEIRS], &same), (vec![1, THEIRS], true));
        assert_eq!(left(&[1, THEIRS], &same), (vec![1, THEIRS], true));
    }

    #[test]
    fn without_a_session_no_interface_is_ours() {
        assert_eq!(
            OwnSession::of(&ConnectionSnapshot::default()),
            OwnSession::Absent
        );
        assert_eq!(
            left(&[1, OURS], &[OwnSession::Absent]),
            (vec![1, OURS], true)
        );
    }

    #[test]
    fn a_session_names_its_interface_only_while_connected() {
        use ConnectionPhase::*;
        for phase in [
            Preparing,
            Authenticating,
            AwaitingAuthentication,
            Reconnecting,
            Disconnecting,
            Failed,
        ] {
            let session = OwnSession::of(&connection(phase, "4", Some("7")));
            assert_eq!(session, OwnSession::Unnamed, "{phase:?}");
            assert_eq!(left(&[1, OURS], &[session]), (vec![1, OURS], false));
        }
        for luid in [None, Some(""), Some("-7"), Some("mvpn")] {
            let session = OwnSession::of(&connection(Connected, "4", luid));
            assert_eq!(session, OwnSession::Unnamed, "{luid:?}");
        }
    }

    #[test]
    fn an_interface_is_not_taken_for_ours_when_the_session_changed_meanwhile() {
        // Ours went away, and the LUID may be that of a user's connection.
        for after in [OwnSession::Absent, OwnSession::Unnamed, connected("6")] {
            assert_eq!(
                left(&[1, OURS], &[connected("4"), after]),
                (vec![1, OURS], false)
            );
        }
    }
}

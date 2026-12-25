//! How long the tunnel extension of iOS runs: as long as its session.
//!
//! The controller releases the system's settings also between two attempts, if
//! the first ended before there was a tunnel. So a release does not end the
//! extension; what the session is afterwards does.
use mastervpn_core::connection::model::{ConnectionPhase, ConnectionSnapshot, ProtectionState};
use mastervpn_ipc::{Command, ErrorCode, Reply};
use std::{sync::Arc, time::Duration};
use tokio::{sync::Notify, time::Instant};

const POLL: Duration = Duration::from_millis(50);
/// How long the app can read why a session failed. With the extension the
/// reason is gone, and until then iOS shows a VPN that protects nothing.
const FAILURE_SHOWN: Duration = Duration::from_secs(30);

/// What the controller answers to a command.
pub(crate) trait Answer: Future<Output = Result<Reply, ErrorCode>> + Send {}
impl<F: Future<Output = Result<Reply, ErrorCode>> + Send> Answer for F {}

#[derive(Debug, PartialEq, Eq)]
enum Standing {
    /// Connected or trying to be, or blocking.
    GoesOn,
    Ending,
    /// It failed and nothing of it is in force.
    Failed,
    Over,
}

fn standing(connection: &ConnectionSnapshot) -> Standing {
    match connection.phase {
        ConnectionPhase::Disconnected => Standing::Over,
        ConnectionPhase::Disconnecting => Standing::Ending,
        ConnectionPhase::Failed
            if connection.protection == ProtectionState::Off && !connection.cleanup_required =>
        {
            Standing::Failed
        }
        _ => Standing::GoesOn,
    }
}

async fn connection<A: Answer>(ask: &impl Fn(Command) -> A) -> Option<ConnectionSnapshot> {
    let status = ask(Command::Status {}).await.ok()?.into_status()?;
    Some(status.connection)
}

/// Calls `end` each time a session is over. `released` is notified whenever
/// the controller released the system's settings.
pub(crate) async fn end_when_over<A: Answer>(
    ask: impl Fn(Command) -> A,
    released: Arc<Notify>,
    end: impl Fn(),
) {
    loop {
        released.notified().await;
        let since = Instant::now();
        while let Some(connection) = connection(&ask).await {
            match standing(&connection) {
                Standing::GoesOn => break,
                Standing::Failed if since.elapsed() < FAILURE_SHOWN => {}
                Standing::Ending => {}
                Standing::Failed | Standing::Over => {
                    end();
                    break;
                }
            }
            tokio::time::sleep(POLL).await;
        }
    }
}

/// Disconnects the session, whatever it is doing, and returns once there is
/// none. The caller sets the limit.
pub(crate) async fn disconnect<A: Answer>(ask: impl Fn(Command) -> A) {
    while let Some(connection) = connection(&ask).await {
        let Some(session) = connection.session else {
            return;
        };
        if connection.phase != ConnectionPhase::Disconnecting {
            let session_id = session.id;
            // Refused when it just ended.
            let _ = ask(Command::Disconnect { session_id }).await;
        }
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::connection::model::SessionIdentity;
    use mastervpn_ipc::ControllerStatus;
    use std::sync::{
        Mutex,
        atomic::{AtomicU32, Ordering},
    };

    fn snapshot(phase: ConnectionPhase, protection: ProtectionState) -> ConnectionSnapshot {
        ConnectionSnapshot {
            phase,
            protection,
            ..Default::default()
        }
    }

    fn status(connection: ConnectionSnapshot) -> Reply {
        Reply::Status(Box::new(ControllerStatus {
            version: "test".into(),
            tunnel_available: true,
            supported_protocols: Vec::new(),
            unavailable_protocols: Vec::new(),
            supported_features: Vec::new(),
            checks: Vec::new(),
            connection,
            lockdown: None,
            app_rules: None,
            network_changes: 0,
        }))
    }

    /// How often the extension ended within `time` of a release, for a session
    /// that is in each phase for one question and stays in the last.
    async fn ends(phases: &[(ConnectionPhase, ProtectionState)], time: Duration) -> u32 {
        let left = Mutex::new(phases.iter().copied().peekable());
        let ask = |command| {
            assert!(matches!(command, Command::Status {}));
            let mut left = left.lock().unwrap();
            let (phase, protection) = *left.peek().unwrap();
            if left.len() > 1 {
                left.next();
            }
            std::future::ready(Ok(status(snapshot(phase, protection))))
        };
        let released = Arc::new(Notify::new());
        released.notify_one();
        let ended = AtomicU32::new(0);
        let watch = end_when_over(ask, released, || {
            ended.fetch_add(1, Ordering::Relaxed);
        });
        assert!(tokio::time::timeout(time, watch).await.is_err());
        ended.into_inner()
    }

    #[tokio::test(start_paused = true)]
    async fn the_extension_ends_with_its_session_and_not_between_attempts() {
        use ConnectionPhase::*;
        use ProtectionState::*;
        let soon = Duration::from_secs(5);
        assert_eq!(
            ends(&[(Disconnecting, Degraded), (Disconnected, Off)], soon).await,
            1
        );
        assert_eq!(ends(&[(Reconnecting, Off)], soon).await, 0);
        assert_eq!(ends(&[(Failed, Blocking)], soon * 60).await, 0);
        assert_eq!(ends(&[(Failed, Degraded)], soon * 60).await, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_can_be_read_before_the_extension_ends() {
        use ConnectionPhase::*;
        use ProtectionState::Off;
        let failed = [(Disconnecting, Off), (Failed, Off)];
        assert_eq!(ends(&failed, FAILURE_SHOWN - POLL).await, 0);
        assert_eq!(ends(&failed, FAILURE_SHOWN * 2).await, 1);
        // The user connected again in that time.
        assert_eq!(
            ends(&[(Failed, Off), (Preparing, Off)], FAILURE_SHOWN * 2).await,
            0
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_disconnects_once_and_waits_for_the_end() {
        let phase = Mutex::new(ConnectionPhase::Preparing);
        let disconnects = AtomicU32::new(0);
        disconnect(|command| {
            let mut phase = phase.lock().unwrap();
            if let Command::Disconnect { session_id } = command {
                assert_eq!(session_id, "session");
                disconnects.fetch_add(1, Ordering::Relaxed);
                *phase = ConnectionPhase::Disconnecting;
                return std::future::ready(Err(ErrorCode::Busy));
            }
            let now = *phase;
            if now == ConnectionPhase::Disconnecting {
                *phase = ConnectionPhase::Disconnected;
            }
            let session = (now != ConnectionPhase::Disconnected).then(|| SessionIdentity {
                id: "session".into(),
                profile_id: "profile".into(),
                profile_revision: 1,
            });
            std::future::ready(Ok(status(ConnectionSnapshot {
                session,
                ..snapshot(now, ProtectionState::Off)
            })))
        })
        .await;
        assert_eq!(disconnects.into_inner(), 1);
    }
}

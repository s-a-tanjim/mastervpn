//! Keeps the chosen profile connected for as long as the system holds the VPN
//! service, by the rules of a desktop's window (`auto-connect.ts`).
use super::{
    NotConnected, change_sign_ins, connect, hold, needs_answer, observe, prepare, with_profiles,
};
use crate::{SharedState, network::ControllerClient};
use mastervpn_core::{
    auto_connect::{Hold, Round, SignIns, is_guarded},
    connection::model::{ConnectionPhase, ConnectionSnapshot, ProtectionState},
};
use mastervpn_ipc::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

/// How often a session is looked at that nothing was heard of.
const LOOK: Duration = Duration::from_secs(30);
/// How long nothing is looked at when only a change can help.
const REST: Duration = Duration::from_secs(600);

/// What the VPN's notification says. The numbers are `Notice`'s in Kotlin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub(crate) enum Notice {
    Connecting = 0,
    Connected = 1,
    NotConnected = 2,
}

impl Notice {
    /// Of a session; `None` without one.
    pub(crate) fn of(connection: &ConnectionSnapshot) -> Option<Self> {
        connection.session.as_ref()?;
        Some(match connection.phase {
            ConnectionPhase::Connected => Self::Connected,
            ConnectionPhase::Failed => Self::NotConnected,
            _ => Self::Connecting,
        })
    }
}

/// How it ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// Nothing connects before the user acts.
    NeedsUser,
    /// The user ended the session or started another, or the system let go.
    Over,
}

/// The phone around the session.
pub(crate) trait Phone: Sync {
    /// The system still wants a VPN of this start.
    fn is_held(&self) -> bool;
    fn is_online(&self) -> bool;
    /// "Block connections without VPN" is on.
    fn is_blocking(&self) -> bool;
    /// Counts the changes of the network.
    fn network_changes(&self) -> u32;
    /// The user disconnected this session.
    fn user_disconnected(&self, session_id: &str) -> bool;
    fn show(&self, notice: Notice);
    /// Returns once the session, the network or a setting changed. Not lost if
    /// that was before the call.
    fn changed(&self) -> impl Future<Output = ()> + Send;
}

/// The session this start made.
enum Own {
    None,
    Running(String),
    /// It failed and is cleared for the next one.
    Ending(String),
}

pub(crate) async fn run(
    state: &SharedState,
    client: &impl ControllerClient,
    phone: &impl Phone,
) -> End {
    let started = Instant::now();
    let mut round = Round::default();
    let mut own = Own::None;
    let mut network = None;
    let mut seen = None;
    // The last session this start ended for the next one.
    let mut cleared: Option<String> = None;
    while phone.is_held() {
        // The user's Disconnect can meet that end, or come just after it.
        if cleared
            .as_ref()
            .is_some_and(|id| phone.user_disconnected(id))
        {
            if let Own::Running(session_id) = own {
                let _ = client.request(Command::Disconnect { session_id }).await;
            }
            return End::Over;
        }
        let changes = phone.network_changes();
        if network.replace(changes) != Some(changes) {
            round.moved();
            // Also at first: a stop on one network cannot be told from others
            // after a restart. Unstored, it only lasts longer.
            let _ = change_sign_ins(state, SignIns::moved).await;
        }
        let now = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let Ok(status) = client.request(Command::Status {}).await else {
            pause(phone, LOOK).await;
            continue;
        };
        let connection = status.connection;
        let session = connection.session.as_ref().map(|session| &session.id);
        let wait = match (&own, session) {
            (Own::Running(id), Some(current)) if id == current => {
                if let Some(notice) = Notice::of(&connection) {
                    phone.show(notice);
                }
                if seen.replace(connection.phase) != Some(connection.phase) {
                    let noted = match connection.phase {
                        ConnectionPhase::AwaitingAuthentication => {
                            needs_answer(state, &connection).await
                        }
                        _ => observe(state, &connection).await,
                    };
                    if let Err(reason) = noted {
                        // It may be a refusal, which the next attempt has to know.
                        eprintln!("The system's start ends. {reason}");
                        return End::NeedsUser;
                    }
                    if connection.phase == ConnectionPhase::Failed {
                        round.failed(Some(&connection), now);
                    }
                }
                if connection.phase != ConnectionPhase::Failed {
                    LOOK
                } else {
                    let held = hold(state, unix_millis()).await;
                    let refused = matches!(held, Err(_) | Ok(Some(Hold::Refused(_))));
                    if refused && connection.protection == ProtectionState::Off {
                        return End::NeedsUser;
                    }
                    // Until the next attempt can be made the session shows why
                    // it failed, and keeps its traffic blocked.
                    let wait = round.wait(now);
                    let due = held == Ok(None) && phone.is_online() && wait == Some(0);
                    if due
                        && !is_guarded(&connection, phone.is_blocking())
                        && can_connect(state).await
                    {
                        let session_id = id.clone();
                        own = Own::Ending(session_id.clone());
                        cleared = Some(session_id.clone());
                        // Refused when it just ended.
                        let _ = client.request(Command::Disconnect { session_id }).await;
                    }
                    wait.filter(|wait| *wait > 0)
                        .map_or(LOOK, |wait| LOOK.min(Duration::from_millis(wait)))
                }
            }
            (Own::Ending(id), Some(current)) if id == current => LOOK,
            (Own::Ending(_), None) => {
                own = Own::None;
                continue;
            }
            // Another session is the user's, and so is the end of this one.
            (Own::Running(_), _) | (_, Some(_)) => return End::Over,
            (Own::None, None) => match round.wait(now) {
                Some(0) if phone.is_online() => match connect(state, client, unix_millis()).await {
                    Ok(session) => {
                        seen = Some(ConnectionPhase::Preparing);
                        own = Own::Running(session.id);
                        continue;
                    }
                    Err(NotConnected::User(reason)) => {
                        eprintln!("The system's start does not connect. {reason}");
                        return End::NeedsUser;
                    }
                    Err(NotConnected::Held(Hold::Refused(_))) => return End::NeedsUser,
                    Err(NotConnected::Taken) => return End::Over,
                    Err(NotConnected::Held(Hold::RefusedHere(_) | Hold::Attempts)) => {
                        phone.show(Notice::NotConnected);
                        REST
                    }
                    Err(NotConnected::Failed(reason)) => {
                        eprintln!("The system's start did not connect. {reason}");
                        round.failed(None, now);
                        continue;
                    }
                },
                wait => {
                    phone.show(Notice::NotConnected);
                    wait.filter(|wait| *wait > 0)
                        .map_or(REST, Duration::from_millis)
                }
            },
        };
        pause(phone, wait).await;
    }
    End::Over
}

/// Whether another attempt could be made at all. One that only the user can make
/// possible is no reason to give up a block.
async fn can_connect(state: &SharedState) -> bool {
    with_profiles(state, |profiles| prepare(profiles))
        .await
        .is_ok()
}

async fn pause(phone: &impl Phone, limit: Duration) {
    let _ = tokio::time::timeout(limit, phone.changed()).await;
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| u64::try_from(time.as_millis()).ok())
        .unwrap_or(0)
}

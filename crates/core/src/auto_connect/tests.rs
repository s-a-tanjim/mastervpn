use super::*;
use crate::connection::model::ConnectionTransition;

const MINUTE: u64 = 60_000;
const NOW: u64 = 100 * HOUR_MILLIS;

fn session(id: &str, phase: ConnectionPhase, failure: Option<FailureCode>) -> ConnectionSnapshot {
    ConnectionSnapshot {
        session: Some(SessionIdentity {
            id: id.into(),
            profile_id: "office".into(),
            profile_revision: 2,
        }),
        phase,
        failure,
        ..Default::default()
    }
}

fn history(phases: &[(ConnectionPhase, u64)]) -> ConnectionHistory {
    ConnectionHistory {
        truncated: false,
        events: phases
            .iter()
            .map(|(phase, at)| ConnectionTransition {
                sequence: "1".into(),
                elapsed_millis: at.to_string(),
                unix_millis: None,
                phase: *phase,
                protection: ProtectionState::Off,
                cleanup_required: false,
                retry_count: 0,
                failure: None,
            })
            .collect(),
    }
}

fn sign_ins(protocol: Protocol) -> SignIns {
    SignIns::new("office".into(), 2, protocol)
}

fn rejected(id: &str) -> ConnectionSnapshot {
    let failure = Some(FailureCode::AuthenticationRejected);
    session(id, ConnectionPhase::Failed, failure)
}

#[derive(Deserialize)]
struct Scenarios {
    refusals: Vec<Refusals>,
    sessions: Vec<Session>,
    made: Vec<Made>,
    runs: Vec<Run>,
}
#[derive(Deserialize)]
struct Refusals {
    protocol: Protocol,
    failures: Vec<FailureCode>,
    stops: Reach,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Session {
    phases: Vec<(ConnectionPhase, u64)>,
    #[serde(default)]
    truncated: bool,
    protection: ProtectionState,
    #[serde(default)]
    cleanup_required: bool,
    #[serde(default)]
    lockdown: bool,
    guarded: bool,
}
/// What the controller answered to a Connect.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Made {
    phases: Vec<(ConnectionPhase, u64)>,
    #[serde(default)]
    retry_count: u32,
    made: bool,
}
#[derive(Deserialize)]
struct Run {
    name: String,
    protocol: Protocol,
    steps: Vec<Step>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum Step {
    /// A session of the current revision failed.
    #[serde(rename_all = "camelCase")]
    Failed {
        failure: FailureCode,
        /// What it met before.
        earlier: Option<FailureCode>,
        connected_millis: Option<u64>,
        /// Another revision than the current one.
        revision: Option<u32>,
    },
    Connected,
    /// The profile is edited.
    Edit,
    /// The device comes to another network.
    Move,
    /// The app or the phone's process starts again.
    Restart,
    /// As many automatic attempts are made at once.
    Attempts(usize),
    /// The time that passes, or by which the clock is set back.
    Minutes(f64),
    Expect(Outcome),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Outcome {
    Ready,
    /// It waits, or the attempts are used up.
    Held,
    Rejected,
    RejectedHere,
}

#[test]
fn the_rules_agree_with_the_desktops_window() {
    let scenarios: Scenarios = serde_json::from_str(include_str!("scenarios.json")).unwrap();
    for Refusals {
        protocol,
        failures,
        stops,
    } in scenarios.refusals
    {
        let name = format!("{protocol:?} {failures:?}");
        let mut memory = sign_ins(protocol);
        for (index, failure) in failures.into_iter().enumerate() {
            let id = index.to_string();
            memory.observe(&session(&id, ConnectionPhase::Failed, Some(failure)));
            memory.observe(&session(&id, ConnectionPhase::Failed, Some(failure)));
        }
        let reached = match memory.hold(NOW) {
            Some(Hold::Refused(_)) => Reach::Stop,
            Some(Hold::RefusedHere(_)) => Reach::StopHere,
            Some(Hold::Attempts) => panic!("no attempt was made"),
            None => Reach::Retry,
        };
        assert_eq!(reached, stops, "{name}");
    }
    for (index, scenario) in scenarios.sessions.into_iter().enumerate() {
        let mut connection = session("s", ConnectionPhase::Failed, None);
        connection.protection = scenario.protection;
        connection.cleanup_required = scenario.cleanup_required;
        connection.history = history(&scenario.phases);
        connection.history.truncated = scenario.truncated;
        let guarded = is_guarded(&connection, scenario.lockdown);
        assert_eq!(guarded, scenario.guarded, "session {index}");
    }
    for (index, scenario) in scenarios.made.into_iter().enumerate() {
        let phase = scenario.phases.last().map(|(phase, _)| *phase);
        let phase = phase.unwrap_or(ConnectionPhase::Preparing);
        let mut connection = session("s", phase, None);
        connection.retry_count = scenario.retry_count;
        connection.history = history(&scenario.phases);
        let made = made_session(&connection).is_some();
        assert_eq!(made, scenario.made, "answer {index}");
    }
    for run in scenarios.runs {
        follow(run);
    }
}

/// Goes through the steps as a phone's runner does.
fn follow(run: Run) {
    let name = run.name;
    let mut revision = 1;
    let mut now = NOW;
    let mut memory = SignIns::new("office".into(), revision, run.protocol.clone());
    let mut round = Round::default();
    for (index, step) in run.steps.into_iter().enumerate() {
        let id = index.to_string();
        match step {
            Step::Failed {
                failure,
                earlier,
                connected_millis,
                revision: other,
            } => {
                let mut failed = session(&id, ConnectionPhase::Failed, Some(failure));
                failed.session.as_mut().unwrap().profile_revision = other.unwrap_or(revision);
                let before = match connected_millis {
                    Some(_) => ConnectionPhase::Connected,
                    None => ConnectionPhase::Authenticating,
                };
                failed.history = history(&[
                    (before, 0),
                    (ConnectionPhase::Failed, connected_millis.unwrap_or(1)),
                ]);
                failed.history.events[0].failure = earlier;
                memory.observe(&failed);
                memory.observe(&failed);
                round.failed(Some(&failed), now);
            }
            Step::Connected => {
                let mut connected = session(&id, ConnectionPhase::Connected, None);
                connected.session.as_mut().unwrap().profile_revision = revision;
                memory.observe(&connected);
            }
            Step::Edit => {
                revision += 1;
                memory = memory.of("office", revision, run.protocol.clone());
            }
            Step::Move => {
                memory.moved();
                round.moved();
            }
            Step::Restart => {
                let stored = serde_json::to_string(&memory).unwrap();
                memory = serde_json::from_str(&stored).unwrap();
                memory.moved();
                round = Round::default();
            }
            Step::Attempts(attempts) => (0..attempts).for_each(|_| memory.attempt(now)),
            Step::Minutes(minutes) => {
                now = now.saturating_add_signed((minutes * MINUTE as f64).round() as i64);
            }
            Step::Expect(expected) => {
                let outcome = match memory.hold(now) {
                    Some(Hold::Refused(_)) => Outcome::Rejected,
                    Some(Hold::RefusedHere(_)) => Outcome::RejectedHere,
                    None if round.wait(now) == Some(0) => Outcome::Ready,
                    None | Some(Hold::Attempts) => Outcome::Held,
                };
                assert_eq!(outcome, expected, "{name}, step {index}");
            }
        }
    }
}

/// Only a phone's extension uses it: a desktop's window keeps a [`Round`].
#[test]
fn without_a_round_the_waits_follow_from_the_attempts() {
    let mut memory = sign_ins(Protocol::SSTP);
    assert_eq!(memory.wait(NOW), None);
    let mut now = NOW;
    for delay in [RETRY_DELAYS.as_slice(), &[RETRY_DELAYS[2]; 4]].concat() {
        memory.attempt(now);
        assert_eq!(memory.wait(now), Some(delay));
        assert_eq!(memory.wait(now + delay - 1), Some(1));
        now += delay;
        assert_eq!(memory.wait(now), None);
    }

    // After a session that worked the next attempt need not wait.
    memory.attempt(now);
    memory.observe(&session("1", ConnectionPhase::Connected, None));
    assert_eq!(memory.wait(now), None);
    let lost = Some(FailureCode::PeerUnreachable);
    memory.observe(&session("1", ConnectionPhase::Failed, lost));
    assert_eq!(memory.wait(now), Some(RETRY_DELAYS[2]));
    // Nor when the clock was set back, or for what was stored without it.
    assert_eq!(memory.wait(now - HOUR_MILLIS), None);
    let mut stored = serde_json::to_value(&memory).unwrap();
    stored.as_object_mut().unwrap().remove("connected");
    let stored: SignIns = serde_json::from_value(stored).unwrap();
    assert_eq!(stored, memory);
}

#[test]
fn a_refusal_lasts_until_the_user_acts_and_across_a_restart() {
    let mut memory = sign_ins(Protocol::SSTP);
    memory.observe(&rejected("1"));
    memory.moved();
    let stored = serde_json::to_string(&memory).unwrap();
    let memory: SignIns = serde_json::from_str(&stored).unwrap();
    let refused = Some(Hold::Refused(FailureCode::AuthenticationRejected));
    assert_eq!(memory.hold(NOW), refused);

    let same = memory.clone().of("office", 2, Protocol::SSTP);
    assert_eq!(same.hold(NOW), refused);
    let edited = memory.clone().of("office", 3, Protocol::SSTP);
    assert_eq!(edited.hold(NOW), None);
    let other = memory.clone().of("home", 2, Protocol::SSTP);
    assert_eq!(other.hold(NOW), None);

    let mut connected = memory.clone();
    connected.observe(&session("2", ConnectionPhase::Connected, None));
    assert_eq!(connected.hold(NOW), None);
    let mut forgiven = memory;
    forgiven.forgive();
    assert_eq!(forgiven.hold(NOW), None);
}

#[test]
fn a_question_to_the_user_stops_until_the_profile_connects() {
    let mut memory = sign_ins(Protocol::OpenVPN);
    let asked = session("one", ConnectionPhase::AwaitingAuthentication, None);
    // What a desktop also takes in means nothing yet.
    memory.observe(&asked);
    assert_eq!(memory.hold(NOW), None);
    memory.needs_answer(&session("one", ConnectionPhase::Authenticating, None));
    assert_eq!(memory.hold(NOW), None);
    let mut other = asked.clone();
    other.session.as_mut().unwrap().profile_id = "another".into();
    memory.needs_answer(&other);
    assert_eq!(memory.hold(NOW), None);

    memory.needs_answer(&asked);
    let stopped = Some(Hold::Refused(FailureCode::AuthenticationExpired));
    assert_eq!(memory.hold(NOW), stopped);
    memory.moved();
    assert_eq!(memory.hold(NOW), stopped);
    memory.observe(&session("one", ConnectionPhase::Connected, None));
    assert_eq!(memory.hold(NOW), None);
}

#[test]
fn a_refusal_hidden_by_a_later_failure_counts() {
    let lost = Some(FailureCode::ProtectionLost);
    let mut connection = session("1", ConnectionPhase::Failed, lost);
    connection.history = history(&[
        (ConnectionPhase::Authenticating, 0),
        (ConnectionPhase::Failed, 1),
    ]);
    connection.history.events[0].failure = Some(FailureCode::AuthenticationRejected);
    let refused = Some(FailureCode::AuthenticationRejected);
    assert_eq!(refusal(&connection), refused);
    // An earlier session's is not this one's.
    connection.history.events[0].phase = ConnectionPhase::Disconnected;
    assert_eq!(refusal(&connection), None);
}

#[test]
fn a_session_of_another_profile_or_revision_proves_nothing() {
    let mut memory = sign_ins(Protocol::SSTP);
    let mut other = rejected("1");
    other.session.as_mut().unwrap().profile_id = "home".into();
    memory.observe(&other);
    let mut older = rejected("2");
    older.session.as_mut().unwrap().profile_revision = 1;
    memory.observe(&older);
    memory.observe(&ConnectionSnapshot::default());
    assert_eq!(memory, sign_ins(Protocol::SSTP));
}

#[test]
fn what_a_network_refused_may_work_on_another() {
    let mut memory = sign_ins(Protocol::SSTP);
    let failure = FailureCode::CertificateRejected;
    memory.observe(&session("1", ConnectionPhase::Failed, Some(failure)));
    assert_eq!(memory.hold(NOW), Some(Hold::RefusedHere(failure)));
    memory.moved();
    assert_eq!(memory.hold(NOW), None);
}

#[test]
fn attempts_are_bounded_by_the_hour_also_when_the_clock_goes_back() {
    let mut memory = sign_ins(Protocol::WireGuard);
    for _ in 0..HOURLY_ATTEMPTS {
        assert_eq!(memory.hold(NOW), None);
        memory.attempt(NOW);
    }
    assert_eq!(memory.hold(NOW), Some(Hold::Attempts));
    // An edit does not renew them.
    let edited = memory.clone().of("office", 3, Protocol::WireGuard);
    assert_eq!(edited.hold(NOW), Some(Hold::Attempts));
    assert_eq!(memory.hold(NOW - HOUR_MILLIS), Some(Hold::Attempts));
    assert_eq!(memory.hold(NOW + HOUR_MILLIS), None);
}

#[test]
fn a_round_waits_longer_each_time_and_then_for_another_network() {
    let mut round = Round::default();
    assert_eq!(round.wait(NOW), Some(0));
    for delay in RETRY_DELAYS {
        round.failed(None, NOW);
        assert_eq!(round.wait(NOW), Some(delay));
        assert_eq!(round.wait(NOW + delay), Some(0));
    }
    round.failed(None, NOW);
    assert_eq!(round.wait(NOW + 24 * HOUR_MILLIS), None);
    // Another network renews the round, but not at once.
    round.moved();
    assert_eq!(round.wait(NOW + MINUTE), Some(ROUND_MILLIS - MINUTE));
    assert_eq!(round.wait(NOW + ROUND_MILLIS), Some(0));
    round.failed(None, NOW);
    assert_eq!(round.wait(NOW), Some(RETRY_DELAYS[0]));
}

#[test]
fn a_session_that_lasted_starts_the_round_over() {
    let ended = |lasted| {
        let mut connection = session("1", ConnectionPhase::Failed, None);
        connection.history = history(&[
            (ConnectionPhase::Connected, 0),
            (ConnectionPhase::Failed, lasted),
        ]);
        connection
    };
    for (lasted, delay) in [
        (STABLE_MILLIS, RETRY_DELAYS[0]),
        (STABLE_MILLIS - 1, RETRY_DELAYS[2]),
    ] {
        let mut round = Round::default();
        round.failed(None, NOW);
        round.failed(None, NOW);
        round.failed(Some(&ended(lasted)), NOW);
        assert_eq!(round.wait(NOW), Some(delay));
    }
}

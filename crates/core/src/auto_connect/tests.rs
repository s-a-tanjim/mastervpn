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
}
#[derive(Deserialize)]
struct Refusals {
    protocol: Protocol,
    failures: Vec<FailureCode>,
    stops: Reach,
}
#[derive(Deserialize)]
struct Session {
    phases: Vec<(ConnectionPhase, u64)>,
    protection: ProtectionState,
    guarded: bool,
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
        connection.history = history(&scenario.phases);
        let guarded = is_guarded(&connection, false);
        assert_eq!(guarded, scenario.guarded, "session {index}");
        assert!(!is_guarded(&connection, true));
    }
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

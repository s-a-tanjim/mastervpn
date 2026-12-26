use super::super::{
    Change, LinkDns,
    tests::{empty, plan, set},
};
use super::*;
use std::sync::{Arc, Mutex, MutexGuard};

/// A computer whose resolver comes and goes, with the tunnel's link, 42.
#[derive(Clone)]
pub(in crate::wireguard) struct Machine(Arc<Mutex<State>>);

type Happening = fn(&Machine);

struct State {
    /// Which of the resolvers started so far runs, if one does.
    running: Option<u32>,
    started: u32,
    user: u32,
    answers: bool,
    link: Option<LinkDns>,
    changes: usize,
    /// Happens while the resolver makes the next change.
    during_change: Option<Happening>,
}

pub(in crate::wireguard) struct Instance {
    machine: Machine,
    number: u32,
    user: u32,
}

impl Machine {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(State {
            running: Some(0),
            started: 0,
            user: 989,
            answers: true,
            link: Some(empty()),
            changes: 0,
            during_change: None,
        })))
    }
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }
    /// The new resolver finds no settings.
    pub fn restart(&self) {
        self.restart_keeping();
        self.lose_settings();
    }
    /// The new resolver reads the settings from its state files.
    pub fn restart_keeping(&self) {
        let mut state = self.state();
        state.started += 1;
        state.running = Some(state.started);
    }
    fn lose_settings(&self) {
        if let Some(link) = &mut self.state().link {
            *link = empty();
        }
    }
    pub fn stop(&self) {
        self.state().running = None;
    }
    /// It runs and never answers.
    pub fn hang(&self) {
        self.state().answers = false;
    }
    /// Other software points the tunnel's link at a resolver of its own.
    pub fn take_over(&self) {
        self.state().link.as_mut().unwrap().servers = vec!["192.0.2.53".parse().unwrap()];
    }
    pub fn link_deleted(&self) {
        self.state().link = None;
    }
    /// The next connection's.
    pub fn link_added(&self) {
        self.state().link = Some(empty());
    }
    pub fn servers(&self) -> Vec<IpAddr> {
        self.state()
            .link
            .as_ref()
            .map_or(vec![], |link| link.servers.clone())
    }
}

impl Source for Machine {
    type Found = Instance;
    async fn find(&self) -> Result<Option<Instance>, EngineError> {
        let state = self.state();
        if !state.answers {
            return Err(EngineError::DnsUnavailable);
        }
        Ok(state.running.map(|number| Instance {
            machine: self.clone(),
            number,
            user: state.user,
        }))
    }
}

impl Instance {
    fn reachable(&self) -> Result<MutexGuard<'_, State>, EngineError> {
        let state = self.machine.state();
        if state.answers && state.running == Some(self.number) {
            Ok(state)
        } else {
            Err(EngineError::DnsUnavailable)
        }
    }
}

impl Running for Instance {
    async fn is_current(&self) -> bool {
        self.machine.state().running == Some(self.number)
    }
    fn user(&self) -> u32 {
        self.user
    }
}

impl Resolver for Instance {
    async fn context(&self, _: u32, _: &[u32]) -> Result<Vec<(String, bool)>, EngineError> {
        self.reachable().map(|_| vec![])
    }
    async fn read(&self, _: u32) -> Result<Option<LinkDns>, EngineError> {
        Ok(self.reachable()?.link.clone())
    }
    async fn change(&self, _: u32, change: Change) -> Result<(), EngineError> {
        let during = self.reachable()?.during_change.take();
        if let Some(during) = during {
            during(&self.machine);
            return Err(EngineError::DnsUncertain);
        }
        let mut state = self.reachable()?;
        state.changes += 1;
        set(state.link.as_mut().ok_or(EngineError::DnsConflict)?, change);
        Ok(())
    }
}

struct Session {
    machine: Machine,
    resolver: CurrentResolver<Machine>,
    cancelled: watch::Receiver<bool>,
    _cancel: watch::Sender<bool>,
}

impl Session {
    async fn connected() -> Self {
        let machine = Machine::new();
        let (_cancel, cancelled) = watch::channel(false);
        let mut session = Self {
            resolver: CurrentResolver::new(machine.clone()),
            machine,
            cancelled,
            _cancel,
        };
        assert_eq!(session.resolver.user().await, Ok(989));
        session.apply().await.unwrap();
        session.verify().await.unwrap();
        session.resolver.settled();
        session
    }
    async fn apply(&mut self) -> Result<(), EngineError> {
        self.resolver
            .apply(42, &[], &plan(), &LinkDomains::default(), &self.cancelled)
            .await
    }
    async fn verify(&mut self) -> Result<(), EngineError> {
        self.resolver
            .verify(42, &[], &plan(), &LinkDomains::default(), &self.cancelled)
            .await
    }
    /// Whether the resolver confirmed each step.
    async fn cleanup(&mut self) -> Result<(), EngineError> {
        self.resolver.remove(42, Removal::Settings(&plan())).await?;
        self.machine.link_deleted();
        self.resolver.remove(42, Removal::Link).await
    }
    fn settled(&self) -> bool {
        self.machine.servers() == plan().servers()
    }
}

#[tokio::test(start_paused = true)]
async fn a_restarted_resolver_gets_the_settings_it_lost_and_only_those() {
    let mut session = Session::connected().await;
    let changes = session.machine.state().changes;
    session.machine.restart_keeping();
    session.verify().await.unwrap();
    assert_eq!(session.machine.state().changes, changes);
    session.machine.restart();
    session.verify().await.unwrap();
    assert!(session.settled());
    // Some kept, some lost.
    session.machine.restart_keeping();
    let link = |state: &mut State| state.link.as_mut().unwrap().domains.clear();
    link(&mut session.machine.state());
    session.verify().await.unwrap();
    assert!(session.settled());
    session.cleanup().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn settings_that_change_without_a_restart_still_fail_at_once() {
    let mut session = Session::connected().await;
    session.machine.lose_settings();
    assert_eq!(session.verify().await, Err(EngineError::DnsVerification));
    // Someone else's, found after a restart, are neither accepted nor changed.
    let mut session = Session::connected().await;
    session.machine.restart();
    let foreign: IpAddr = "192.0.2.53".parse().unwrap();
    session.machine.state().link.as_mut().unwrap().servers = vec![foreign];
    assert_eq!(session.verify().await, Err(EngineError::DnsConflict));
    assert_eq!(session.machine.servers(), [foreign]);
}

#[tokio::test(start_paused = true)]
async fn a_resolver_that_does_not_answer_gets_the_same_time_as_one_that_is_gone() {
    let mut session = Session::connected().await;
    session.machine.hang();
    session.verify().await.unwrap();
    tokio::time::advance(RESTART_GRACE - Duration::from_secs(1)).await;
    session.verify().await.unwrap();
    // Slow, not gone: its settings are read again, not written.
    let changes = session.machine.state().changes;
    session.machine.state().answers = true;
    session.verify().await.unwrap();
    assert_eq!(session.machine.state().changes, changes);
    // The next wait starts anew, and what it finds then counts.
    session.machine.hang();
    session.verify().await.unwrap();
    session.machine.take_over();
    session.machine.state().answers = true;
    assert_eq!(session.verify().await, Err(EngineError::DnsVerification));
    session.machine.hang();
    tokio::time::advance(RESTART_GRACE).await;
    assert_eq!(session.verify().await, Err(EngineError::DnsUnavailable));
}

#[tokio::test(start_paused = true)]
async fn a_session_waits_for_its_resolver_and_no_longer_than_the_bound() {
    let mut session = Session::connected().await;
    session.machine.stop();
    session.verify().await.unwrap();
    tokio::time::advance(RESTART_GRACE - Duration::from_secs(1)).await;
    session.verify().await.unwrap();
    session.machine.restart();
    // It goes again while it gets the settings.
    session.machine.state().during_change = Some(Machine::restart);
    session.verify().await.unwrap();
    session.verify().await.unwrap();
    assert!(session.settled());
    // The next wait starts anew.
    session.machine.stop();
    session.verify().await.unwrap();
    tokio::time::advance(RESTART_GRACE).await;
    assert_eq!(session.verify().await, Err(EngineError::DnsUnavailable));
    session.cleanup().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_connection_being_set_up_does_not_wait() {
    let mut session = Session::connected().await;
    session.cleanup().await.unwrap();
    session.machine.link_added();
    session.machine.stop();
    assert_eq!(session.apply().await, Err(EngineError::DnsUnavailable));
    assert_eq!(session.verify().await, Err(EngineError::DnsUnavailable));
    // Nor after its settings were made: until it is connected, a check passes
    // only when they are read back.
    for goes in [Machine::stop, Machine::hang] {
        let mut session = Session::connected().await;
        session.cleanup().await.unwrap();
        session.machine.link_added();
        session.apply().await.unwrap();
        session.verify().await.unwrap();
        goes(&session.machine);
        assert_eq!(session.verify().await, Err(EngineError::DnsUnavailable));
        // From the one that replaced it too, which gets them again.
        session.machine.state().answers = true;
        session.machine.restart();
        session.verify().await.unwrap();
        assert!(session.settled());
    }
}

#[tokio::test(start_paused = true)]
async fn a_resolver_of_another_user_ends_the_session_and_cleanup_still_works() {
    let mut session = Session::connected().await;
    session.machine.state().user = 990;
    session.machine.restart();
    let stale = Err(EngineError::FirewallVerification);
    assert_eq!(session.verify().await, stale);
    // Nor does a guarded retry use it with the old guard.
    assert_eq!(session.apply().await, stale);
    session.cleanup().await.unwrap();
    // The next connection's guard names the new user.
    session.machine.link_added();
    assert_eq!(session.resolver.user().await, Ok(990));
    session.apply().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cleanup_completes_whatever_became_of_the_resolver() {
    let happenings: [(&str, Happening); 3] = [
        ("settings lost", Machine::restart),
        ("settings kept", Machine::restart_keeping),
        ("stopped, or no bus", Machine::stop),
    ];
    for (name, happens) in happenings {
        let mut session = Session::connected().await;
        happens(&session.machine);
        assert_eq!(session.cleanup().await, Ok(()), "before: {name}");

        let mut session = Session::connected().await;
        session.machine.state().during_change = Some(happens);
        let plan = plan();
        let reverted = session.resolver.remove(42, Removal::Settings(&plan)).await;
        assert_eq!(reverted, Ok(()), "{name}");
        if session.machine.state().running.is_some() {
            assert!(session.machine.servers().is_empty(), "reverted: {name}");
        }
        // Back, or replaced once more, before it is asked about the link.
        session.machine.restart_keeping();
        session.machine.link_deleted();
        let removed = session.resolver.remove(42, Removal::Link).await;
        assert_eq!(removed, Ok(()), "after: {name}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_resolver_that_runs_is_asked_for_a_bounded_time() {
    let mut session = Session::connected().await;
    let plan = plan();
    session.machine.state().during_change = Some(|_| {});
    let reverted = session.resolver.remove(42, Removal::Settings(&plan)).await;
    assert_eq!(reverted, Err(EngineError::DnsUncertain));
    // It still lists the link.
    let started = Instant::now();
    assert!(session.resolver.remove(42, Removal::Link).await.is_err());
    assert!(started.elapsed() <= DEADLINE);
    // It answers nothing, not even who it is.
    session.machine.hang();
    session.resolver.found = None;
    let started = Instant::now();
    session.resolver.clear(42, &plan).await;
    session.resolver.removed(42).await;
    assert!(started.elapsed() <= 2 * DEADLINE);
    // What other software set is left as it is.
    let mut session = Session::connected().await;
    session.machine.take_over();
    let theirs = session.machine.servers();
    session.resolver.clear(42, &plan).await;
    assert_eq!(session.machine.servers(), theirs);
}

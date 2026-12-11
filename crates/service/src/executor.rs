//! One owner, pinned configuration, and one awaited platform operation at a time.
use mastervpn_core::connection::{
    Action, Attempt, ChallengeOffer, ConnectionManager, ControlError, CounterSample, Effect, Event,
    ProfileRef, RetryPolicy, Time,
    model::{ConnectionPhase, ConnectionSnapshot, FailureCode, ProtectionMode, ProtectionState},
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

pub(crate) trait Platform {
    type Configuration;
    fn routing(
        _: &Self::Configuration,
    ) -> Option<mastervpn_core::connection::model::SessionRouting> {
        None
    }
    fn retry_policy(_: &Self::Configuration) -> RetryPolicy {
        RetryPolicy::Automatic
    }
    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Self::Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Event;
    async fn inspect(
        &mut self,
        connected: bool,
        config: Option<&Self::Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode>;
    /// Connected observation can also suspend an interactive authentication exchange.
    async fn observe(
        &mut self,
        config: Option<&Self::Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        match self.inspect(true, config, cancel).await {
            Ok(Some(sample)) => Event::Observed(sample),
            Ok(None) => Event::StatisticsUnavailable,
            Err(code) => Event::Failed(code),
        }
    }
    /// Resume only the native challenge retained by this exact session. The
    /// default prevents non-authentication adapters from accepting a response.
    async fn answer_authentication(
        &mut self,
        _: &Effect,
        _: Option<&Self::Configuration>,
        _: Zeroizing<String>,
        _: watch::Receiver<bool>,
    ) -> Event {
        Event::Failed(FailureCode::UnsupportedConfiguration)
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error(transparent)]
    Control(#[from] ControlError),
    #[error("The connection executor is unavailable.")]
    Unavailable,
}

type Reply = oneshot::Sender<Result<ConnectionSnapshot, Error>>;
type AuthenticationClock = Arc<dyn Fn() -> Option<Duration> + Send + Sync>;
enum Command<C> {
    Authentication {
        owner: u32,
        session: String,
        reply: oneshot::Sender<Result<ChallengeOffer, Error>>,
    },
    AnswerAuthentication {
        owner: u32,
        session: String,
        challenge: String,
        response: Zeroizing<String>,
        reply: Reply,
    },
    Connect {
        owner: u32,
        profile: ProfileRef,
        mode: ProtectionMode,
        config: C,
        reply: Reply,
    },
    Disconnect {
        owner: u32,
        session: String,
        reply: Reply,
    },
}

pub(crate) struct Handle<C> {
    commands: mpsc::Sender<Command<C>>,
    pub snapshots: watch::Receiver<ConnectionSnapshot>,
}

impl<C> Handle<C> {
    pub async fn authentication(
        &self,
        owner: u32,
        session: String,
    ) -> Result<ChallengeOffer, Error> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::Authentication {
                owner,
                session,
                reply,
            })
            .await
            .map_err(|_| Error::Unavailable)?;
        response.await.map_err(|_| Error::Unavailable)?
    }
    pub async fn answer_authentication(
        &self,
        owner: u32,
        session: String,
        challenge: String,
        response: Zeroizing<String>,
    ) -> Result<ConnectionSnapshot, Error> {
        let (reply, result) = oneshot::channel();
        self.commands
            .send(Command::AnswerAuthentication {
                owner,
                session,
                challenge,
                response,
                reply,
            })
            .await
            .map_err(|_| Error::Unavailable)?;
        result.await.map_err(|_| Error::Unavailable)?
    }
    pub async fn connect(
        &self,
        owner: u32,
        profile: ProfileRef,
        mode: ProtectionMode,
        config: C,
    ) -> Result<ConnectionSnapshot, Error> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::Connect {
                owner,
                profile,
                mode,
                config,
                reply,
            })
            .await
            .map_err(|_| Error::Unavailable)?;
        response.await.map_err(|_| Error::Unavailable)?
    }
    pub async fn disconnect(
        &self,
        owner: u32,
        session: String,
    ) -> Result<ConnectionSnapshot, Error> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::Disconnect {
                owner,
                session,
                reply,
            })
            .await
            .map_err(|_| Error::Unavailable)?;
        response.await.map_err(|_| Error::Unavailable)?
    }
}

pub(crate) struct Executor<P: Platform> {
    platform: P,
    state: State<P::Configuration>,
    commands: mpsc::Receiver<Command<P::Configuration>>,
    changes: Option<watch::Receiver<()>>,
    resolver_changes: Option<watch::Receiver<()>>,
}

struct State<C> {
    owner: u32,
    manager: ConnectionManager,
    config: Option<Arc<C>>,
    attempt: Option<Attempt>,
    snapshots: watch::Sender<ConnectionSnapshot>,
    response: Option<(Attempt, Zeroizing<String>)>,
    clock: AuthenticationClock,
    routing: fn(&C) -> Option<mastervpn_core::connection::model::SessionRouting>,
}

impl<C> State<C> {
    fn snapshot(&self) -> ConnectionSnapshot {
        let mut snapshot = self.manager.snapshot();
        if snapshot.session.is_some() {
            snapshot.routing = self.config.as_deref().and_then(self.routing);
        }
        snapshot
    }
    fn command(
        &mut self,
        command: Command<C>,
        retry_policy: fn(&C) -> RetryPolicy,
    ) -> Option<Effect> {
        let (result, reply) = match command {
            Command::Authentication {
                owner,
                session,
                reply,
            } => {
                let result = if owner != self.owner {
                    Err(ControlError::PermissionDenied)
                } else {
                    self.manager.authentication(
                        owner,
                        &session,
                        Time::new(Instant::now(), (self.clock)()),
                    )
                };
                let _ = reply.send(result.map_err(Error::from));
                return None;
            }
            Command::AnswerAuthentication {
                owner,
                session,
                challenge,
                response,
                reply,
            } => {
                let result = if owner != self.owner {
                    Err(ControlError::PermissionDenied)
                } else if reply.is_closed() {
                    return None;
                } else {
                    self.manager.answer_authentication(
                        owner,
                        &session,
                        &challenge,
                        &response,
                        Time::new(Instant::now(), (self.clock)()),
                    )
                };
                if let Ok(Some(effect)) = &result {
                    self.response = Some((effect.attempt, response));
                }
                (result, reply)
            }
            Command::Connect {
                owner,
                profile,
                mode,
                config,
                reply,
            } => {
                let result = if owner != self.owner {
                    Err(ControlError::PermissionDenied)
                } else if reply.is_closed() {
                    return None;
                } else {
                    self.manager
                        .connect_with_retry(owner, profile, mode, retry_policy(&config))
                };
                if result.is_ok() && self.config.is_none() {
                    self.config = Some(Arc::new(config));
                }
                // An idempotent Connect never replaces the session's pinned input.
                (result, reply)
            }
            Command::Disconnect {
                owner,
                session,
                reply,
            } => {
                let result = if owner != self.owner {
                    Err(ControlError::PermissionDenied)
                } else if reply.is_closed() {
                    return None;
                } else {
                    self.manager.disconnect(owner, &session)
                };
                if matches!(result, Ok(Some(_))) {
                    self.response = None;
                }
                (result, reply)
            }
        };
        self.publish();
        match result {
            Ok(effect) => {
                let _ = reply.send(Ok(self.snapshot()));
                effect
            }
            Err(error) => {
                let _ = reply.send(Err(error.into()));
                None
            }
        }
    }

    fn report(&mut self, attempt: Attempt, event: Event) -> Option<Effect> {
        let effect = self
            .manager
            .report(attempt, event, Time::new(Instant::now(), (self.clock)()));
        self.publish();
        effect
    }

    fn publish(&mut self) {
        let snapshot = self.snapshot();
        if snapshot.session.is_none() {
            self.response = None;
            self.config = None;
            self.attempt = None;
        }
        self.snapshots.send_if_modified(|previous| {
            if *previous == snapshot {
                false
            } else {
                *previous = snapshot;
                true
            }
        });
    }

    fn closing(&mut self) -> Option<Effect> {
        self.attempt
            .and_then(|attempt| self.report(attempt, Event::Failed(FailureCode::ControllerStopped)))
    }
}

impl<P: Platform> Executor<P> {
    pub fn new(owner: u32, platform: P) -> Result<(Handle<P::Configuration>, Self), Error> {
        Self::with_manager(owner, platform, ConnectionManager::default())
    }

    pub fn with_manager(
        owner: u32,
        platform: P,
        manager: ConnectionManager,
    ) -> Result<(Handle<P::Configuration>, Self), Error> {
        if owner == 0 || owner == u32::MAX {
            return Err(ControlError::PermissionDenied.into());
        }
        let (commands, receiver) = mpsc::channel(16);
        let (snapshots, watch) = watch::channel(manager.snapshot());
        Ok((
            Handle {
                commands,
                snapshots: watch,
            },
            Self {
                platform,
                state: State {
                    owner,
                    manager,
                    config: None,
                    attempt: None,
                    snapshots,
                    response: None,
                    clock: Arc::new(crate::clock::boot_time),
                    routing: P::routing,
                },
                commands: receiver,
                changes: None,
                resolver_changes: None,
            },
        ))
    }

    /// Notifications are optional hints; failures retain ordinary policy polling.
    pub async fn run_with_network_changes(mut self) -> ConnectionSnapshot {
        let monitor = crate::network_changes::Monitor::start().ok();
        self.changes = monitor
            .as_ref()
            .map(crate::network_changes::Monitor::changes);
        let resolver = crate::wireguard::ResolverMonitor::start();
        self.resolver_changes = Some(resolver.changes());
        self.run().await
    }

    /// Dropping all handles stops old work and reconciles without releasing protection.
    /// The caller must await this future; aborting it cannot undo OS mutations.
    pub async fn run(self) -> ConnectionSnapshot {
        let Self {
            mut platform,
            mut state,
            mut commands,
            mut changes,
            mut resolver_changes,
        } = self;
        let mut next: Option<Effect> = None;
        let mut closing = false;
        let mut observation = tokio::time::interval(Duration::from_secs(1));
        observation.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let (attempt, action) = if let Some(effect) = next.take() {
                state.attempt = Some(effect.attempt);
                (effect.attempt, Some(effect.action))
            } else {
                if closing {
                    return state.snapshot();
                }
                let snapshot = state.snapshot();
                let inspect = snapshot.phase == ConnectionPhase::Connected
                    || (snapshot.phase == ConnectionPhase::Failed
                        && snapshot.protection == ProtectionState::Blocking);
                tokio::select! {
                    command = commands.recv() => {
                        if let Some(command) = command { next = state.command(command, P::retry_policy); }
                        else { closing = true; next = state.closing(); }
                        continue;
                    }
                    _ = observation.tick(), if inspect => {
                        (state.attempt.unwrap(), None)
                    }
                    _ = crate::network_changes::changed(&mut changes), if inspect => {
                        (state.attempt.unwrap(), None)
                    }
                    _ = crate::network_changes::changed(&mut resolver_changes), if inspect => {
                        (state.attempt.unwrap(), None)
                    }
                }
            };
            let config = state.config.clone();
            let snapshot = state.snapshot();
            let connected = snapshot.phase == ConnectionPhase::Connected;
            let cleaning = matches!(action, Some(Action::CancelAndReconcile { .. }));
            let (cancel, cancelled) = watch::channel(false);
            let effect = action.as_ref().map(|action| Effect {
                attempt,
                action: action.clone(),
            });
            let operation = perform(
                &mut platform,
                effect.as_ref(),
                &snapshot,
                config.as_deref(),
                cancelled,
                state.clock.clone(),
                state
                    .response
                    .take()
                    .and_then(|(bound, value)| (bound == attempt).then_some(value)),
            );
            tokio::pin!(operation);
            // A slow native inspection must not leave an old transfer rate looking live.
            let stale = tokio::time::sleep(Duration::from_secs(5));
            tokio::pin!(stale);
            let mut stale_reported = false;
            let mut replacement: Option<Effect> = None;
            let event = loop {
                tokio::select! {
                    event = &mut operation => break event,
                    _ = &mut stale, if connected && action.is_none() && !stale_reported => {
                        let _ = state.report(attempt, Event::StatisticsUnavailable);
                        stale_reported = true;
                    }
                    command = commands.recv(), if !closing => {
                        let effect = if let Some(command) = command { state.command(command, P::retry_policy) }
                            else {
                                closing = true;
                                if cleaning || replacement.as_ref().is_some_and(|effect| matches!(effect.action, Action::CancelAndReconcile { .. })) {
                                    None
                                } else { state.closing() }
                            };
                        if let Some(effect) = effect {
                            cancel.send_replace(true);
                            replacement = Some(effect);
                        }
                    }
                }
            };
            // The old future has completed; only now may replacement cleanup mutate.
            let finished_cleanup = cleaning && replacement.is_none();
            next = if let Some(answer) = replacement
                .as_ref()
                .filter(|effect| matches!(effect.action, Action::AnswerAuthentication { .. }))
                && let Some(Event::Failed(code)) = event
            {
                // A reply cannot supersede a failed guard inspection. Discard
                // the accepted secret and fail the new attempt before dispatch.
                state.response = None;
                state.report(answer.attempt, Event::Failed(code))
            } else {
                replacement.or_else(|| event.and_then(|event| state.report(attempt, event)))
            };
            if closing && finished_cleanup {
                return state.snapshot();
            }
        }
    }
}

async fn perform<P: Platform>(
    platform: &mut P,
    effect: Option<&Effect>,
    snapshot: &ConnectionSnapshot,
    config: Option<&P::Configuration>,
    mut cancel: watch::Receiver<bool>,
    clock: AuthenticationClock,
    response: Option<Zeroizing<String>>,
) -> Option<Event> {
    let connected = snapshot.phase == ConnectionPhase::Connected;
    let protection = snapshot.protection;
    let action = effect.map(|effect| &effect.action);
    match action {
        Some(Action::WaitAuthentication { deadline }) => {
            let mut check = tokio::time::interval(Duration::from_millis(250));
            check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                // Tokio/Instant timers may pause during suspend. Recheck the
                // authoritative boot clock after wake and before every guard read.
                if let Some(event) = authentication_expiry(&clock, *deadline) {
                    return Some(event);
                }
                tokio::select! {
                    _ = cancel.changed() => return None,
                    _ = check.tick() => {
                        if let Some(event) = authentication_expiry(&clock, *deadline) {
                            return Some(event);
                        }
                        if protection == ProtectionState::Blocking
                            && let Err(code) = inspect_guard(platform, config, &cancel).await {
                            return Some(Event::Failed(code));
                        }
                    }
                }
            }
        }
        Some(Action::WaitRetry { delay }) => {
            let deadline = tokio::time::Instant::now() + *delay;
            let deadline = tokio::time::sleep_until(deadline);
            tokio::pin!(deadline);
            let mut check = tokio::time::interval(Duration::from_millis(250));
            loop {
                tokio::select! {
                    _ = &mut deadline => return Some(Event::RetryDue),
                    _ = cancel.changed() => return None,
                    _ = check.tick(), if protection == ProtectionState::Blocking => {
                        if let Err(code) = inspect_guard(platform, config, &cancel).await {
                            return Some(Event::Failed(code));
                        }
                    }
                }
            }
        }
        Some(Action::AnswerAuthentication { .. }) => Some(if let Some(response) = response {
            platform
                .answer_authentication(effect.unwrap(), config, response, cancel)
                .await
        } else {
            Event::Failed(FailureCode::PolicyVerificationFailed)
        }),
        Some(_) => Some(platform.execute(effect.unwrap(), config, cancel).await),
        None if connected => Some(platform.observe(config, cancel).await),
        None => match inspect_guard(platform, config, &cancel).await {
            Ok(()) => None,
            Err(code) => Some(Event::Failed(code)),
        },
    }
}

/// A command that arrives during a guard read cancels it, and an adapter may
/// report that interrupted read as lost protection. It is inconclusive, so read
/// once more without cancellation: a reply still cannot supersede a real loss,
/// and a real loss is still reported, but a race no longer fails the session.
async fn inspect_guard<P: Platform>(
    platform: &mut P,
    config: Option<&P::Configuration>,
    cancel: &watch::Receiver<bool>,
) -> Result<(), FailureCode> {
    match platform.inspect(false, config, cancel.clone()).await {
        Ok(_) => Ok(()),
        Err(_) if *cancel.borrow() => {
            // Keep the sender alive so this read cannot observe cancellation.
            let (_uncancelled, receiver) = watch::channel(false);
            platform.inspect(false, config, receiver).await.map(|_| ())
        }
        Err(code) => Err(code),
    }
}

fn authentication_expiry(clock: &AuthenticationClock, deadline: Duration) -> Option<Event> {
    match clock() {
        Some(now) if now < deadline => None,
        Some(_) => Some(Event::AuthenticationExpired),
        // A failed read cannot become an early timer event if the clock recovers
        // before the manager sees this result.
        None => Some(Event::Failed(FailureCode::AuthenticationExpired)),
    }
}

#[cfg(test)]
mod tests;

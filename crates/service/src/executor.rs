//! One owner, pinned configuration, and one awaited platform operation at a time.
#[cfg(desktop)]
use crate::watchdog::{STEP_TICK, StepLimit};
use crate::{Account, sign_in::SignIn};
use mastervpn_core::connection::{
    Action, Attempt, ChallengeOffer, ConnectionManager, ControlError, CounterSample, Effect, Event,
    ProfileRef, RetryPolicy, Time,
    model::{ConnectionPhase, ConnectionSnapshot, FailureCode, ProtectionMode, ProtectionState},
};
use mastervpn_core::openvpn::web_sign_in::SignInPage;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

/// How much one periodic check covers while no action is running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Depth {
    /// Counters and engine state only: cheap enough for every second.
    Counters,
    /// Everything that enforces the session: firewall guard, routes, addresses
    /// and DNS, as well as the counters.
    Full,
}

/// A full policy check runs at least this often while connected, and at once
/// after any kernel, resolver or firewall change notice or a resume from sleep.
pub(crate) const HEARTBEAT: Duration = Duration::from_secs(5);
/// Guard reads while a retry or an authentication answer is pending.
pub(crate) const GUARD_CHECK: Duration = Duration::from_secs(1);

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
    /// Where a web sign-in the server waits for is kept, if there can be one.
    fn sign_in(_: &Self::Configuration) -> Option<&SignIn> {
        None
    }
    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Self::Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Event;
    /// Without a connection only the guard is checked, and always fully.
    async fn inspect(
        &mut self,
        connected: bool,
        depth: Depth,
        config: Option<&Self::Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode>;
    /// Whether a cleanup puts back a guard that something else changed, as on
    /// Linux. Where it does not, a failed session is not cleaned up again for
    /// it.
    fn cleanup_restores_guard(&self) -> bool {
        true
    }
    /// Takes every permit on an interface out of the guard, the session's own
    /// and other VPNs', and tries each even after one failed: a cleanup failed
    /// or the controller stops, so nothing says whose the interface is any
    /// more. Repeated while a failed session lasts, so it does nothing once
    /// they are gone. By default there is nothing to do: the system never
    /// gives an interface's identity in the guard to another (Linux).
    async fn withdraw_every_permit(&mut self) -> std::io::Result<()> {
        Ok(())
    }
    /// Whether the engine, as of the last `inspect`, has lost its server and
    /// reconnects to it by itself.
    fn reconnecting(&self) -> bool {
        false
    }
    /// Connected observation can also suspend an interactive authentication exchange.
    async fn observe(
        &mut self,
        depth: Depth,
        config: Option<&Self::Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        match self.inspect(true, depth, config, cancel).await {
            Ok(Some(sample)) if self.reconnecting() => Event::EngineReconnecting(sample),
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
    #[error("The sign-in page's site was not approved.")]
    SignInNotApproved,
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
    OpenSignIn {
        owner: u32,
        user: Account,
        session: String,
        host: String,
        approve: bool,
        reply: oneshot::Sender<Result<SignInPage, Error>>,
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
    /// The page of the web sign-in this session waits for, once its sites are
    /// let through. `user` is who asks; under shared access `owner` is not.
    pub async fn open_sign_in(
        &self,
        owner: u32,
        user: impl Into<Account>,
        session: String,
        host: String,
        approve: bool,
    ) -> Result<SignInPage, Error> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::OpenSignIn {
                owner,
                user: user.into(),
                session,
                host,
                approve,
                reply,
            })
            .await
            .map_err(|_| Error::Unavailable)?;
        // Dropped unanswered when the sign-in ended meanwhile.
        let page = response
            .await
            .map_err(|_| Error::Control(ControlError::StaleChallenge))??;
        // Status says that it is open before the caller reads it again.
        let mut snapshots = self.snapshots.clone();
        let waits = |snapshot: &ConnectionSnapshot| {
            let sign_in = snapshot.web_sign_in.as_ref();
            sign_in.is_some_and(|sign_in| !sign_in.open)
        };
        let _ = snapshots.wait_for(|snapshot| !waits(snapshot)).await;
        Ok(page)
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
    firewall_changes: Option<watch::Receiver<()>>,
    /// Resumes from sleep, where the system reports them (Windows). macOS
    /// notices them among `changes`.
    resumes: Option<watch::Receiver<()>>,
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
    sign_in: fn(&C) -> Option<&SignIn>,
}

impl<C> State<C> {
    fn snapshot(&self) -> ConnectionSnapshot {
        let mut snapshot = self.manager.snapshot();
        if snapshot.session.is_some() {
            snapshot.routing = self.config.as_deref().and_then(self.routing);
            snapshot.web_sign_in = self.sign_in().and_then(SignIn::status);
        }
        snapshot
    }
    fn sign_in(&self) -> Option<&SignIn> {
        self.config.as_deref().and_then(self.sign_in)
    }
    /// The time a sign-in page has ends by itself.
    #[cfg(desktop)]
    fn user_signs_in(&self) -> bool {
        self.sign_in()
            .is_some_and(|sign_in| sign_in.waiting() && !sign_in.expired())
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
            Command::OpenSignIn {
                owner,
                user,
                session,
                host,
                approve,
                reply,
            } => {
                let allowed = if owner != self.owner {
                    Err(ControlError::PermissionDenied)
                } else {
                    self.manager.check_owner(owner, &session)
                };
                match (allowed, self.sign_in()) {
                    (Ok(()), Some(sign_in)) => sign_in.ask(user, &host, approve, reply),
                    (allowed, _) => {
                        let error = allowed.err().unwrap_or(ControlError::StaleChallenge);
                        let _ = reply.send(Err(error.into()));
                    }
                }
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
                // A Connect that joins a session under way never replaces its
                // pinned input; one on a failed session is refused.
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

    /// [`report`](Self::report) for an attempt, if any action ran yet.
    fn report_on(&mut self, attempt: Option<Attempt>, event: Event) -> Option<Effect> {
        self.report(attempt?, event)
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
                log_change(previous, &snapshot);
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
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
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
                    sign_in: P::sign_in,
                },
                commands: receiver,
                changes: None,
                resolver_changes: None,
                firewall_changes: None,
                resumes: None,
            },
        ))
    }

    /// Notifications are optional hints; failures retain ordinary policy polling.
    #[cfg(target_os = "linux")]
    pub async fn run_with_network_changes(mut self) -> ConnectionSnapshot {
        let monitor = crate::network_changes::Monitor::start().ok();
        self.changes = monitor
            .as_ref()
            .map(crate::network_changes::Monitor::changes);
        // nftables change notices: a guard edited by anyone is checked at once.
        let firewall = crate::network_changes::Monitor::firewall().ok();
        self.firewall_changes = firewall
            .as_ref()
            .map(crate::network_changes::Monitor::changes);
        let resolver = crate::wireguard::ResolverMonitor::start();
        self.resolver_changes = Some(resolver.changes());
        self.run().await
    }

    /// Interface, address and route changes and a resume from sleep request an
    /// immediate full check; the heartbeat covers everything else (including
    /// filter edits).
    #[cfg(windows)]
    pub async fn run_with_network_changes(mut self) -> ConnectionSnapshot {
        let monitor = crate::windows::changes::Monitor::start().ok();
        self.changes = monitor
            .as_ref()
            .map(crate::windows::changes::Monitor::changes);
        self.resumes = Some(crate::windows::changes::resumes());
        self.run().await
    }

    /// Route-socket and wake-up hints request an immediate full check; the
    /// heartbeat covers everything else (including edits to the guard).
    #[cfg(target_os = "macos")]
    pub async fn run_with_network_changes(mut self) -> ConnectionSnapshot {
        let monitor = crate::macos::changes::Monitor::start().ok();
        self.changes = monitor
            .as_ref()
            .map(crate::macos::changes::Monitor::changes);
        self.run().await
    }

    /// A phone app passes on what its system tells it: a changed network, and
    /// that the VPN itself may have changed or ended. Each requests an
    /// immediate full check; the heartbeat covers a notice that never comes.
    #[cfg(mobile)]
    pub async fn run_with_notices(
        mut self,
        network: watch::Receiver<()>,
        vpn: watch::Receiver<()>,
    ) -> ConnectionSnapshot {
        self.changes = Some(network);
        self.firewall_changes = Some(vpn);
        self.run().await
    }

    /// Dropping all handles stops old work and reconciles without releasing protection.
    /// The caller must await this future; aborting it cannot undo OS mutations.
    pub async fn run(self) -> ConnectionSnapshot {
        let Self {
            platform,
            mut state,
            mut commands,
            mut changes,
            mut resolver_changes,
            mut firewall_changes,
            mut resumes,
        } = self;
        let mut engine = Engine {
            platform,
            permits_left: false,
        };
        let mut next: Option<Effect> = None;
        let mut closing = false;
        // When the last full policy check (or verifying action) finished.
        let mut checked: Option<tokio::time::Instant> = None;
        let mut observation = tokio::time::interval(Duration::from_secs(1));
        observation.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let (action, reason) = if let Some(effect) = next.take() {
                state.attempt = Some(effect.attempt);
                (Some(effect.action), Reason::Timer)
            } else {
                if closing {
                    break;
                }
                let inspect = Look::at(&state.snapshot()).is_some();
                tokio::select! {
                    command = commands.recv() => {
                        if let Some(command) = command { next = state.command(command, P::retry_policy); }
                        else { closing = true; next = state.closing(); }
                        continue;
                    }
                    _ = observation.tick(), if inspect => {
                        (None, Reason::Timer)
                    }
                    _ = crate::changes::changed(&mut changes), if inspect => {
                        (None, Reason::Change)
                    }
                    _ = crate::changes::changed(&mut resolver_changes), if inspect => {
                        (None, Reason::Change)
                    }
                    _ = crate::changes::changed(&mut firewall_changes), if inspect => {
                        (None, Reason::Change)
                    }
                    _ = crate::changes::changed(&mut resumes) => {
                        // With nothing to check, the resume is over.
                        if !inspect { continue; }
                        (None, Reason::Resume)
                    }
                }
            };
            // `None` for a session recovered after a restart: no action ran.
            let attempt = state.attempt;
            let depth =
                if reason != Reason::Timer || checked.is_none_or(|at| at.elapsed() >= HEARTBEAT) {
                    Depth::Full
                } else {
                    Depth::Counters
                };
            let config = state.config.clone();
            let snapshot = state.snapshot();
            let situation = Situation::of(&snapshot, depth);
            let connected = situation.look == Some(Look::Connection);
            // A retained guard without a connection has no counters to read:
            // between full checks there is nothing to do.
            if action.is_none() && !connected && depth == Depth::Counters {
                continue;
            }
            let cleaning = matches!(action, Some(Action::CancelAndReconcile { .. }));
            let (cancel, cancelled) = watch::channel(false);
            let effect = attempt.zip(action.clone());
            let effect = effect.map(|(attempt, action)| Effect { attempt, action });
            let operation = perform(
                &mut engine,
                effect.as_ref(),
                situation,
                config.as_deref(),
                cancelled,
                state.clock.clone(),
                state
                    .response
                    .take()
                    .and_then(|(bound, value)| (Some(bound) == attempt).then_some(value)),
            );
            tokio::pin!(operation);
            // A slow native inspection must not leave an old transfer rate looking live.
            let stale = tokio::time::sleep(Duration::from_secs(5));
            tokio::pin!(stale);
            let mut stale_reported = false;
            #[cfg(desktop)]
            let mut step = StepWatch::start();
            let mut replacement: Option<Effect> = None;
            let event = loop {
                #[cfg(desktop)]
                let step_ticked = step.ticked();
                // A phone's controller is its app, which the system watches.
                #[cfg(not(desktop))]
                let step_ticked = std::future::pending::<()>();
                tokio::select! {
                    event = &mut operation => break event,
                    () = step_ticked => {
                        #[cfg(desktop)]
                        step.count(*cancel.borrow(), state.user_signs_in(), action.as_ref());
                    }
                    _ = &mut stale, if connected && action.is_none() && !stale_reported => {
                        let _ = state.report_on(attempt, Event::StatisticsUnavailable);
                        stale_reported = true;
                    }
                    // The user signs in while an action runs: tell them, and
                    // how long is left.
                    _ = observation.tick(), if state.sign_in().is_some() && !connected => state.publish(),
                    _ = window_opened(config.as_deref().and_then(P::sign_in)) => state.publish(),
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
            // Setup verifies policy itself, so it restarts the heartbeat too.
            if depth == Depth::Full || action.is_some() {
                checked = Some(tokio::time::Instant::now());
            }
            if reason == Reason::Resume
                && situation.look != Some(Look::Leftovers)
                && passed(event.as_ref())
            {
                crate::log_info!("session", "The full check after sleep passed.");
            }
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
                replacement.or_else(|| event.and_then(|event| state.report_on(attempt, event)))
            };
            if closing && finished_cleanup {
                break;
            }
        }
        let snapshot = state.snapshot();
        // What the guard keeps blocked outlives the controller, and nothing
        // it lets through on an interface.
        if snapshot.protection != ProtectionState::Off {
            engine.withdraw_permits().await;
        }
        snapshot
    }
}

/// Ends the process when one step does not end ([`StepLimit`]).
#[cfg(desktop)]
struct StepWatch {
    ticks: tokio::time::Interval,
    limit: StepLimit,
}

#[cfg(desktop)]
impl StepWatch {
    fn start() -> Self {
        let mut ticks =
            tokio::time::interval_at(tokio::time::Instant::now() + STEP_TICK, STEP_TICK);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        Self {
            ticks,
            limit: StepLimit::default(),
        }
    }

    async fn ticked(&mut self) {
        self.ticks.tick().await;
    }

    fn count(&mut self, stopping: bool, user_signs_in: bool, action: Option<&Action>) {
        if self.limit.exceeded(stopping, user_signs_in) {
            let step = match action {
                Some(Action::Prepare { .. }) => "preparing the connection",
                Some(Action::ArmProtection) => "arming the guard",
                Some(Action::StartTunnel) => "starting the tunnel",
                Some(Action::VerifyPolicy) => "verifying the tunnel",
                Some(Action::CancelAndReconcile { .. }) => "cleaning up",
                Some(Action::WaitAuthentication { .. } | Action::AnswerAuthentication { .. }) => {
                    "authentication"
                }
                Some(Action::WaitRetry { .. }) => "waiting for a retry",
                None => "a regular check",
            };
            crate::vital::end_process(&format!("A step of the session does not end: {step}."));
        }
    }
}

/// The platform, and whether permits it should have withdrawn are left.
struct Engine<P> {
    platform: P,
    permits_left: bool,
}

impl<P: Platform> Engine<P> {
    /// However often it is tried, one record when it starts to fail and one
    /// when it succeeds.
    async fn withdraw_permits(&mut self) {
        let withdrawn = self.platform.withdraw_every_permit().await;
        let failed = withdrawn.is_err();
        if std::mem::replace(&mut self.permits_left, failed) == failed {
            return;
        }
        match withdrawn {
            Err(error) => crate::log_error!(
                "guard",
                "Not every permit on an interface could be withdrawn: {error}"
            ),
            Ok(()) => crate::log_info!("guard", "The permits on interfaces are withdrawn now."),
        }
    }
}

/// Pending without a web sign-in.
async fn window_opened(sign_in: Option<&SignIn>) {
    match sign_in {
        Some(sign_in) => sign_in.window_opened().await,
        None => std::future::pending().await,
    }
}

/// Why the executor looks at an idle session.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reason {
    Timer,
    Change,
    Resume,
}

/// Whether an idle check found nothing wrong. Without a connection there is
/// only a guard to check, and an intact one is no event.
fn passed(event: Option<&Event>) -> bool {
    matches!(
        event,
        None | Some(
            Event::Observed(_) | Event::EngineReconnecting(_) | Event::StatisticsUnavailable
        )
    )
}

/// What there is to look at while no action runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Look {
    Connection,
    /// The guard of a session that failed and was cleaned up.
    Guard,
    /// What a cleanup that failed left, or a guard found changed since. It is
    /// tidied without another cleanup: only Disconnect starts one.
    Leftovers,
}

impl Look {
    fn at(snapshot: &ConnectionSnapshot) -> Option<Self> {
        match (snapshot.phase, snapshot.protection) {
            (ConnectionPhase::Connected, _)
            // Only the engine reconnects: a retry's guard blocks everything.
            | (ConnectionPhase::Reconnecting, ProtectionState::Enforcing) => Some(Self::Connection),
            (ConnectionPhase::Failed, ProtectionState::Off) => None,
            (ConnectionPhase::Failed, ProtectionState::Blocking) if !snapshot.cleanup_required => {
                Some(Self::Guard)
            }
            (ConnectionPhase::Failed, _) => Some(Self::Leftovers),
            _ => None,
        }
    }
}

/// What an idle check needs to know about the session.
#[derive(Clone, Copy, Debug)]
struct Situation {
    look: Option<Look>,
    protection: ProtectionState,
    depth: Depth,
}

impl Situation {
    fn of(snapshot: &ConnectionSnapshot, depth: Depth) -> Self {
        Self {
            look: Look::at(snapshot),
            protection: snapshot.protection,
            depth,
        }
    }
}

/// One log line when a session's phase, protection or failure changes; the
/// statistics that change every second are not logged.
fn log_change(previous: &ConnectionSnapshot, next: &ConnectionSnapshot) {
    let changed = previous.phase != next.phase
        || previous.protection != next.protection
        || previous.failure != next.failure
        || previous.retry_count != next.retry_count
        || previous.cleanup_required != next.cleanup_required;
    if !changed {
        return;
    }
    let session = next
        .session
        .as_ref()
        .or(previous.session.as_ref())
        .map_or("-", |session| session.id.get(..8).unwrap_or(&session.id));
    let mut line = format!(
        "Session {session}: {:?} → {:?}, protection {:?}",
        previous.phase, next.phase, next.protection
    );
    if next.retry_count > 0 {
        line += &format!(", retry {}", next.retry_count);
    }
    if next.cleanup_required {
        line += ", cleanup required";
    }
    match next.failure {
        Some(failure) => {
            line += &format!(", failure {failure:?}");
            if next.phase == ConnectionPhase::Failed {
                crate::log_error!("session", "{line}.");
            } else {
                crate::log_warn!("session", "{line}.");
            }
        }
        None => crate::log_info!("session", "{line}."),
    }
}

async fn perform<P: Platform>(
    engine: &mut Engine<P>,
    effect: Option<&Effect>,
    situation: Situation,
    config: Option<&P::Configuration>,
    mut cancel: watch::Receiver<bool>,
    clock: AuthenticationClock,
    response: Option<Zeroizing<String>>,
) -> Option<Event> {
    let Situation {
        look,
        protection,
        depth,
    } = situation;
    let platform = &mut engine.platform;
    let action = effect.map(|effect| &effect.action);
    match action {
        Some(Action::WaitAuthentication { deadline }) => {
            let mut check = tokio::time::interval(Duration::from_millis(250));
            check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut guarded: Option<tokio::time::Instant> = None;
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
                            && guarded.is_none_or(|at| at.elapsed() >= GUARD_CHECK)
                        {
                            if let Err(code) = inspect_guard(platform, config, &cancel).await {
                                return Some(Event::Failed(code));
                            }
                            guarded = Some(tokio::time::Instant::now());
                        }
                    }
                }
            }
        }
        Some(Action::WaitRetry { delay }) => {
            let deadline = tokio::time::Instant::now() + *delay;
            let deadline = tokio::time::sleep_until(deadline);
            tokio::pin!(deadline);
            let mut check = tokio::time::interval(GUARD_CHECK);
            check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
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
        Some(Action::CancelAndReconcile { .. }) => {
            let event = platform.execute(effect.unwrap(), config, cancel).await;
            if matches!(event, Event::Failed(_)) {
                engine.withdraw_permits().await;
            }
            Some(event)
        }
        Some(_) => Some(platform.execute(effect.unwrap(), config, cancel).await),
        None => match look? {
            Look::Connection => Some(platform.observe(depth, config, cancel).await),
            Look::Guard => match inspect_guard(platform, config, &cancel).await {
                Ok(()) => None,
                Err(code) if platform.cleanup_restores_guard() => Some(Event::Failed(code)),
                Err(code) => {
                    engine.withdraw_permits().await;
                    Some(Event::GuardDegraded(code))
                }
            },
            Look::Leftovers => {
                engine.withdraw_permits().await;
                None
            }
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
    match platform
        .inspect(false, Depth::Full, config, cancel.clone())
        .await
    {
        Ok(_) => Ok(()),
        Err(_) if *cancel.borrow() => {
            // Keep the sender alive so this read cannot observe cancellation.
            let (_uncancelled, receiver) = watch::channel(false);
            platform
                .inspect(false, Depth::Full, config, receiver)
                .await
                .map(|_| ())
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

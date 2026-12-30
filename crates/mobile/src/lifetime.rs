//! How long the tunnel extension of iOS runs: as long as its session, and what
//! iOS shows in that time.
//!
//! iOS shows a VPN as connected from the completion of a start to the end of
//! the extension. So a start is complete once the session's settings are in
//! force for the first time, and a session that is over with nothing in force
//! ends the extension. One that ends before its start was complete fails the
//! start, once the app has read why.
//!
//! iOS tries again only what ended. So a session that iOS started on demand
//! ends too when it failed with its settings still in force, unless it has to
//! stay by the rules of automatic connections: it worked, or was refused. How
//! soon iOS's next start may connect is [`crate::on_demand`]'s to say.
use crate::envelope;
use mastervpn_core::{
    auto_connect::{Reach, is_guarded, reach, refusal},
    connection::model::{
        ConnectionPhase, ConnectionSnapshot, FailureCode, ProtectionState, SessionIdentity,
    },
};
use mastervpn_ipc::{Command, ControllerStatus, ErrorCode, Reply, Request, Response};
use std::{
    sync::{Arc, Mutex as StdMutex, PoisonError},
    time::Duration,
};
use tokio::{
    sync::{Mutex, Notify},
    time::Instant,
};
use zeroize::Zeroizing;

const POLL: Duration = Duration::from_millis(50);
/// How often a session whose settings are in force is looked at.
const IN_FORCE: Duration = Duration::from_secs(30);
/// How long the app can still ask why a start failed. It asks several times a
/// second while it waits for the start; iOS shows "connecting" until then.
const UNREAD: Duration = Duration::from_secs(10);

/// What the controller answers to a command.
pub(crate) trait Answer: Future<Output = Result<Reply, ErrorCode>> + Send {}
impl<F: Future<Output = Result<Reply, ErrorCode>> + Send> Answer for F {}

/// What the extension does for iOS. It must not wait for an answer to a
/// message. `started` and `end` are called at most once each for a start.
pub(crate) trait Extension {
    /// The session connected or failed, or is another one that did. `false` if
    /// that could not be noted; it is told again then.
    fn came_to(&self, connection: &ConnectionSnapshot) -> bool;
    /// The session that iOS started waits for an answer of the user's. `false`
    /// as for [`came_to`](Self::came_to).
    fn asked(&self, connection: &ConnectionSnapshot) -> bool;
    /// The session's settings are in force: the start is complete.
    fn started(&self);
    /// The session is over and nothing of it has to stay in force. After a
    /// failure, `reason` is the session's.
    fn end(&self, reason: Option<FailureCode>);
}

#[derive(Debug, PartialEq, Eq)]
enum Standing {
    /// Its settings are in force, whether or not packets pass.
    InForce,
    /// On its way to another standing.
    Changing,
    /// It failed, and its settings could not be taken back.
    Stuck(Option<FailureCode>),
    /// Nothing is in force and nothing will be, for this reason if it failed.
    Over(Option<FailureCode>),
}

fn standing(connection: &ConnectionSnapshot) -> Standing {
    match (connection.phase, connection.protection) {
        (ConnectionPhase::Disconnected, _) => Standing::Over(None),
        // Also when the controller asks for a cleanup: there is nothing here
        // to clean up, and iOS takes everything with the extension.
        (ConnectionPhase::Failed, ProtectionState::Off) => Standing::Over(connection.failure),
        (ConnectionPhase::Failed, ProtectionState::Degraded) => Standing::Stuck(connection.failure),
        (_, ProtectionState::Blocking | ProtectionState::Enforcing) => Standing::InForce,
        _ => Standing::Changing,
    }
}

/// The session of one start.
#[derive(Default)]
struct Session {
    started: bool,
    over: Option<Over>,
    on_demand: Option<OnDemand>,
}

/// The session that iOS's own start made. A later one in the same extension is
/// the user's.
struct OnDemand {
    session: String,
    /// The controller's count of network changes when it was first seen failed.
    failed_at: Option<u32>,
}

impl OnDemand {
    fn by(session: &SessionIdentity) -> Self {
        Self {
            session: session.id.clone(),
            failed_at: None,
        }
    }

    /// Whether it failed and gives way to iOS's next attempt.
    fn gives_way(&mut self, status: &ControllerStatus) -> bool {
        let connection = &status.connection;
        let is_this = |session: &SessionIdentity| session.id == self.session;
        if connection.phase != ConnectionPhase::Failed
            || !connection.session.as_ref().is_some_and(is_this)
        {
            return false;
        }
        let failed_at = *self.failed_at.get_or_insert(status.network_changes);
        let may_retry = match refusal(connection).map(reach) {
            None | Some(Reach::Retry) => true,
            // Another network may lead to the real server.
            Some(Reach::StopHere) => failed_at != status.network_changes,
            Some(Reach::Stop) => false,
        };
        may_retry && !is_guarded(connection, false)
    }
}

impl Session {
    /// The id of the session that iOS's own start made.
    fn by_ios(&self) -> Option<String> {
        self.on_demand.as_ref().map(|made| made.session.clone())
    }

    fn standing(&mut self, status: &ControllerStatus) -> Standing {
        let gives_way = |on_demand: &mut OnDemand| on_demand.gives_way(status);
        if self.on_demand.as_mut().is_some_and(gives_way) {
            Standing::Over(status.connection.failure)
        } else {
            standing(&status.connection)
        }
    }
}

struct Over {
    since: Instant,
    /// The app was told.
    read: bool,
}

impl Over {
    fn now() -> Self {
        Self {
            since: Instant::now(),
            read: false,
        }
    }
}

enum Stage {
    /// No start, or one whose extension ends: no message is answered.
    Closed,
    /// Waiting for the Connect of the start: the app's, or with `on_demand` the
    /// one it left for iOS.
    Open {
        on_demand: bool,
    },
    Running(Session),
}

/// One for the process, which iOS can use for several starts.
pub(crate) struct Lifetime<E> {
    extension: E,
    /// Held during each answer and each decision, so that no Connect is
    /// accepted between a decision and the end it leads to.
    stage: Mutex<Stage>,
    changed: Arc<Notify>,
    /// The session last seen, and what it came to.
    seen: StdMutex<Option<(String, ConnectionPhase)>>,
}

impl<E: Extension> Lifetime<E> {
    /// `changed` is notified whenever the controller released the system's
    /// settings or its session came to another phase. The status is polled too:
    /// often until the settings are first in force.
    pub(crate) fn new(extension: E, changed: Arc<Notify>) -> Self {
        Self {
            extension,
            stage: Mutex::new(Stage::Closed),
            changed,
            seen: StdMutex::default(),
        }
    }

    /// `by_ios` is the session that iOS's own start made.
    async fn status<A: Answer>(
        &self,
        ask: &impl Fn(Command) -> A,
        by_ios: Option<&str>,
    ) -> Option<ControllerStatus> {
        let status = ask(Command::Status {}).await.ok()?.into_status()?;
        self.see(&status.connection, by_ios);
        Some(status)
    }

    fn see(&self, connection: &ConnectionSnapshot, by_ios: Option<&str>) {
        let Some(session) = &connection.session else {
            return;
        };
        let now = Some((session.id.clone(), connection.phase));
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if *seen == now {
            return;
        }
        let noted = match connection.phase {
            ConnectionPhase::Connected | ConnectionPhase::Failed => {
                self.extension.came_to(connection)
            }
            ConnectionPhase::AwaitingAuthentication if by_ios == Some(session.id.as_str()) => {
                self.extension.asked(connection)
            }
            _ => true,
        };
        if noted {
            *seen = now;
        }
    }

    /// Opens a new start, with `on_demand` one by iOS itself. `false` if an
    /// earlier one left a session that does not end within `limit`; nothing is
    /// answered then.
    pub(crate) async fn begin<A: Answer>(
        &self,
        ask: impl Fn(Command) -> A,
        limit: Duration,
        on_demand: bool,
    ) -> bool {
        let mut stage = self.stage.lock().await;
        *stage = Stage::Closed;
        let ended = tokio::time::timeout(limit, self.disconnect(ask))
            .await
            .is_ok();
        if ended {
            *stage = Stage::Open { on_demand };
        }
        ended
    }

    /// iOS stops the VPN: answers nothing more and ends the session. `false`
    /// if that takes longer than `limit`.
    pub(crate) async fn stop<A: Answer>(
        &self,
        ask: impl Fn(Command) -> A,
        limit: Duration,
    ) -> bool {
        let stopped = async {
            *self.stage.lock().await = Stage::Closed;
            self.disconnect(ask).await;
        };
        tokio::time::timeout(limit, stopped).await.is_ok()
    }

    /// The answer to one request. `None` for what is no request, and once the
    /// extension ends: the app then starts another.
    pub(crate) async fn answer(
        &self,
        request: &[u8],
        controller: impl AsyncFnOnce(Request) -> Response,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let mut stage = self.stage.lock().await;
        if matches!(*stage, Stage::Closed) {
            return None;
        }
        envelope::answer(request, async |request| {
            let response = controller(request).await;
            if let Ok(Reply::Status(status)) = &response.result {
                self.told(&mut stage, status);
            }
            response
        })
        .await
    }

    fn told(&self, stage: &mut Stage, status: &ControllerStatus) {
        let by_ios = match stage {
            Stage::Running(session) => session.by_ios(),
            _ => None,
        };
        self.see(&status.connection, by_ios.as_deref());
        match stage {
            Stage::Open { on_demand } => {
                let Some(session) = &status.connection.session else {
                    return;
                };
                *stage = Stage::Running(Session {
                    on_demand: on_demand.then(|| OnDemand::by(session)),
                    ..Default::default()
                });
            }
            Stage::Running(session) => {
                if !matches!(session.standing(status), Standing::Over(_)) {
                    return;
                }
                session.over.get_or_insert_with(Over::now).read = true;
            }
            Stage::Closed => return,
        }
        self.changed.notify_one();
    }

    /// Tells the extension what its session comes to, for as long as it is
    /// polled.
    pub(crate) async fn watch<A: Answer>(&self, ask: impl Fn(Command) -> A) {
        loop {
            self.changed.notified().await;
            while let Some(pause) = self.look(&ask).await {
                let _ = tokio::time::timeout(pause, self.changed.notified()).await;
            }
        }
    }

    /// When to look again without being told of a change.
    async fn look<A: Answer>(&self, ask: &impl Fn(Command) -> A) -> Option<Duration> {
        let mut stage = self.stage.lock().await;
        let Stage::Running(session) = &mut *stage else {
            return None;
        };
        let status = self.status(ask, session.by_ios().as_deref()).await?;
        let reason = match session.standing(&status) {
            Standing::InForce => {
                session.over = None;
                if !session.started {
                    session.started = true;
                    self.extension.started();
                }
                return Some(IN_FORCE);
            }
            Standing::Changing => {
                session.over = None;
                return Some(POLL);
            }
            // The user asked for this session and can end it.
            Standing::Stuck(_) if session.started => return Some(IN_FORCE),
            Standing::Stuck(reason) | Standing::Over(reason) => reason,
        };
        let over = session.over.get_or_insert_with(Over::now);
        let awaits_app = !session.started && reason.is_some() && !over.read;
        if awaits_app && over.since.elapsed() < UNREAD {
            return Some(POLL);
        }
        *stage = Stage::Closed;
        self.extension.end(reason);
        None
    }

    /// Disconnects the session, whatever it is doing, and returns once there is
    /// none. The caller sets the limit.
    async fn disconnect<A: Answer>(&self, ask: impl Fn(Command) -> A) {
        while let Some(status) = self.status(&ask, None).await {
            let connection = status.connection;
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use ConnectionPhase::*;
    use ProtectionState::*;
    use mastervpn_core::connection::model::{ConnectionHistory, ConnectionTransition};
    use mastervpn_ipc::{PROTOCOL_VERSION, frame};
    use std::sync::{
        MutexGuard,
        atomic::{AtomicBool, Ordering},
    };

    fn status(connection: ConnectionSnapshot, network_changes: u32) -> Reply {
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
            network_changes,
        }))
    }

    /// A controller that is in the state a test puts it in, and answers the
    /// app's commands as the real one does.
    #[derive(Default)]
    struct Controller {
        connection: StdMutex<ConnectionSnapshot>,
        disconnects: StdMutex<u32>,
        network_changes: StdMutex<u32>,
        /// Disconnect changes nothing.
        hangs: bool,
    }

    impl Controller {
        fn connection(&self) -> MutexGuard<'_, ConnectionSnapshot> {
            self.connection.lock().unwrap()
        }

        fn is(&self, phase: ConnectionPhase, protection: ProtectionState) {
            let session = (phase != Disconnected).then(|| SessionIdentity {
                id: "session".into(),
                profile_id: "profile".into(),
                profile_revision: 1,
            });
            *self.connection() = ConnectionSnapshot {
                session,
                phase,
                protection,
                failure: (phase == Failed).then_some(FailureCode::ProtectionLost),
                // What a controller on a desktop would ask for.
                cleanup_required: phase == Failed,
                ..Default::default()
            };
        }

        /// The session `id` failed for `failure` with its traffic blocked, and
        /// nothing to clean up.
        fn fails(&self, id: &str, failure: FailureCode, connected: bool) {
            let event = |phase, at: u64| ConnectionTransition {
                sequence: at.to_string(),
                elapsed_millis: at.to_string(),
                unix_millis: None,
                phase,
                protection: Blocking,
                cleanup_required: false,
                retry_count: 0,
                failure: None,
            };
            let before = if connected { Connected } else { Authenticating };
            self.is(Failed, Blocking);
            let mut connection = self.connection();
            connection.session.as_mut().unwrap().id = id.into();
            connection.failure = Some(failure);
            connection.cleanup_required = false;
            connection.history = ConnectionHistory {
                truncated: false,
                events: vec![event(before, 1), event(Failed, 2)],
            };
        }

        fn ask(&self, command: Command) -> std::future::Ready<Result<Reply, ErrorCode>> {
            std::future::ready(self.answer(command))
        }

        fn answer(&self, command: Command) -> Result<Reply, ErrorCode> {
            let phase = self.connection().phase;
            match command {
                Command::Connect { .. } => match phase {
                    Failed => return Err(ErrorCode::RecoveryRequired),
                    Disconnecting => return Err(ErrorCode::Busy),
                    Disconnected => self.is(Preparing, Off),
                    _ => {}
                },
                Command::Disconnect { session_id } => {
                    assert_eq!(session_id, "session");
                    *self.disconnects.lock().unwrap() += 1;
                    if !self.hangs {
                        self.is(Disconnecting, Degraded);
                    }
                }
                // The cleanup ends after one look at it.
                _ if phase == Disconnecting => {
                    let cleaning = self.connection().clone();
                    self.is(Disconnected, Off);
                    return Ok(status(cleaning, 0));
                }
                _ => {}
            }
            let network_changes = *self.network_changes.lock().unwrap();
            Ok(status(self.connection().clone(), network_changes))
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Told {
        Started,
        End(Option<FailureCode>),
    }

    #[derive(Default)]
    struct FakeExtension {
        told: StdMutex<Vec<Told>>,
        came_to: StdMutex<Vec<ConnectionPhase>>,
        asked: StdMutex<usize>,
        /// As when the keychain fails.
        forgets: AtomicBool,
    }

    impl Extension for FakeExtension {
        fn came_to(&self, connection: &ConnectionSnapshot) -> bool {
            self.came_to.lock().unwrap().push(connection.phase);
            !self.forgets.load(Ordering::Relaxed)
        }
        fn asked(&self, connection: &ConnectionSnapshot) -> bool {
            assert_eq!(connection.phase, AwaitingAuthentication);
            *self.asked.lock().unwrap() += 1;
            true
        }
        fn started(&self) {
            self.told.lock().unwrap().push(Told::Started);
        }
        fn end(&self, reason: Option<FailureCode>) {
            self.told.lock().unwrap().push(Told::End(reason));
        }
    }

    const LOST: Told = Told::End(Some(FailureCode::ProtectionLost));
    const SOON: Duration = Duration::from_secs(1);

    struct Phone {
        controller: Controller,
        lifetime: Lifetime<FakeExtension>,
    }

    impl Phone {
        /// With the watch running, as in the extension.
        fn new(controller: Controller) -> Arc<Self> {
            let phone = Arc::new(Self {
                controller,
                lifetime: Lifetime::new(FakeExtension::default(), Arc::default()),
            });
            let watched = phone.clone();
            tokio::spawn(async move {
                let ask = |command| watched.controller.ask(command);
                watched.lifetime.watch(ask).await;
            });
            phone
        }

        async fn begin(&self, on_demand: bool) -> bool {
            let ask = |command| self.controller.ask(command);
            self.lifetime.begin(ask, SOON, on_demand).await
        }

        /// A start by the app whose Connect was accepted.
        async fn connecting() -> Arc<Self> {
            Self::started(false).await
        }

        async fn started(on_demand: bool) -> Arc<Self> {
            let phone = Self::new(Controller::default());
            assert!(phone.begin(on_demand).await);
            assert_eq!(phone.connects().await, Some(Ok(Preparing)));
            phone
        }

        /// What the app is answered: the session's phase or a refusal, and
        /// `None` when nothing answers.
        async fn sends(&self, command: Command) -> Option<Result<ConnectionPhase, ErrorCode>> {
            let request = Request {
                protocol_version: PROTOCOL_VERSION,
                request_id: 1,
                command,
            };
            let request = frame::encode_body(&request).unwrap();
            let answer = self.lifetime.answer(&request, async |request| Response {
                protocol_version: PROTOCOL_VERSION,
                request_id: request.request_id,
                result: self.controller.ask(request.command).await,
            });
            let response: Response = frame::decode(&answer.await?).unwrap();
            Some(
                response
                    .result
                    .map(|reply| reply.into_status().unwrap().connection.phase),
            )
        }

        async fn connects(&self) -> Option<Result<ConnectionPhase, ErrorCode>> {
            self.sends(Command::Connect {
                profile_id: "profile".into(),
                profile_revision: 1,
                source: String::new().into(),
                allow_bootstrap_dns: false,
                destinations: None,
                allow_lan: false,
                allow_incoming: false,
                other_vpns: Vec::new(),
                app_rules: None,
                apps: Vec::new(),
                domains: None,
                dns: None,
            })
            .await
        }

        /// The user clears the failed attempt.
        async fn disconnects(&self) {
            let session_id = "session".into();
            let answer = self.sends(Command::Disconnect { session_id }).await;
            assert_eq!(answer, Some(Ok(Disconnecting)));
        }

        /// The app asks for the status. Whether it was answered.
        async fn reads(&self) -> bool {
            self.sends(Command::Status {}).await.is_some()
        }

        /// What the extension was told by the end of `time`.
        async fn told_within(&self, time: Duration) -> Vec<Told> {
            tokio::time::sleep(time).await;
            std::mem::take(&mut self.lifetime.extension.told.lock().unwrap())
        }

        /// The controller released the settings.
        fn changed(&self) {
            self.lifetime.changed.notify_one();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_start_is_complete_once_the_settings_are_in_force_and_only_then() {
        let phone = Phone::connecting().await;
        assert_eq!(phone.told_within(SOON * 30).await, []);
        phone.controller.is(Authenticating, Blocking);
        assert_eq!(phone.told_within(SOON).await, [Told::Started]);
        // Told once.
        phone.controller.is(Connected, Enforcing);
        phone.changed();
        assert_eq!(phone.told_within(SOON).await, []);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_start_ends_as_soon_as_the_app_has_read_why() {
        let phone = Phone::connecting().await;
        phone.controller.is(Failed, Off);
        assert_eq!(phone.told_within(UNREAD - SOON).await, []);
        assert!(phone.reads().await);
        assert_eq!(phone.told_within(POLL * 2).await, [LOST]);
        assert!(!phone.reads().await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_start_that_nobody_asks_about_ends_too() {
        // Settings that could not be taken back go with the extension.
        for protection in [Off, Degraded] {
            let phone = Phone::connecting().await;
            phone.controller.is(Failed, protection);
            assert_eq!(phone.told_within(UNREAD - SOON).await, []);
            assert_eq!(phone.told_within(SOON * 2).await, [LOST]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_start_refuses_to_connect_until_the_app_disconnects_it() {
        let phone = Phone::connecting().await;
        phone.controller.is(Failed, Off);
        assert_eq!(phone.told_within(SOON).await, []);
        let refused = Some(Err(ErrorCode::RecoveryRequired));
        assert_eq!(phone.connects().await, refused);
        // The refusal does not say why the start failed, so the extension
        // still waits for the app to ask.
        assert_eq!(phone.told_within(SOON).await, []);

        // Both come before the extension sees that the session is over.
        phone.disconnects().await;
        assert!(phone.reads().await);
        assert_eq!(phone.connects().await, Some(Ok(Preparing)));
        // The start that iOS still waits for is now this session's.
        assert_eq!(phone.told_within(UNREAD * 2).await, []);
        phone.controller.is(Authenticating, Blocking);
        assert_eq!(phone.told_within(SOON).await, [Told::Started]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_start_that_the_app_disconnects_ends_at_once() {
        let phone = Phone::connecting().await;
        phone.controller.is(Failed, Off);
        assert_eq!(phone.told_within(SOON).await, []);
        phone.disconnects().await;
        assert_eq!(phone.told_within(POLL * 3).await, [Told::End(None)]);
        // Not answered, so the app starts another extension.
        assert_eq!(phone.connects().await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_disconnect_ends_a_start_that_is_not_complete() {
        let phone = Phone::connecting().await;
        phone.controller.is(Disconnecting, Off);
        assert_eq!(phone.told_within(POLL * 3).await, [Told::End(None)]);
    }

    async fn in_force() -> Arc<Phone> {
        let phone = Phone::connecting().await;
        phone.controller.is(Connected, Enforcing);
        assert_eq!(phone.told_within(SOON).await, [Told::Started]);
        phone
    }

    #[tokio::test(start_paused = true)]
    async fn after_the_start_the_extension_ends_with_whatever_protected() {
        for (connection, told) in [
            ((Failed, Off), LOST),
            ((Disconnecting, Degraded), Told::End(None)),
        ] {
            let phone = in_force().await;
            phone.controller.is(connection.0, connection.1);
            phone.changed();
            assert_eq!(phone.told_within(POLL * 3).await, [told]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_that_still_holds_settings_goes_on() {
        let phone = in_force().await;
        for (phase, protection) in [
            (Failed, Blocking),
            (Failed, Degraded),
            (Reconnecting, Blocking),
            (Reconnecting, Degraded),
        ] {
            phone.controller.is(phase, protection);
            phone.changed();
            assert_eq!(phone.told_within(UNREAD * 6).await, []);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_connect_accepted_before_the_end_keeps_the_extension() {
        let phone = in_force().await;
        phone.disconnects().await;
        assert!(phone.reads().await);
        phone.changed();
        // The message was first: the decision reads the status after it.
        assert_eq!(phone.connects().await, Some(Ok(Preparing)));
        assert_eq!(phone.told_within(SOON).await, []);
        // The decision was first: the message is not answered.
        phone.controller.is(Failed, Off);
        assert_eq!(phone.told_within(SOON).await, [LOST]);
        assert_eq!(phone.connects().await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_start_first_ends_the_session_an_earlier_one_left() {
        let phone = in_force().await;
        assert!(phone.begin(false).await);
        assert_eq!(*phone.controller.disconnects.lock().unwrap(), 1);
        assert!(phone.controller.connection().session.is_none());
        // Its end is not taken for the new start's.
        phone.changed();
        assert_eq!(phone.told_within(SOON).await, []);

        let phone = Phone::new(Controller {
            hangs: true,
            ..Default::default()
        });
        phone.controller.is(Failed, Degraded);
        assert!(!phone.begin(false).await);
        assert!(!phone.reads().await);
    }

    #[tokio::test(start_paused = true)]
    async fn what_a_session_comes_to_is_told_once_without_the_app() {
        let phone = Phone::connecting().await;
        let came_to = || std::mem::take(&mut *phone.lifetime.extension.came_to.lock().unwrap());
        // A sign-in is refused with the traffic blocked: the extension runs on.
        phone.controller.is(Authenticating, Blocking);
        phone.told_within(IN_FORCE).await;
        assert_eq!(came_to(), []);
        phone.controller.is(Failed, Blocking);
        phone.told_within(IN_FORCE * 10).await;
        assert_eq!(came_to(), [Failed]);
        phone.controller.is(Connected, Enforcing);
        phone.told_within(IN_FORCE * 2).await;
        // Seen at the latest when iOS stops the VPN.
        phone.controller.is(Failed, Blocking);
        let ask = |command| phone.controller.ask(command);
        assert!(phone.lifetime.stop(ask, SOON).await);
        assert_eq!(came_to(), [Connected, Failed]);
    }

    /// The user is there for a question in a session of their own.
    #[tokio::test(start_paused = true)]
    async fn a_question_is_told_once_and_only_of_a_session_that_ios_started() {
        for on_demand in [true, false] {
            let phone = Phone::started(on_demand).await;
            phone.controller.is(AwaitingAuthentication, Blocking);
            phone.told_within(IN_FORCE * 3).await;
            let extension = &phone.lifetime.extension;
            assert_eq!(*extension.asked.lock().unwrap(), usize::from(on_demand));
            assert_eq!(*extension.came_to.lock().unwrap(), []);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn what_could_not_be_noted_is_told_again() {
        let phone = Phone::connecting().await;
        let extension = &phone.lifetime.extension;
        extension.forgets.store(true, Ordering::Relaxed);
        phone.controller.is(Failed, Blocking);
        phone.told_within(IN_FORCE * 3).await;
        assert!(extension.came_to.lock().unwrap().len() > 2);
        extension.forgets.store(false, Ordering::Relaxed);
        phone.told_within(IN_FORCE * 2).await;
        extension.came_to.lock().unwrap().clear();
        phone.told_within(IN_FORCE * 3).await;
        assert_eq!(*extension.came_to.lock().unwrap(), []);
    }

    const UNREACHABLE: FailureCode = FailureCode::PeerUnreachable;

    #[tokio::test(start_paused = true)]
    async fn a_session_that_ios_started_makes_way_for_its_next_attempt() {
        let phone = Phone::started(true).await;
        phone.controller.is(Authenticating, Blocking);
        assert_eq!(phone.told_within(SOON).await, [Told::Started]);
        phone.controller.fails("session", UNREACHABLE, false);
        let ended = [Told::End(Some(UNREACHABLE))];
        assert_eq!(phone.told_within(IN_FORCE * 2).await, ended);
        assert!(!phone.reads().await);

        // The user's own stays, with its block and its reason.
        let phone = Phone::connecting().await;
        phone.controller.is(Authenticating, Blocking);
        assert_eq!(phone.told_within(SOON).await, [Told::Started]);
        phone.controller.fails("session", UNREACHABLE, false);
        assert_eq!(phone.told_within(IN_FORCE * 20).await, []);
        assert!(phone.reads().await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_of_the_users_in_an_extension_that_ios_started_stays() {
        let phone = Phone::started(true).await;
        phone.controller.fails("another", UNREACHABLE, false);
        assert_eq!(phone.told_within(IN_FORCE * 20).await, [Told::Started]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_that_ios_started_stays_once_it_worked_or_was_refused() {
        for (failure, connected) in [
            (UNREACHABLE, true),
            (FailureCode::AuthenticationRejected, false),
        ] {
            let phone = Phone::started(true).await;
            phone.controller.fails("session", failure, connected);
            assert_eq!(phone.told_within(SOON).await, [Told::Started]);
            *phone.controller.network_changes.lock().unwrap() += 1;
            assert_eq!(phone.told_within(IN_FORCE * 20).await, [], "{failure:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_certificate_holds_a_session_of_ios_until_another_network() {
        let phone = Phone::started(true).await;
        let failure = FailureCode::CertificateRejected;
        phone.controller.fails("session", failure, false);
        assert_eq!(phone.told_within(IN_FORCE * 20).await, [Told::Started]);
        *phone.controller.network_changes.lock().unwrap() += 1;
        let ended = [Told::End(Some(failure))];
        assert_eq!(phone.told_within(IN_FORCE * 2).await, ended);
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_answered_without_a_start_or_after_a_stop() {
        assert!(!Phone::new(Controller::default()).reads().await);
        let phone = in_force().await;
        let ask = |command| phone.controller.ask(command);
        assert!(phone.lifetime.stop(ask, SOON).await);
        assert_eq!(*phone.controller.disconnects.lock().unwrap(), 1);
        assert!(!phone.reads().await);
        assert_eq!(phone.told_within(SOON).await, []);
    }
}

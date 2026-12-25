//! How long the tunnel extension of iOS runs: as long as its session, and what
//! iOS shows in that time.
//!
//! iOS shows a VPN as connected from the completion of a start to the end of
//! the extension. So a start is complete once the session's settings are in
//! force for the first time, and a session that is over with nothing in force
//! ends the extension. One that ends before its start was complete fails the
//! start, once the app has read why.
use crate::envelope;
use mastervpn_core::connection::model::{
    ConnectionPhase, ConnectionSnapshot, FailureCode, ProtectionState,
};
use mastervpn_ipc::{Command, ErrorCode, Reply, Request, Response};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{Mutex, Notify},
    time::Instant,
};
use zeroize::Zeroizing;

const POLL: Duration = Duration::from_millis(50);
/// How long the app can still ask why a start failed. It asks several times a
/// second while it waits for the start; iOS shows "connecting" until then.
const UNREAD: Duration = Duration::from_secs(10);

/// What the controller answers to a command.
pub(crate) trait Answer: Future<Output = Result<Reply, ErrorCode>> + Send {}
impl<F: Future<Output = Result<Reply, ErrorCode>> + Send> Answer for F {}

/// What the extension does for iOS, at most once each for a start. It must not
/// wait for an answer to a message.
pub(crate) trait Extension {
    /// The session's settings are in force: the start is complete.
    fn started(&self);
    /// The session is over and nothing of it is in force. After a failure,
    /// `reason` is the session's.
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

async fn connection<A: Answer>(ask: &impl Fn(Command) -> A) -> Option<ConnectionSnapshot> {
    let status = ask(Command::Status {}).await.ok()?.into_status()?;
    Some(status.connection)
}

/// The session of one start.
#[derive(Default)]
struct Session {
    started: bool,
    over: Option<Over>,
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
    /// Waiting for the Connect that iOS handed over with the start.
    Open,
    Running(Session),
}

/// One for the process, which iOS can use for several starts.
pub(crate) struct Lifetime<E> {
    extension: E,
    /// Held during each answer and each decision, so that no Connect is
    /// accepted between a decision and the end it leads to.
    stage: Mutex<Stage>,
    changed: Arc<Notify>,
}

impl<E: Extension> Lifetime<E> {
    /// `changed` is notified whenever the controller released the system's
    /// settings. Until they are first in force the status is polled.
    pub(crate) fn new(extension: E, changed: Arc<Notify>) -> Self {
        Self {
            extension,
            stage: Mutex::new(Stage::Closed),
            changed,
        }
    }

    /// Opens a new start. `false` if an earlier one left a session that does
    /// not end within `limit`; nothing is answered then.
    pub(crate) async fn begin<A: Answer>(
        &self,
        ask: impl Fn(Command) -> A,
        limit: Duration,
    ) -> bool {
        let mut stage = self.stage.lock().await;
        *stage = Stage::Closed;
        let ended = tokio::time::timeout(limit, disconnect(ask)).await.is_ok();
        if ended {
            *stage = Stage::Open;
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
            disconnect(ask).await;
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
                self.told(&mut stage, &status.connection);
            }
            response
        })
        .await
    }

    fn told(&self, stage: &mut Stage, connection: &ConnectionSnapshot) {
        match stage {
            Stage::Open if connection.session.is_some() => {
                *stage = Stage::Running(Session::default());
            }
            Stage::Running(session) if matches!(standing(connection), Standing::Over(_)) => {
                session.over.get_or_insert_with(Over::now).read = true;
            }
            _ => return,
        }
        self.changed.notify_one();
    }

    /// Tells the extension what its session comes to, for as long as it is
    /// polled.
    pub(crate) async fn watch<A: Answer>(&self, ask: impl Fn(Command) -> A) {
        loop {
            self.changed.notified().await;
            while self.look(&ask).await {
                tokio::time::sleep(POLL).await;
            }
        }
    }

    /// Whether to look again without being told of a change.
    async fn look<A: Answer>(&self, ask: &impl Fn(Command) -> A) -> bool {
        let mut stage = self.stage.lock().await;
        let Stage::Running(session) = &mut *stage else {
            return false;
        };
        let Some(connection) = connection(ask).await else {
            return false;
        };
        let reason = match standing(&connection) {
            Standing::InForce => {
                session.over = None;
                if !session.started {
                    session.started = true;
                    self.extension.started();
                }
                return false;
            }
            Standing::Changing => {
                session.over = None;
                return true;
            }
            // The user asked for this session and can end it.
            Standing::Stuck(_) if session.started => return false,
            Standing::Stuck(reason) | Standing::Over(reason) => reason,
        };
        let over = session.over.get_or_insert_with(Over::now);
        let awaits_app = !session.started && reason.is_some() && !over.read;
        if awaits_app && over.since.elapsed() < UNREAD {
            return true;
        }
        *stage = Stage::Closed;
        self.extension.end(reason);
        false
    }
}

/// Disconnects the session, whatever it is doing, and returns once there is
/// none. The caller sets the limit.
async fn disconnect<A: Answer>(ask: impl Fn(Command) -> A) {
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
    use ConnectionPhase::*;
    use ProtectionState::*;
    use mastervpn_core::connection::model::SessionIdentity;
    use mastervpn_ipc::{ControllerStatus, PROTOCOL_VERSION, frame};
    use std::sync::{Mutex as StdMutex, MutexGuard};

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

    /// A controller that is in the state a test puts it in, and answers the
    /// app's commands as the real one does.
    #[derive(Default)]
    struct Controller {
        connection: StdMutex<ConnectionSnapshot>,
        disconnects: StdMutex<u32>,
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
                    return Ok(status(cleaning));
                }
                _ => {}
            }
            Ok(status(self.connection().clone()))
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Told {
        Started,
        End(Option<FailureCode>),
    }

    #[derive(Default)]
    struct FakeExtension(StdMutex<Vec<Told>>);

    impl Extension for FakeExtension {
        fn started(&self) {
            self.0.lock().unwrap().push(Told::Started);
        }
        fn end(&self, reason: Option<FailureCode>) {
            self.0.lock().unwrap().push(Told::End(reason));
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

        async fn begin(&self) -> bool {
            let ask = |command| self.controller.ask(command);
            self.lifetime.begin(ask, SOON).await
        }

        /// A start whose Connect was accepted.
        async fn connecting() -> Arc<Self> {
            let phone = Self::new(Controller::default());
            assert!(phone.begin().await);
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
            std::mem::take(&mut self.lifetime.extension.0.lock().unwrap())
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
        assert!(phone.begin().await);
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
        assert!(!phone.begin().await);
        assert!(!phone.reads().await);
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

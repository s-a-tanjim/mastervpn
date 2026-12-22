use super::*;
use crate::{
    Controller,
    executor::{Depth, Executor, Platform},
    sign_in::SignIn,
};
use mastervpn_core::connection::{
    Action, ConnectionManager, CounterSample, Effect, Event,
    model::{FailureCode, ProtectionState},
};
use session::Session;

enum State<S: ObservedEngine, B: TunBackend, F> {
    // Taken only during the synchronous transition into the first active host.
    Dormant(Option<Box<(B, Journal, F)>>),
    Active(Box<Session<S, B, F>>),
}

pub(super) struct ControllerPlatform<S: ObservedEngine, B: TunBackend, F> {
    state: State<S, B, F>,
    owner: u32,
}

impl<S: ObservedEngine, B: TunBackend, F: FnMut(&Configuration) -> Result<S, EngineError>>
    ControllerPlatform<S, B, F>
{
    pub(super) fn new(
        owner: u32,
        backend: B,
        journal: Journal,
        create: F,
    ) -> Result<(Self, ConnectionManager), EngineError> {
        let manager = if let Some(record) = journal.record() {
            let session = record
                .session
                .as_ref()
                .ok_or(EngineError::SessionOwnership)?;
            if session.uid != owner {
                return Err(EngineError::SessionOwnership);
            }
            session.manager()?
        } else {
            ConnectionManager::default()
        };
        Ok((
            Self {
                state: State::Dormant(Some(Box::new((backend, journal, create)))),
                owner,
            },
            manager,
        ))
    }

    async fn activate(
        &mut self,
        config: &Configuration,
        cancel: watch::Receiver<bool>,
    ) -> Result<(), EngineError> {
        if let State::Dormant(context) = &mut self.state {
            let (backend, journal, create) = context
                .as_deref_mut()
                .expect("dormant controller owns its context");
            if journal.record().is_some() {
                return Err(EngineError::ProtectionRetained);
            }
            backend.set_cancellation(cancel.clone());
            backend.set_other_vpns(config.other_vpns.clone());
            backend.set_app_rules(config.app_rules.clone());
            backend.pin_other_vpns().await?;
            let target = config.prepare_target(true, &cancel).await?;
            let policy = config.guard_policy(&target)?;
            let engine = create(config)?;
            let (mut backend, journal, create) = *context.take().unwrap();
            backend.set_domains(config.domains.clone());
            self.state = State::Active(Box::new(Session::new(
                Protected {
                    engine: Some(engine),
                    backend,
                    journal,
                    id: routing::session_id(),
                    target,
                    routes: config.routes.clone(),
                    dns_servers: config.dns_servers.clone(),
                    policy,
                    cancellation: cancel,
                    tunnel: None,
                    retry_ready: false,
                    dns_uncertain: false,
                    guard_armed: false,
                    freshness: Default::default(),
                },
                self.owner,
                create,
            )));
        }
        Ok(())
    }
}

impl<S: ObservedEngine, B: TunBackend, F: FnMut(&Configuration) -> Result<S, EngineError>> Platform
    for ControllerPlatform<S, B, F>
{
    type Configuration = Configuration;
    fn routing(
        config: &Configuration,
    ) -> Option<mastervpn_core::connection::model::SessionRouting> {
        Some(config.session_routing())
    }
    fn retry_policy(config: &Configuration) -> mastervpn_core::connection::RetryPolicy {
        config.retry_policy()
    }
    fn sign_in(config: &Configuration) -> Option<&SignIn> {
        config.sign_in().map(AsRef::as_ref)
    }

    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        if matches!(effect.action, Action::Prepare { .. }) {
            let Some(config) = config else {
                return Event::Failed(FailureCode::UnsupportedConfiguration);
            };
            if let Err(error) = self.activate(config, cancel.clone()).await {
                return Event::Failed(super::super::session::failure(error));
            }
        }
        match &mut self.state {
            State::Active(session) => session.execute(effect, config, cancel).await,
            State::Dormant(context) => {
                let (backend, journal, _) = context.as_deref_mut().unwrap();
                backend.set_cancellation(cancel);
                if let Action::CancelAndReconcile { release_protection } = effect.action {
                    match cleanup(backend, journal, &mut None, release_protection).await {
                        Ok(()) => Event::Reconciled {
                            resources_removed: true,
                            protection: if journal.record().is_some() {
                                ProtectionState::Blocking
                            } else {
                                ProtectionState::Off
                            },
                        },
                        Err(_) => Event::Failed(FailureCode::CleanupIncomplete),
                    }
                } else {
                    Event::Failed(FailureCode::PolicyVerificationFailed)
                }
            }
        }
    }

    async fn inspect(
        &mut self,
        connected: bool,
        depth: Depth,
        config: Option<&Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        match &mut self.state {
            State::Active(session) => session.inspect(connected, depth, config, cancel).await,
            State::Dormant(context) => {
                if connected {
                    return Err(FailureCode::PolicyVerificationFailed);
                }
                let (backend, journal, _) = context.as_deref_mut().unwrap();
                backend.set_cancellation(cancel);
                journal
                    .verify_scope()
                    .map_err(|_| FailureCode::ProtectionLost)?;
                let record = journal.record().ok_or(FailureCode::ProtectionLost)?;
                let guard = record.guard.as_ref().ok_or(FailureCode::ProtectionLost)?;
                backend
                    .verify_guard(record.device_id, guard, None)
                    .await
                    .map_err(|_| FailureCode::ProtectionLost)?;
                Ok(None)
            }
        }
    }

    async fn observe(
        &mut self,
        depth: Depth,
        config: Option<&Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        match &mut self.state {
            State::Active(session) => session.observe(depth, config, cancel).await,
            State::Dormant(_) => Event::Failed(FailureCode::PolicyVerificationFailed),
        }
    }

    async fn answer_authentication(
        &mut self,
        effect: &Effect,
        config: Option<&Configuration>,
        response: zeroize::Zeroizing<String>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        match &mut self.state {
            State::Active(session) => {
                session
                    .answer_authentication(effect, config, response, cancel)
                    .await
            }
            State::Dormant(_) => Event::Failed(FailureCode::PolicyVerificationFailed),
        }
    }
}

/// Native-linked controller parts. IPC owns only Send configuration/handles;
/// native objects stay in the returned executor future, which must run on this
/// thread and stops after every handle has been dropped.
/// Saved sessions restore ownership without parsing credentials or constructing
/// a native engine.
pub(crate) fn executor<S: ObservedEngine, F: FnMut(&Configuration) -> Result<S, EngineError>>(
    owner: u32,
    deployment: crate::wireguard::Deployment,
    create: F,
) -> Result<
    (
        crate::executor::Handle<Configuration>,
        impl std::future::Future<Output = mastervpn_core::connection::model::ConnectionSnapshot>,
    ),
    Box<dyn std::error::Error>,
> {
    deployment.require()?;
    let journal = Journal::open_transport(deployment.openvpn_journal())?;
    let left = journal
        .record()
        .and_then(|record| Some((record.device_id, record.guard.clone()?)));
    let (_cancel, cancel) = watch::channel(false);
    let backend = LinuxBackend::for_recovery(cancel.clone())?;
    let (platform, manager) = ControllerPlatform::new(owner, backend, journal, create)?;
    let (handle, executor) = Executor::with_manager(owner, platform, manager)?;
    Ok((handle, async move {
        // A sign-in window ends with the controller that opened it.
        if let Some((id, policy)) = left
            && Firewall::new(cancel)
                .end_left_sign_in(id, &policy)
                .await
                .is_err()
        {
            crate::log_error!(
                "firewall",
                "The guard of the last session could not be restored after a web sign-in."
            );
        }
        executor.run_with_network_changes().await
    }))
}

/// Isolated OpenVPN-only controller for the disposable-VM lab.
pub async fn serve_lab<S: ObservedEngine, F: FnMut(&Configuration) -> Result<S, EngineError>>(
    owner: u32,
    create: F,
) -> Result<(), Box<dyn std::error::Error>> {
    require_isolation()?;
    let mut controller = Controller::new(owner)?;
    let runtime = crate::linux::Runtime::new()?;
    let (handle, executor) = executor(owner, crate::wireguard::Deployment::Lab, create)?;
    controller.networks.openvpn = Some(handle);
    let (result, stopped) = tokio::join!(runtime.serve(controller), executor);
    result?;
    if stopped.cleanup_required {
        return Err(
            "The saved OpenVPN session requires explicit recovery; its journal was preserved."
                .into(),
        );
    }
    Ok(())
}

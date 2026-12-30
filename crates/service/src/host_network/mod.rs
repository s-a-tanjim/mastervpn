//! Edits of this computer's own connections through NetworkManager
//! (docs/host-network.md). An administrator unlocks editing for one desktop
//! process; what was reviewed is applied, and reverts by itself unless it is
//! kept.
mod bus;
mod fields;
mod gate;
mod grants;
mod manager;
mod store;

use crate::{Peer, linux::polkit::Caller};
use fields::Fields;
use gate::{Administrators, Gate};
use grants::Grants;
use manager::{Active, HostError, Manager, NetworkManager, Origin};
use mastervpn_core::host_edit::{
    HostConnection, HostConnectionChange, HostEditPreview, HostEditProblem, HostEditReason,
    HostEditState, KEEP_SECONDS, MAX_CONNECTIONS, PendingHostEdit, rows, validate,
};
use mastervpn_ipc::{ErrorCode, HostNetworkRequest, Reply};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use store::{Backup, Journal, Original, Store};
use tokio::sync::{Notify, watch};
use uuid::Uuid;

const KEEP: Duration = Duration::from_secs(KEEP_SECONDS as u64);
/// An unlock that ends sooner could not keep what it applies.
const APPLY_NEEDS: Duration = Duration::from_secs(KEEP_SECONDS as u64 + 5);
/// While NetworkManager cannot revert, Connect waits this long for it, and
/// attempts are made this far apart, then less often.
const REVERT_PATIENCE: Duration = Duration::from_secs(30);
const REVERT_RETRY: Duration = Duration::from_secs(3);
const REVERT_RETRY_LATER: Duration = Duration::from_secs(30);
/// Within the controller's limit for one request.
const REVERT_REPLY: Duration = Duration::from_secs(4);
const STOP_LIMIT: Duration = Duration::from_secs(10);
/// Leaves room for the envelope in the client's 128 KiB reply limit.
const MAX_REPLY: usize = 96 * 1024;
/// Kept while the service restarts, and gone after a reboot, as are polkit's
/// password entries.
const RUNTIME: &str = "/run/mastervpn/host-network";
/// How long Status repeats whether NetworkManager runs.
const PRESENCE: Duration = Duration::from_secs(10);
const MAX_REPORTED: usize = 16;

/// One connection's part of a change.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Step {
    /// The connection's UUID.
    connection: String,
    before: Fields,
    after: Fields,
}

/// What `Apply` applies: the change that a preview described.
struct Review {
    id: String,
    steps: Vec<Step>,
    /// Every editable setting of each step's connection, and its interface,
    /// as the preview showed them.
    seen: Vec<(Fields, String)>,
}

/// A change that is being applied or waits to be kept.
struct Trial {
    id: String,
    /// What it changes, for the log; empty after a restart.
    steps: Vec<Step>,
    /// `None` while it is being applied.
    revert_at: Option<Duration>,
    /// Until when Connect waits for it, once reverting began.
    blocks_until: Option<Duration>,
}

#[derive(Default)]
struct State {
    grants: Grants,
    trial: Option<Trial>,
    not_restored: Vec<String>,
    /// When it was last asked, and whether NetworkManager runs.
    present: Option<(Duration, bool)>,
}

struct Shared {
    manager: Box<dyn Manager>,
    gate: Box<dyn Gate>,
    store: Store,
    /// Time since boot, including time spent asleep.
    clock: Box<dyn Fn() -> Duration + Send + Sync>,
    /// Whether a session holds networking or its guard, or needs recovery.
    engaged: Box<dyn Fn() -> bool + Send + Sync>,
    /// Held while Connect checks and starts a session.
    connect: Arc<tokio::sync::Mutex<()>>,
    /// Held while connections or the files are changed.
    working: tokio::sync::Mutex<()>,
    state: Mutex<State>,
    wake: Notify,
    /// Counts the attempts to revert.
    attempts: watch::Sender<u64>,
}

#[derive(Clone)]
pub(crate) struct HostNetwork(Arc<Shared>);

fn now() -> Duration {
    // Without a clock every unlock has ended and every change reverts.
    crate::clock::boot_time().unwrap_or(Duration::MAX)
}

impl HostNetwork {
    /// Reverts a change that nobody kept before the last stop, and serves
    /// edits from then on.
    pub(crate) fn start(
        state: &Path,
        connect: Arc<tokio::sync::Mutex<()>>,
        engaged: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::with(Shared {
            manager: Box::new(NetworkManager),
            gate: Box::new(Administrators),
            store: Store::new(state, 0),
            clock: Box::new(now),
            engaged: Box::new(engaged),
            connect,
            working: tokio::sync::Mutex::default(),
            state: Mutex::new(State {
                grants: Grants::kept_in(Path::new(RUNTIME), 0, now()),
                ..State::default()
            }),
            wake: Notify::new(),
            attempts: watch::Sender::new(0),
        })
    }

    fn with(shared: Shared) -> Self {
        match shared.store.journal() {
            Ok(None) => {}
            Ok(Some(journal)) => {
                crate::log_warn!(
                    "host-network",
                    "Change {} was not kept before the controller stopped; reverting it.",
                    journal.id
                );
                shared.state().trial = Some(Trial {
                    id: journal.id,
                    steps: Vec::new(),
                    revert_at: Some(Duration::ZERO),
                    blocks_until: None,
                });
            }
            // `start` refuses changes until it is replaced by a restore.
            Err(error) => crate::log_warn!(
                "host-network",
                "The saved change cannot be read: {error}. Run mastervpn-service restore-host-network as root."
            ),
        }
        let shared = Arc::new(shared);
        crate::vital::spawn("watch over network edits", shared.clone().keep_watch());
        Self(shared)
    }

    /// Whether NetworkManager is there to edit connections with.
    pub(crate) async fn available(&self) -> bool {
        let now = (self.0.clock)();
        if let Some((asked, present)) = self.0.state().present
            && now < asked.saturating_add(PRESENCE)
        {
            return present;
        }
        let present = self.0.manager.running().await;
        self.0.state().present = Some((now, present));
        present
    }

    /// Whether Connect must wait: networking is being changed, or goes back
    /// shortly unless the change is kept.
    pub(crate) fn blocks_connect(&self) -> bool {
        let now = (self.0.clock)();
        self.0
            .state()
            .trial
            .as_ref()
            .is_some_and(|trial| trial.blocks_until.is_none_or(|until| now < until))
    }

    /// Before the controller exits, so that stopping or removing it leaves
    /// no unkept change. The journal covers a stop that cannot wait.
    pub(crate) async fn stop(&self) {
        if self.0.state().trial.is_some() {
            let _ = tokio::time::timeout(STOP_LIMIT, self.0.revert()).await;
        }
    }

    pub(crate) async fn handle(
        &self,
        peer: Peer,
        request: HostNetworkRequest,
    ) -> Result<Reply, ErrorCode> {
        let shared = &self.0;
        let Some(caller) = Caller::of(peer) else {
            return Err(ErrorCode::AdministratorRequired);
        };
        shared
            .state()
            .grants
            .prune((shared.clock)(), |caller| shared.gate.alive(caller));
        match request {
            HostNetworkRequest::Unlock {} => shared.unlock(caller).await?,
            HostNetworkRequest::Lock {} => {
                if shared.state().grants.lock(caller) {
                    crate::log_info!("host-network", "UID {} locked editing.", caller.uid);
                }
                return Ok(Reply::HostNetwork(Box::new(locked())));
            }
            // An administrator at a root terminal needs no unlock and no trial.
            HostNetworkRequest::RestoreOriginal {} if caller.uid == 0 => {
                return detached(shared.clone(), |shared| async move {
                    let not_restored = shared.restore(false).await?;
                    Ok(Reply::HostNetwork(Box::new(HostEditState {
                        not_restored,
                        ..locked()
                    })))
                })
                .await;
            }
            HostNetworkRequest::State {} => {
                shared.permitted(caller).await?;
            }
            HostNetworkRequest::Preview { connections } => {
                shared.permitted(caller).await?;
                let preview = shared.preview(caller, connections).await?;
                return Ok(Reply::HostPreview(Box::new(preview)));
            }
            HostNetworkRequest::Apply { review } => {
                shared.permitted_to_apply(caller).await?;
                let review = shared
                    .state()
                    .grants
                    .take_review(caller, (shared.clock)(), &review)
                    .ok_or(ErrorCode::StaleReview)?;
                detached(shared.clone(), |shared| async move {
                    shared.apply_review(review).await
                })
                .await?;
            }
            HostNetworkRequest::Keep { change } => {
                shared.permitted(caller).await?;
                shared.keep(&change).await?;
            }
            HostNetworkRequest::Revert { change } => {
                shared.permitted(caller).await?;
                shared.revert_now(&change).await?;
            }
            HostNetworkRequest::RestoreOriginal {} => {
                shared.permitted_to_apply(caller).await?;
                detached(shared.clone(), |shared| async move {
                    shared.restore(true).await
                })
                .await?;
            }
        }
        let state = shared.describe(caller).await;
        Ok(Reply::HostNetwork(Box::new(state)))
    }
}

/// What a process without an unlock is told.
fn locked() -> HostEditState {
    HostEditState {
        unlocked_seconds: 0,
        connections: Vec::new(),
        incomplete: false,
        pending: None,
        restorable: false,
        not_restored: Vec::new(),
    }
}

/// Runs a change to its end even when the request it came with times out.
async fn detached<T: Send + 'static, F>(
    shared: Arc<Shared>,
    work: impl FnOnce(Arc<Shared>) -> F,
) -> Result<T, ErrorCode>
where
    F: Future<Output = Result<T, ErrorCode>> + Send + 'static,
{
    tokio::spawn(work(shared))
        .await
        .unwrap_or(Err(ErrorCode::HostChangeFailed))
}

fn seconds(time: Duration) -> u32 {
    // Rounded up: 0 means over.
    u32::try_from(time.as_millis().div_ceil(1000)).unwrap_or(u32::MAX)
}

fn encoded_size(value: &impl serde::Serialize) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |encoded| encoded.len())
}

fn change_error(error: HostError) -> ErrorCode {
    match error {
        HostError::Changed | HostError::Gone => ErrorCode::StaleReview,
        HostError::Unavailable | HostError::Refused | HostError::NotSaved | HostError::Storage => {
            ErrorCode::HostChangeFailed
        }
    }
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn unlock(&self, caller: Caller) -> Result<(), ErrorCode> {
        let permit = self.gate.permit(caller).await;
        let unlocked = permit.is_some_and(|permit| {
            self.state()
                .grants
                .unlock(caller, permit.temporary, (self.clock)())
        });
        if unlocked {
            crate::log_info!("host-network", "UID {} unlocked editing.", caller.uid);
            Ok(())
        } else {
            // Any user can ask, so the log of it is the controller's to limit.
            Err(ErrorCode::AdministratorRequired)
        }
    }

    /// Every command asks polkit again, so that an administrator who takes
    /// the authorization back, or a session that is left, ends the unlock.
    async fn permitted(&self, caller: Caller) -> Result<Duration, ErrorCode> {
        let now = (self.clock)();
        if self.state().grants.remaining(caller, now).is_none() {
            return Err(ErrorCode::Locked);
        }
        if self.gate.permit(caller).await.is_none() {
            self.state().grants.lock(caller);
            return Err(ErrorCode::Locked);
        }
        self.state()
            .grants
            .remaining(caller, (self.clock)())
            .ok_or(ErrorCode::Locked)
    }

    async fn permitted_to_apply(&self, caller: Caller) -> Result<(), ErrorCode> {
        if self.permitted(caller).await? < APPLY_NEEDS {
            return Err(ErrorCode::Locked);
        }
        Ok(())
    }

    async fn editable(&self) -> Result<Vec<Active>, ErrorCode> {
        let mut active = self.manager.active().await.map_err(|error| {
            crate::log_warn!("host-network", "Reading the connections failed: {error}.");
            ErrorCode::HostChangeFailed
        })?;
        active.retain(Active::editable);
        Ok(active)
    }

    async fn describe(&self, caller: Caller) -> HostEditState {
        // A change that was just applied is still reported when the
        // connections cannot be read.
        let read = self.editable().await;
        let mut incomplete = read
            .as_ref()
            .map_or(true, |active| active.len() > MAX_CONNECTIONS);
        let active = read.unwrap_or_default();
        let mut connections = Vec::new();
        for active in active.iter().take(MAX_CONNECTIONS) {
            let settings = &active.profile.settings;
            let Some(id) = settings.id() else {
                incomplete = true;
                continue;
            };
            connections.push(HostConnection {
                id,
                name: settings.name(),
                interface: active.interface.clone(),
                ipv4: settings.shown(false),
                ipv6: settings.shown(true),
            });
        }
        while encoded_size(&connections) > MAX_REPLY {
            connections.pop();
            incomplete = true;
        }
        let restorable = matches!(self.store.backup(), Ok(Some(_)));
        let now = (self.clock)();
        let mut state = self.state();
        HostEditState {
            unlocked_seconds: state.grants.remaining(caller, now).map_or(0, seconds),
            connections,
            incomplete,
            pending: state.trial.as_ref().map(|trial| PendingHostEdit {
                id: trial.id.clone(),
                seconds: seconds(trial.revert_at.unwrap_or(now).saturating_sub(now)),
            }),
            restorable,
            not_restored: state.not_restored.clone(),
        }
    }

    async fn preview(
        &self,
        caller: Caller,
        changes: Vec<HostConnectionChange>,
    ) -> Result<HostEditPreview, ErrorCode> {
        if changes.is_empty() || changes.len() > MAX_CONNECTIONS {
            return Err(ErrorCode::InvalidHostChange);
        }
        let active = self.editable().await?;
        let mut preview = HostEditPreview {
            review: None,
            rows: Vec::new(),
            problems: Vec::new(),
        };
        let mut review = Review {
            id: Uuid::new_v4().to_string(),
            steps: Vec::new(),
            seen: Vec::new(),
        };
        for change in &changes {
            let id = Uuid::parse_str(&change.id).map_err(|_| ErrorCode::InvalidHostChange)?;
            let id = id.to_string();
            if review.steps.iter().any(|step| step.connection == id) {
                return Err(ErrorCode::InvalidHostChange);
            }
            let found = active
                .iter()
                .find(|active| active.profile.settings.id().as_deref() == Some(&id));
            let Some(found) = found else {
                preview.problems.push(not_editable(id, false));
                continue;
            };
            let (step, seen) = plan(&id, found, change, &mut preview);
            if !step.after.is_empty() {
                review.steps.push(step);
                review.seen.push(seen);
            }
        }
        if encoded_size(&preview) > MAX_REPLY {
            return Err(ErrorCode::InvalidHostChange);
        }
        let review = (preview.problems.is_empty() && !review.steps.is_empty()).then_some(review);
        preview.review = review.as_ref().map(|review| review.id.clone());
        self.state().grants.offer(caller, (self.clock)(), review);
        Ok(preview)
    }

    async fn apply_review(&self, review: Review) -> Result<(), ErrorCode> {
        let working = self.working.lock().await;
        let active = self.editable().await?;
        for (step, (fields, interface)) in review.steps.iter().zip(&review.seen) {
            let unchanged = active.iter().any(|active| {
                active.profile.settings.id().as_deref() == Some(&step.connection)
                    && active.profile.settings.fields() == *fields
                    && active.interface == *interface
            });
            if !unchanged {
                return Err(ErrorCode::StaleReview);
            }
        }
        if let Err(error) = self.store.journal() {
            crate::log_warn!("host-network", "The saved change cannot be read: {error}.");
            return Err(ErrorCode::HostChangeFailed);
        }
        self.try_out(&working, &review.steps, true).await
    }

    /// Puts the backed-up settings back wherever they differ. Returns the
    /// connections it could not restore. `trial` when the change must be
    /// kept to stay.
    async fn restore(&self, trial: bool) -> Result<Vec<String>, ErrorCode> {
        let working = self.working.lock().await;
        if self.state().trial.is_some() {
            return Err(ErrorCode::HostChangePending);
        }
        let restoration = restoration(self.manager.as_ref(), &self.store)
            .await
            .map_err(change_error)?
            .ok_or(ErrorCode::InvalidHostChange)?;
        if !restoration.steps.is_empty() {
            self.try_out(&working, &restoration.steps, trial).await?;
        } else {
            self.store
                .clear_journal()
                .map_err(|_| ErrorCode::HostChangeFailed)?;
        }
        if !trial {
            forget_restored(&self.store, &restoration);
        }
        self.state().not_restored = restoration.missing.clone();
        Ok(restoration.missing)
    }

    /// Applies `steps` all or none, with the way back on disk first. With
    /// `trial` they revert unless they are kept.
    async fn try_out(
        &self,
        _working: &tokio::sync::MutexGuard<'_, ()>,
        steps: &[Step],
        trial: bool,
    ) -> Result<(), ErrorCode> {
        let id = Uuid::new_v4().to_string();
        {
            // From here on Connect sees the change, so none starts during it.
            let _connect = self.connect.lock().await;
            if (self.engaged)() {
                return Err(ErrorCode::Busy);
            }
            let mut state = self.state();
            if state.trial.is_some() {
                return Err(ErrorCode::HostChangePending);
            }
            state.not_restored.clear();
            state.trial = Some(Trial {
                id: id.clone(),
                steps: steps.to_vec(),
                revert_at: None,
                blocks_until: None,
            });
        }
        let applied = apply_all(self.manager.as_ref(), &self.store, &id, steps).await;
        let mut state = self.state();
        match applied {
            Ok(()) if trial => {
                let until = (self.clock)().saturating_add(KEEP);
                if let Some(trial) = &mut state.trial {
                    trial.revert_at = Some(until);
                }
                log_steps("Applied", &id, steps);
                self.wake.notify_one();
                Ok(())
            }
            Ok(()) => {
                state.trial = None;
                self.store
                    .clear_journal()
                    .map_err(|_| ErrorCode::HostChangeFailed)?;
                log_steps("Restored", &id, steps);
                Ok(())
            }
            Err(Failed {
                error,
                undone: Some(not_restored),
            }) => {
                state.trial = None;
                state.not_restored = not_restored;
                crate::log_warn!("host-network", "The change was not applied: {error}.");
                Err(change_error(error))
            }
            Err(Failed { error, .. }) => {
                // The journal still holds the way back: keep trying it.
                if let Some(trial) = &mut state.trial {
                    trial.revert_at = Some(Duration::ZERO);
                }
                crate::log_warn!(
                    "host-network",
                    "The change failed and could not be undone yet: {error}."
                );
                self.wake.notify_one();
                Err(ErrorCode::HostChangeFailed)
            }
        }
    }

    async fn keep(&self, change: &str) -> Result<(), ErrorCode> {
        let _working = self.working.lock().await;
        let now = (self.clock)();
        let mut state = self.state();
        let waiting = state.trial.as_ref().is_some_and(|trial| {
            trial.id == change && trial.revert_at.is_some_and(|revert_at| now < revert_at)
        });
        if !waiting {
            return Err(ErrorCode::StaleReview);
        }
        // Kept only once a restart would keep it too.
        self.store.clear_journal().map_err(|error| {
            crate::log_warn!("host-network", "The change cannot be kept: {error}.");
            ErrorCode::HostChangeFailed
        })?;
        if let Some(trial) = state.trial.take() {
            log_steps("Kept", &trial.id, &trial.steps);
        }
        Ok(())
    }

    async fn revert_now(&self, change: &str) -> Result<(), ErrorCode> {
        let mut attempts = self.attempts.subscribe();
        {
            let mut state = self.state();
            let Some(trial) = state.trial.as_mut().filter(|trial| trial.id == change) else {
                return Err(ErrorCode::StaleReview);
            };
            if trial.revert_at.is_none() {
                return Err(ErrorCode::HostChangePending);
            }
            trial.revert_at = Some(Duration::ZERO);
        }
        self.wake.notify_one();
        let _ = tokio::time::timeout(REVERT_REPLY, attempts.changed()).await;
        Ok(())
    }

    /// Reverts the change that nobody kept, however often that takes.
    async fn keep_watch(self: Arc<Self>) -> Infallible {
        loop {
            let revert_at = self
                .state()
                .trial
                .as_ref()
                .and_then(|trial| trial.revert_at);
            let now = (self.clock)();
            let Some(revert_at) = revert_at else {
                self.wake.notified().await;
                continue;
            };
            if now < revert_at {
                // In short steps: timers stand still while the computer sleeps.
                let wait = (revert_at - now).min(Duration::from_secs(1));
                let _ = tokio::time::timeout(wait, self.wake.notified()).await;
                continue;
            }
            let reverted = self.revert().await;
            self.attempts.send_modify(|count| *count += 1);
            if !reverted {
                let wait = if self.patient() {
                    REVERT_RETRY
                } else {
                    REVERT_RETRY_LATER
                };
                let _ = tokio::time::timeout(wait, self.wake.notified()).await;
            }
        }
    }

    fn patient(&self) -> bool {
        let now = (self.clock)();
        self.state()
            .trial
            .as_ref()
            .and_then(|trial| trial.blocks_until)
            .is_none_or(|until| now < until)
    }

    /// One attempt to go back to the journaled settings; whether nothing is
    /// left to revert.
    async fn revert(&self) -> bool {
        let _working = self.working.lock().await;
        let _connect = self.connect.lock().await;
        let first = {
            let now = (self.clock)();
            let mut state = self.state();
            let Some(trial) = &mut state.trial else {
                return true;
            };
            trial.revert_at = Some(Duration::ZERO);
            let first = trial.blocks_until.is_none();
            trial
                .blocks_until
                .get_or_insert(now.saturating_add(REVERT_PATIENCE));
            first
        };
        // Once Connect no longer waits, a session's guard and routes come first.
        if (self.engaged)() {
            return false;
        }
        match go_back(self.manager.as_ref(), &self.store).await {
            Ok(not_restored) => {
                let mut state = self.state();
                state.trial = None;
                state.not_restored = not_restored;
                true
            }
            Err(error) => {
                if first {
                    crate::log_warn!(
                        "host-network",
                        "The change could not be reverted yet: {error}. Trying again."
                    );
                }
                false
            }
        }
    }
}

fn not_editable(connection: String, ipv6: bool) -> HostEditProblem {
    HostEditProblem {
        connection,
        ipv6,
        field: None,
        index: None,
        reason: HostEditReason::NotEditable,
    }
}

/// Validates one connection's change into its step, and adds what it changes
/// or why it cannot to `preview`.
fn plan(
    id: &str,
    active: &Active,
    change: &HostConnectionChange,
    preview: &mut HostEditPreview,
) -> (Step, (Fields, String)) {
    let settings = &active.profile.settings;
    let name = settings.name();
    let current = settings.fields();
    let mut wanted = current.clone();
    for (ipv6, edit, fields) in [
        (false, &change.ipv4, &mut wanted.ipv4),
        (true, &change.ipv6, &mut wanted.ipv6),
    ] {
        let Some(edit) = edit else { continue };
        let (Some(shown), Some(fields)) = (settings.shown(ipv6), fields.as_mut()) else {
            preview.problems.push(not_editable(id.to_owned(), ipv6));
            continue;
        };
        match validate(edit, &shown, ipv6, &active.addresses) {
            Ok(edit) => {
                preview
                    .rows
                    .extend(rows(&name, &active.interface, ipv6, &shown.values, &edit));
                *fields = fields.edited(&edit);
            }
            Err(refused) => {
                preview
                    .problems
                    .extend(refused.into_iter().map(|refusal| HostEditProblem {
                        connection: id.to_owned(),
                        ipv6,
                        field: Some(refusal.field),
                        index: refusal.index,
                        reason: refusal.reason,
                    }));
            }
        }
    }
    let (before, after) = Fields::difference(&current, &wanted);
    let step = Step {
        connection: id.to_owned(),
        before,
        after,
    };
    (step, (current, active.interface.clone()))
}

/// Why a connection is written, and what of its settings that depends on.
#[derive(Clone, Copy)]
enum Purpose<'a> {
    /// They must still be these.
    Edit(&'a Fields),
    /// Someone may have changed the connection in memory only since. While it
    /// still has what the change wrote, taking that back is ours to do.
    Revert { written: Option<&'a Fields> },
}

/// Writes `target` into a connection and onto its devices, touching neither
/// when they have it already.
async fn write(
    manager: &dyn Manager,
    id: &str,
    purpose: Purpose<'_>,
    target: &Fields,
) -> Result<(), HostError> {
    let profile = manager.profile(id).await?;
    let current = profile.settings.fields();
    let ours = match (purpose, profile.origin) {
        (_, Origin::Disk) => true,
        (Purpose::Revert { written }, Origin::Memory) => {
            written.is_some_and(|written| written.holds_in(&current))
        }
        _ => false,
    };
    if !ours {
        return Err(HostError::NotSaved);
    }
    if !profile.left_to_us(&manager.active().await?) {
        return Err(HostError::Refused);
    }
    if matches!(purpose, Purpose::Edit(expected) if !expected.holds_in(&current)) {
        return Err(HostError::Changed);
    }
    let mut settings = profile.settings;
    if !target.holds_in(&current) {
        settings.set(target).ok_or(HostError::Refused)?;
        manager.update(id, settings).await?;
        if !target.holds_in(&manager.profile(id).await?.settings.fields()) {
            return Err(HostError::Refused);
        }
    }
    manager.reapply(id, target).await
}

struct Failed {
    error: HostError,
    /// Everything is as it was before, but for the connections named. `None`
    /// while the way back is still to be tried.
    undone: Option<Vec<String>>,
}

fn storage(error: std::io::Error) -> HostError {
    crate::log_warn!("host-network", "Saving a change failed: {error}.");
    HostError::Storage
}

async fn apply_all(
    manager: &dyn Manager,
    store: &Store,
    id: &str,
    steps: &[Step],
) -> Result<(), Failed> {
    let untouched = |error| Failed {
        error,
        undone: Some(Vec::new()),
    };
    back_up(manager, store, steps).await.map_err(untouched)?;
    let journal = Journal::new(id.to_owned(), steps);
    // A failed write may still have left the file; nothing it would revert
    // has changed yet.
    store.save_journal(&journal).map_err(|error| {
        let _ = store.clear_journal();
        untouched(storage(error))
    })?;
    for step in steps {
        if let Err(error) = write(
            manager,
            &step.connection,
            Purpose::Edit(&step.before),
            &step.after,
        )
        .await
        {
            return Err(Failed {
                error,
                undone: go_back(manager, store).await.ok(),
            });
        }
    }
    Ok(())
}

/// Puts the journaled settings back and removes the journal. Returns the names
/// of the connections that keep the change.
async fn go_back(manager: &dyn Manager, store: &Store) -> Result<Vec<String>, HostError> {
    let Some(journal) = store.journal().map_err(storage)? else {
        return Ok(Vec::new());
    };
    let kept = put_back(manager, &journal).await?;
    finish_going_back(manager, store, &journal, &kept).await?;
    Ok(kept.into_values().collect())
}

/// Puts the journaled settings back. Returns the connections, with their names,
/// that are no longer the ones that were changed, so that waiting would not
/// help: see [`Purpose::Revert`]. One deleted since has nothing to put back.
async fn put_back(
    manager: &dyn Manager,
    journal: &Journal,
) -> Result<BTreeMap<String, String>, HostError> {
    let mut kept = BTreeMap::new();
    let mut result = Ok(());
    for (connection, before) in &journal.before {
        let purpose = Purpose::Revert {
            written: journal.after.get(connection),
        };
        match write(manager, connection, purpose, before).await {
            Ok(()) => crate::log_info!(
                "host-network",
                "{}",
                change_line("Reverted", &journal.id, connection, before)
            ),
            Err(HostError::Gone) => {}
            Err(HostError::NotSaved) => match manager.profile(connection).await {
                Ok(profile) => {
                    crate::log_warn!(
                        "host-network",
                        "{}",
                        change_line("Could not revert", &journal.id, connection, before)
                    );
                    kept.insert(connection.clone(), profile.settings.name());
                }
                Err(HostError::Gone) => {}
                Err(error) => result = Err(error),
            },
            Err(error) => result = Err(error),
        }
    }
    result.map(|()| kept)
}

/// The change is over: nothing of it is left to put back but what `kept` names,
/// whose originals stay for a restore.
async fn finish_going_back(
    manager: &dyn Manager,
    store: &Store,
    journal: &Journal,
    kept: &BTreeMap<String, String>,
) -> Result<(), HostError> {
    store.clear_journal().map_err(storage)?;
    let reverted = journal.before.keys().filter(|id| !kept.contains_key(*id));
    if let Err(error) = forget_reverted(manager, store, reverted).await {
        crate::log_warn!(
            "host-network",
            "The change was reverted, but a copy of the original settings stays: {error}."
        );
    }
    Ok(())
}

/// Drops the originals of reverted connections that have them again: no edit
/// is left to undo.
async fn forget_reverted(
    manager: &dyn Manager,
    store: &Store,
    reverted: impl Iterator<Item = &String>,
) -> Result<(), HostError> {
    let Some(mut backup) = store.backup().map_err(storage)? else {
        return Ok(());
    };
    let saved = backup.connections.len();
    for id in reverted {
        let Some(original) = backup.connections.get(id) else {
            continue;
        };
        // One that is gone may hold an earlier edit that was kept.
        let original_again = match manager.profile(id).await {
            Ok(profile) => profile.settings.fields() == original.fields,
            Err(HostError::Gone) => false,
            Err(error) => return Err(error),
        };
        if original_again {
            backup.connections.remove(id);
        }
    }
    if backup.connections.is_empty() {
        store.clear_backup().map_err(storage)
    } else if backup.connections.len() < saved {
        store.save_backup(&backup).map_err(storage)
    } else {
        Ok(())
    }
}

/// Saves the settings of each connection from before its first edit. A later
/// edit only adds connections, so an entry is never overwritten.
async fn back_up(manager: &dyn Manager, store: &Store, steps: &[Step]) -> Result<(), HostError> {
    let saved = store.backup().map_err(storage)?;
    let new: Vec<&str> = steps
        .iter()
        .map(|step| step.connection.as_str())
        .filter(|id| {
            !saved
                .as_ref()
                .is_some_and(|backup| backup.connections.contains_key(*id))
        })
        .collect();
    if new.is_empty() {
        return Ok(());
    }
    let mut backup = match saved {
        Some(backup) => backup,
        None => Backup::new(manager.routing().await),
    };
    for id in new {
        let profile = manager.profile(id).await.map_err(|error| match error {
            HostError::Gone => HostError::Changed,
            error => error,
        })?;
        backup
            .connections
            .insert(id.to_owned(), Original::of(&profile.settings));
    }
    store.save_backup(&backup).map_err(storage)
}

struct Restoration {
    steps: Vec<Step>,
    /// Names of edited connections that are gone, cannot be edited any more, or
    /// no longer configure an IP version whose originals are saved.
    missing: Vec<String>,
}

/// `None` when nothing was ever backed up.
async fn restoration(
    manager: &dyn Manager,
    store: &Store,
) -> Result<Option<Restoration>, HostError> {
    let Some(backup) = store.backup().map_err(storage)? else {
        return Ok(None);
    };
    let profiles = manager.profiles().await?;
    let active = manager.active().await?;
    let mut restoration = Restoration {
        steps: Vec::new(),
        missing: Vec::new(),
    };
    for (id, original) in backup.connections {
        let profile = profiles
            .iter()
            .find(|profile| profile.settings.id().as_deref() == Some(&id));
        let complete = match profile {
            None => false,
            Some(profile) => {
                let current = profile.settings.fields();
                let (before, after) = Fields::difference(&current, &original.fields);
                // What memory holds does not tell what is on disk.
                let restored =
                    profile.writable(&active) || after.is_empty() && profile.origin == Origin::Disk;
                if restored && !after.is_empty() {
                    restoration.steps.push(Step {
                        connection: id,
                        before,
                        after,
                    });
                }
                restored && !original.fields.lost_version(&current)
            }
        };
        if !complete && restoration.missing.len() < MAX_REPORTED {
            restoration.missing.push(original.name);
        }
    }
    Ok(Some(restoration))
}

/// The backup has served once root restored all of it: a later edit starts a
/// new one, and purging the package has nothing left to keep.
fn forget_restored(store: &Store, restoration: &Restoration) {
    if restoration.missing.is_empty()
        && let Err(error) = store.clear_backup()
    {
        crate::log_warn!(
            "host-network",
            "The original settings were restored, but their copy stays: {error}."
        );
    }
}

/// The same change has the same ID in every line about it.
fn change_line(done: &str, change: &str, connection: &str, fields: &Fields) -> String {
    format!(
        "{done} change {change}, connection {connection}: {}.",
        fields.kinds()
    )
}

fn log_steps(done: &str, change: &str, steps: &[Step]) {
    for step in steps {
        crate::log_info!(
            "host-network",
            "{}",
            change_line(done, change, &step.connection, &step.after)
        );
    }
}

fn failed(error: HostError) -> String {
    format!("The connections were not restored: {error}.")
}

/// Reverts the change that nobody kept, under the same conditions as
/// [`restore_directly`].
pub(crate) async fn revert_directly(state: &Path) -> Result<(), String> {
    revert_unattended(&NetworkManager, &Store::new(state, 0)).await
}

/// The previous settings of a connection that keeps the change stay on disk:
/// after this no controller may be there to tell of it.
async fn revert_unattended(manager: &dyn Manager, store: &Store) -> Result<(), String> {
    let Some(journal) = store.journal().map_err(|error| failed(storage(error)))? else {
        return Ok(());
    };
    let kept = put_back(manager, &journal).await.map_err(failed)?;
    if !kept.is_empty() {
        let names: Vec<String> = kept.into_values().collect();
        return Err(format!("Not restored: {}.", names.join(", ")));
    }
    finish_going_back(manager, store, &journal, &kept)
        .await
        .map_err(failed)
}

/// `mastervpn-service restore-host-network` while no controller runs. The
/// caller holds the controller's locks and made sure that no session is saved.
pub(crate) async fn restore_directly(state: &Path) -> Result<Vec<String>, String> {
    restore_unattended(&NetworkManager, &Store::new(state, 0)).await
}

async fn restore_unattended(manager: &dyn Manager, store: &Store) -> Result<Vec<String>, String> {
    // An unreadable change is replaced by the backup's settings below.
    let unkept = matches!(store.journal(), Ok(Some(_)));
    let mut not_restored = if unkept {
        go_back(manager, store).await.map_err(failed)?
    } else {
        Vec::new()
    };
    let Some(restoration) = restoration(manager, store).await.map_err(failed)? else {
        // Reverting the only edit there was restored everything.
        return if unkept {
            Ok(not_restored)
        } else {
            Err("MasterVPN has not edited this computer's connections.".into())
        };
    };
    let id = Uuid::new_v4().to_string();
    apply_all(manager, store, &id, &restoration.steps)
        .await
        .map_err(|failure| failed(failure.error))?;
    store
        .clear_journal()
        .map_err(|error| failed(storage(error)))?;
    log_steps("Restored", &id, &restoration.steps);
    forget_restored(store, &restoration);
    for name in restoration.missing {
        if !not_restored.contains(&name) {
            not_restored.push(name);
        }
    }
    Ok(not_restored)
}

#[cfg(test)]
mod tests;

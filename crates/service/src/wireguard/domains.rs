//! Per-session domain-rule state, shared by the DNS forwarder, the Linux
//! backend's route and guard checks, and status snapshots.
//!
//! The learned sets record the *intended* state: the forwarder records an
//! answer's new addresses under the lock, then installs them (one nft batch
//! and a route batch for every answer waiting) without holding it. While any
//! recorded change is not yet installed, or an expired address is being
//! removed, [`DomainState::generation`] is odd. Readers either use that
//! seqlock-style counter or [`DomainState::lock`], which only returns once
//! nothing is in flight, so a check never sees an address recorded but not
//! yet installed (or removed from the sets but still in the kernel).
use super::firewall::DomainElements;
use mastervpn_core::{
    connection::model::DomainActivity,
    domain::{Aliases, Carriable, DomainExit, DomainRules, Learned},
    policy::RoutePlan,
};
use std::{
    net::IpAddr,
    sync::{
        Arc, OnceLock, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, MutexGuard, watch};

/// [`DomainState::lock`] stops waiting for in-flight installs after this, so
/// a stuck install cannot stall the health check forever; it then sees the
/// intended state, and a mismatch fails verification (fail closed).
const SETTLE_LIMIT: Duration = Duration::from_secs(30);

pub(crate) struct DomainState {
    rules: DomainRules,
    routes: RoutePlan,
    carriable: OnceLock<Carriable>,
    learned: Mutex<Learned>,
    /// Never held across an await, so unruled queries do not wait behind an
    /// address being installed or verified.
    aliases: std::sync::Mutex<Aliases>,
    /// Odd while `active` > 0; see [`DomainState::generation`].
    generation: watch::Sender<u64>,
    /// Changes recorded but not yet settled (installed or removed).
    active: std::sync::Mutex<usize>,
    tunnel: AtomicU32,
    direct: AtomicU32,
    withheld: AtomicU32,
}

/// One change to the learned sets, from recording until its installation (or
/// removal) finished. The generation stays odd while any change is alive.
pub(super) struct Change {
    state: Arc<DomainState>,
}

impl Drop for Change {
    fn drop(&mut self) {
        let mut active = self
            .state
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *active -= 1;
        if *active == 0 {
            self.state
                .generation
                .send_modify(|generation| *generation += 1);
        }
    }
}

/// Learned routes the session table must hold besides the static plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct LearnedRoutes {
    /// Host routes through the tunnel.
    pub tunnel: Vec<IpAddr>,
    /// Host `throw` routes: the lookup falls through to the main table.
    pub direct: Vec<IpAddr>,
}

impl DomainState {
    /// `carriable` is known up front for WireGuard; OpenVPN sets it once the
    /// server assigns tunnel addresses.
    pub fn new(rules: DomainRules, routes: RoutePlan, carriable: Option<Carriable>) -> Arc<Self> {
        let state = Self {
            rules,
            routes,
            carriable: OnceLock::new(),
            learned: Mutex::new(Learned::default()),
            aliases: std::sync::Mutex::default(),
            generation: watch::Sender::new(0),
            active: std::sync::Mutex::new(0),
            tunnel: AtomicU32::new(0),
            direct: AtomicU32::new(0),
            withheld: AtomicU32::new(0),
        };
        if let Some(carriable) = carriable {
            let _ = state.carriable.set(carriable);
        }
        Arc::new(state)
    }

    pub fn rules(&self) -> &DomainRules {
        &self.rules
    }

    pub fn routes(&self) -> &RoutePlan {
        &self.routes
    }

    /// The exit ruling `name`: a pattern, or a ruled name's CNAME target.
    pub fn exit_for(&self, name: &str) -> Option<DomainExit> {
        self.rules.exit_for(name).or_else(|| {
            self.aliases
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .exit_for(name)
        })
    }

    /// Ties an answer's CNAME targets to `exit`; `false` when one did not fit.
    pub fn remember(&self, exit: DomainExit, names: &[String]) -> bool {
        self.aliases
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(exit, names)
    }

    pub fn set_carriable(&self, carriable: Carriable) {
        let _ = self.carriable.set(carriable);
    }

    /// Until the tunnel's addresses are known nothing can be carried, so
    /// tunnel-ruled answers are withheld rather than sent direct.
    pub fn carriable(&self) -> Carriable {
        self.carriable
            .get()
            .cloned()
            .unwrap_or_else(|| Carriable::new(&[], Some(Vec::new())))
    }

    /// The learned sets, settled: waits (holding the lock, so no new change
    /// can start) until every recorded change is installed, so the guard
    /// matches the kernel for as long as it is held. Waits at most
    /// [`SETTLE_LIMIT`]. Holders block ruled DNS answers with new addresses;
    /// slow checks should prefer the [`generation`](Self::generation)
    /// protocol.
    pub async fn lock(&self) -> MutexGuard<'_, Learned> {
        let learned = self.learned.lock().await;
        let _ = tokio::time::timeout(SETTLE_LIMIT, self.settled()).await;
        learned
    }

    /// The forwarder's lock: no wait for installs in flight. Record changes
    /// only within a [`Change`] begun under it.
    pub(super) async fn lock_unsettled(&self) -> MutexGuard<'_, Learned> {
        self.learned.lock().await
    }

    /// Starts a change to the learned sets; call with the lock held, before
    /// recording, and keep the guard until the change is installed.
    pub(super) fn begin(self: &Arc<Self>) -> Change {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        if *active == 0 {
            self.generation.send_modify(|generation| *generation += 1);
        }
        *active += 1;
        Change {
            state: self.clone(),
        }
    }

    /// A seqlock-style version of the learned sets and their installation.
    ///
    /// - **Odd** while a change is in progress: from recording an answer's new
    ///   addresses until their nft elements and routes are installed (or the
    ///   install failed), and from forgetting expired or evicted addresses
    ///   until their routes and elements are removed.
    /// - **Even** when the learned sets match what was installed.
    /// - Strictly increases across changes: two equal even reads mean no
    ///   change happened in between. Overlapping changes share one odd span.
    ///
    /// TTL refreshes and the withheld counter are not changes.
    ///
    /// Reader protocol (no lock held across slow work):
    /// 1. `let before = state.generation()`; if odd, [`settled`](Self::settled)
    ///    and retry.
    /// 2. Copy the learned sets under [`lock_unsettled`](Self::lock_unsettled)
    ///    (or [`lock`](Self::lock)) briefly.
    /// 3. List nft / dump routes without the lock.
    /// 4. If `state.generation() != before`, the listing may mix states:
    ///    retry. Otherwise the comparison is consistent.
    pub(super) fn generation(&self) -> u64 {
        *self.generation.borrow()
    }

    /// Runs a slow `read` (an nft listing, a route dump) against a copy of
    /// the learned sets without holding the lock across it, so ruled DNS
    /// answers are not held up meanwhile. A read that overlapped a change is
    /// repeated; the last attempt holds the settled lock throughout.
    pub(super) async fn read_consistent<T, F, Fut>(
        &self,
        mut read: F,
    ) -> Result<T, super::EngineError>
    where
        F: FnMut(Learned) -> Fut,
        Fut: std::future::Future<Output = Result<T, super::EngineError>>,
    {
        for _ in 0..2 {
            let _ = tokio::time::timeout(Duration::from_secs(2), self.settled()).await;
            let before = self.generation();
            if before % 2 == 1 {
                continue;
            }
            let copy = self.learned.lock().await.clone();
            let result = read(copy).await;
            if self.generation() == before {
                return result;
            }
        }
        let learned = self.lock().await;
        read(learned.clone()).await
    }

    /// Waits until no change is in progress (the generation is even).
    pub(super) async fn settled(&self) {
        let mut receiver = self.generation.subscribe();
        let _ = receiver.wait_for(|generation| generation % 2 == 0).await;
    }

    /// Call with the lock held after recording, so snapshots stay current.
    pub fn publish(&self, learned: &Learned) {
        let count = |value: usize| u32::try_from(value).unwrap_or(u32::MAX);
        self.tunnel
            .store(count(learned.tunnel().len()), Ordering::Relaxed);
        self.direct
            .store(count(learned.direct().len()), Ordering::Relaxed);
        self.withheld.store(
            u32::try_from(learned.refused()).unwrap_or(u32::MAX),
            Ordering::Relaxed,
        );
    }

    pub fn activity(&self) -> DomainActivity {
        DomainActivity {
            patterns: u32::try_from(self.rules.tunnel().len() + self.rules.direct().len())
                .unwrap_or(u32::MAX),
            tunnel_addresses: self.tunnel.load(Ordering::Relaxed),
            direct_addresses: self.direct.load(Ordering::Relaxed),
            withheld: self.withheld.load(Ordering::Relaxed),
        }
    }
}

pub(super) fn elements(learned: &Learned) -> DomainElements {
    DomainElements {
        tunnel: learned.protected().copied().collect(),
        direct: learned.direct().iter().copied().collect(),
    }
}

pub(super) fn learned_routes(learned: &Learned) -> LearnedRoutes {
    LearnedRoutes {
        tunnel: learned.tunnel().iter().copied().collect(),
        direct: learned.direct().iter().copied().collect(),
    }
}

/// Loopback addresses a forwarder may use; never resolved's own 127.0.0.53/54.
pub(super) const FORWARDER_RANGE: [u8; 2] = [127, 77];

/// A fresh per-session loopback address for the forwarder. Nothing off this
/// computer can reach 127.0.0.0/8, and systemd-resolved accepts it as a
/// per-link server (experiments/domain-rules: a listener on the tunnel's own
/// address sees resolved's queries arrive tagged with the tunnel's interface,
/// so it could tell them from a peer's only by source address).
pub(super) fn forwarder_address() -> IpAddr {
    let bytes = uuid::Uuid::new_v4().into_bytes();
    let host = 1 + bytes[1] % 254;
    IpAddr::V4(std::net::Ipv4Addr::new(
        FORWARDER_RANGE[0],
        FORWARDER_RANGE[1],
        bytes[0],
        host,
    ))
}

pub(super) fn is_forwarder_address(address: IpAddr) -> bool {
    matches!(address, IpAddr::V4(value)
        if value.octets()[..2] == FORWARDER_RANGE && !matches!(value.octets()[3], 0 | 255))
}

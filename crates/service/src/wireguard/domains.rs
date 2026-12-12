//! Per-session domain-rule state, shared by the DNS forwarder, the Linux
//! backend's route and guard checks, and status snapshots.
//!
//! One lock orders everything that touches learned addresses: the forwarder
//! holds it while installing an answer's addresses and recording them, and
//! route/guard verification holds it while comparing kernel state, so a check
//! never sees an address installed but not yet recorded.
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
};
use tokio::sync::{Mutex, MutexGuard};

pub(crate) struct DomainState {
    rules: DomainRules,
    routes: RoutePlan,
    carriable: OnceLock<Carriable>,
    learned: Mutex<Learned>,
    /// Never held across an await, so unruled queries do not wait behind an
    /// address being installed or verified.
    aliases: std::sync::Mutex<Aliases>,
    tunnel: AtomicU32,
    direct: AtomicU32,
    withheld: AtomicU32,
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

    pub async fn lock(&self) -> MutexGuard<'_, Learned> {
        self.learned.lock().await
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

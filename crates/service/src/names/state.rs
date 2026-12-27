//! Per-session domain-rule state, shared by the DNS forwarder, each
//! platform's route and guard checks, and status snapshots.
//!
//! The learned sets record the *intended* state: the forwarder records an
//! answer's new addresses under the lock, then installs them (one nft batch
//! and a route batch for every answer waiting) without holding it. While any
//! recorded change is not yet installed, or an expired address is being
//! removed, [`DomainState::generation`] is odd. Readers either use that
//! seqlock-style counter or [`DomainState::lock`], which only returns once
//! nothing is in flight, so a check never sees an address recorded but not
//! yet installed (or removed from the sets but still in the kernel).
use crate::other_vpns::OtherVpns;
use mastervpn_core::{
    connection::model::{AddedResolverActivity, DomainActivity, ResolverActivity, SessionDns},
    domain::{
        Aliases, AutomaticNames, Carriable, DomainExit, DomainRules, Learned, RememberedNames,
        lookup::{LookupError, LookupRoutes, LookupTarget},
        reverse_network,
    },
    model::DnsChoice,
    other_vpn::registry_name,
    policy::RoutePlan,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{
        Arc, OnceLock, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, MutexGuard, watch};

/// [`DomainState::lock`] stops waiting for in-flight installs after this, so
/// a stuck install cannot stall the health check forever; it then sees the
/// intended state, and a mismatch fails verification (fail closed).
const SETTLE_LIMIT: Duration = Duration::from_secs(30);

/// How a session looks up names, fixed when it starts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LookupPolicy {
    /// Names whose traffic goes direct use this computer's own DNS servers.
    pub split: bool,
    /// Refuse well-known DNS-over-HTTPS hosts.
    pub block_app_dns: bool,
    /// Resolvers the user added, and the names wired to a resolver.
    pub routes: LookupRoutes,
}

impl LookupPolicy {
    pub fn from_choice(choice: &DnsChoice) -> Result<Self, LookupError> {
        Ok(Self {
            split: choice.split,
            block_app_dns: choice.block_app_dns,
            routes: LookupRoutes::compile(choice)?,
        })
    }

    /// Whether lookups need the forwarder even without domain rules.
    pub fn needs_forwarder(&self) -> bool {
        self.split || self.block_app_dns || !self.routes.is_empty()
    }

    /// Whether the forwarder may ask any DNS server around the tunnel, so
    /// the guard needs its set of them.
    pub fn asks_direct(&self) -> bool {
        self.split || self.routes.servers(DomainExit::Direct).next().is_some()
    }
}

/// Domains the tunnel's link takes besides the root.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LinkDomains {
    /// In the order they are kept when there are too many.
    pub names: Vec<String>,
    /// Those of this computer's search domains that may complete a single
    /// word on the tunnel's link: this computer's own DNS servers answer it.
    pub completing: Vec<String>,
}

/// Why a resolver answers a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Chosen {
    /// The name's traffic decides.
    Traffic,
    /// The map wires the name, or a name that led to it.
    Wire,
    /// The map wires everything else.
    Fallback,
}

/// Who answers one query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Lookup {
    pub target: LookupTarget,
    pub chosen: Chosen,
}

/// The exit ruling a name's answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ruling {
    pub exit: DomainExit,
    /// A domain the VPN server pushed, or a name it led to: only local
    /// addresses are placed; the selection decides public ones.
    pub local_only: bool,
}

impl From<DomainExit> for Ruling {
    fn from(exit: DomainExit) -> Self {
        Self {
            exit,
            local_only: false,
        }
    }
}

/// CNAME targets, by the kind of ruling that led to them.
#[derive(Default)]
struct AliasTables {
    ruled: Aliases,
    /// Targets of pushed domains: local-only tunnel.
    pushed: Aliases,
}

impl AliasTables {
    /// A name both exits lead to uses the tunnel, however narrowly.
    fn ruling(&self, name: &str) -> Option<Ruling> {
        match (self.ruled.exit_for(name), self.pushed.exit_for(name)) {
            (Some(DomainExit::Tunnel), _) => Some(DomainExit::Tunnel.into()),
            (_, Some(exit)) => Some(Ruling {
                exit,
                local_only: true,
            }),
            (exit, None) => exit.map(Ruling::from),
        }
    }
}

/// One of this computer's own DNS servers, reached through `index`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DirectServer {
    pub address: IpAddr,
    pub index: u32,
    pub interface: String,
}

/// Answered and failed queries, for status: per DNS server of the VPN and of
/// this computer, and per resolver the user added.
#[derive(Default)]
struct Counters {
    tunnel: BTreeMap<IpAddr, (u32, u32)>,
    direct: BTreeMap<IpAddr, (u32, u32)>,
    added: BTreeMap<usize, (u32, u32)>,
    blocked: u32,
}

/// What a refresh of the servers asked around the tunnel changes in the
/// guard: `add` before the new servers are used, `remove` after.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DirectChange {
    pub add: Vec<IpAddr>,
    pub remove: Vec<IpAddr>,
}

pub(crate) struct DomainState {
    rules: DomainRules,
    routes: RoutePlan,
    lookup: LookupPolicy,
    automatic: RwLock<AutomaticNames>,
    /// The VPN's domains came from its server, not from the profile.
    vpn_names_pushed: AtomicBool,
    /// The sources `automatic` is built from: (VPN, this computer).
    automatic_sources: std::sync::Mutex<(Vec<String>, Vec<String>)>,
    /// The tunnel's DNS servers, once known.
    tunnel_servers: RwLock<Vec<IpAddr>>,
    /// This computer's own DNS servers; empty when none were found.
    direct_servers: RwLock<Vec<DirectServer>>,
    /// The added direct resolvers' servers that are reachable now, each with
    /// the physical interface that leads to it.
    added_direct: RwLock<Vec<(IpAddr, u32)>>,
    /// CNAME targets of names wired to a resolver inside the tunnel, which
    /// answers them too: a caching system resolver may ask for them by name.
    tied: std::sync::Mutex<RememberedNames<LookupTarget>>,
    counters: std::sync::Mutex<Counters>,
    carriable: OnceLock<Carriable>,
    other_vpns: OnceLock<Arc<OtherVpns>>,
    learned: Mutex<Learned>,
    /// Never held across an await, so unruled queries do not wait behind an
    /// address being installed or verified.
    aliases: std::sync::Mutex<AliasTables>,
    /// Odd while `active` > 0; see [`DomainState::generation`].
    generation: watch::Sender<u64>,
    /// Changes recorded but not yet settled (installed or removed).
    active: std::sync::Mutex<usize>,
    tunnel: AtomicU32,
    direct: AtomicU32,
    retired: AtomicU32,
    withheld: AtomicU32,
    /// What stands for the addresses a phone sends into its tunnel. Here, so
    /// that it lasts as long as what was learned, and no longer.
    #[cfg(mobile)]
    translation: crate::mobile::translation::Translation,
    /// What a phone's tunnel can carry now. Unlike a desktop's, a session of its
    /// goes on when the server assigns other addresses to a later attempt.
    #[cfg(mobile)]
    carried_now: RwLock<Option<Carriable>>,
}

/// One change to the learned sets, from recording until its installation (or
/// removal) finished. The generation stays odd while any change is alive.
pub(crate) struct Change {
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
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct LearnedRoutes {
    /// Host routes through the tunnel.
    pub tunnel: Vec<IpAddr>,
    /// Host `throw` routes: the lookup falls through to the main table.
    pub direct: Vec<IpAddr>,
}

/// Whether `name` is `domain`, which is in lower case, or below it.
fn lies_in(name: &str, domain: &str) -> bool {
    name.to_ascii_lowercase()
        .strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

impl DomainState {
    /// `carriable` is known up front for WireGuard; OpenVPN sets it once the
    /// server assigns tunnel addresses.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn new(rules: DomainRules, routes: RoutePlan, carriable: Option<Carriable>) -> Arc<Self> {
        Self::with_lookup(rules, routes, carriable, LookupPolicy::default())
    }

    pub fn with_lookup(
        rules: DomainRules,
        routes: RoutePlan,
        carriable: Option<Carriable>,
        lookup: LookupPolicy,
    ) -> Arc<Self> {
        let state = Self {
            rules,
            routes,
            lookup,
            automatic: RwLock::default(),
            vpn_names_pushed: AtomicBool::new(false),
            automatic_sources: std::sync::Mutex::default(),
            tunnel_servers: RwLock::default(),
            direct_servers: RwLock::default(),
            added_direct: RwLock::default(),
            tied: std::sync::Mutex::default(),
            counters: std::sync::Mutex::default(),
            carriable: OnceLock::new(),
            other_vpns: OnceLock::new(),
            learned: Mutex::new(Learned::default()),
            aliases: std::sync::Mutex::default(),
            generation: watch::Sender::new(0),
            active: std::sync::Mutex::new(0),
            tunnel: AtomicU32::new(0),
            direct: AtomicU32::new(0),
            retired: AtomicU32::new(0),
            withheld: AtomicU32::new(0),
            #[cfg(mobile)]
            translation: Default::default(),
            #[cfg(mobile)]
            carried_now: RwLock::default(),
        };
        if let Some(carriable) = carriable {
            let _ = state.carriable.set(carriable);
        }
        Arc::new(state)
    }

    #[cfg(mobile)]
    pub(crate) fn translation(&self) -> &crate::mobile::translation::Translation {
        &self.translation
    }

    pub fn rules(&self) -> &DomainRules {
        &self.rules
    }

    pub fn routes(&self) -> &RoutePlan {
        &self.routes
    }

    /// The ruling that places `name`'s answers: a user pattern, a domain the
    /// VPN assigned, or a ruled name's CNAME target. This computer's own
    /// search domains choose a DNS server but place nothing.
    pub fn ruling(&self, name: &str) -> Option<Ruling> {
        self.rules
            .exit_for(name)
            .map(Ruling::from)
            .or_else(|| {
                self.automatic
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .exit_for(name)
                    .filter(|exit| *exit == DomainExit::Tunnel)
                    .map(|exit| Ruling {
                        exit,
                        local_only: self.vpn_names_pushed.load(Ordering::Relaxed),
                    })
            })
            .or_else(|| self.alias_ruling(name))
    }

    fn alias_ruling(&self, name: &str) -> Option<Ruling> {
        self.aliases
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ruling(name)
    }

    pub fn lookup(&self) -> &LookupPolicy {
        &self.lookup
    }

    /// Who answers a query for `name` (lowercase; `None` when it has no text
    /// form). The first match wins: the longest name on the map, an automatic
    /// domain, a wired or ruled name's CNAME target, the route of a reverse
    /// lookup's address, then "everything else". What the map does not wire
    /// to a resolver follows its traffic; without split DNS that is always
    /// the tunnel's DNS.
    pub async fn lookup_for(&self, name: Option<&str>) -> Lookup {
        let follow = |exit: DomainExit| Lookup {
            target: match exit {
                DomainExit::Direct if self.lookup.split => LookupTarget::Network,
                _ => LookupTarget::Tunnel,
            },
            chosen: Chosen::Traffic,
        };
        let wire = |target| Lookup {
            target,
            chosen: Chosen::Wire,
        };
        let fallback = self.lookup.routes.fallback();
        if let Some(name) = name {
            match self.lookup.routes.wired(&self.rules, name) {
                Some(Some(target)) => return wire(target),
                Some(None) => {
                    return follow(self.rules.exit_for(name).unwrap_or(DomainExit::Tunnel));
                }
                None => {}
            }
            let automatic = self
                .automatic
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .exit_for(name);
            if let Some(exit) = automatic {
                return follow(exit);
            }
            if let Some(target) = self.tied().get(name) {
                return wire(target);
            }
            if let Some(ruling) = self.alias_ruling(name) {
                return follow(ruling.exit);
            }
            if let Some(network) = reverse_network(name) {
                let exit = self.reverse_exit(network).await;
                if exit == DomainExit::Tunnel || fallback.is_none() {
                    return follow(exit);
                }
            }
        }
        match fallback {
            Some(target) => Lookup {
                target,
                chosen: Chosen::Fallback,
            },
            None if self.routes.everything_else_tunneled() => follow(DomainExit::Tunnel),
            None => follow(DomainExit::Direct),
        }
    }

    fn tied(&self) -> std::sync::MutexGuard<'_, RememberedNames<LookupTarget>> {
        self.tied.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ties the CNAME targets of a wired name to its resolver until at least
    /// `deadline`, unless the map holds them itself. Only for resolvers inside the tunnel: one outside
    /// it could claim any name by answering with it. `false` when a target
    /// did not fit.
    pub fn tie(&self, target: LookupTarget, names: &[String], deadline: Instant) -> bool {
        let now = Instant::now();
        let mut tied = self.tied();
        for name in names {
            if self.lookup.routes.wired(&self.rules, name).is_some() {
                continue;
            }
            if !tied.insert(name, target, deadline, now) {
                return false;
            }
        }
        true
    }

    /// A reverse lookup follows its address: the tunnel when any of it is
    /// routed or learned through the tunnel, so a range spanning both exits
    /// uses the tunnel.
    async fn reverse_exit(&self, network: ipnet::IpNet) -> DomainExit {
        let routed = self
            .routes
            .destinations()
            .iter()
            .any(|route| route.contains(&network) || network.contains(route));
        let learned = routed
            || self
                .learned
                .lock()
                .await
                .protected()
                .any(|address| network.contains(address));
        if learned {
            DomainExit::Tunnel
        } else {
            DomainExit::Direct
        }
    }

    /// Domains the VPN server pushed; their names use the tunnel, which
    /// carries only their local addresses.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn set_vpn_names(&self, names: Vec<String>) {
        self.set_automatic_vpn(names, true);
    }

    /// Domains the user's own profile names; their names use the tunnel.
    pub fn set_profile_names(&self, names: Vec<String>) {
        self.set_automatic_vpn(names, false);
    }

    fn set_automatic_vpn(&self, names: Vec<String>, pushed: bool) {
        let mut sources = self
            .automatic_sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        sources.0 = names;
        self.vpn_names_pushed.store(pushed, Ordering::Relaxed);
        *self
            .automatic
            .write()
            .unwrap_or_else(PoisonError::into_inner) = AutomaticNames::new(&sources.0, &sources.1);
    }

    /// The domains the forwarder accepts besides the root, for the tunnel's
    /// link: those other VPNs claim, then under split DNS this computer's
    /// search domains.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub async fn link_domains(&self) -> LinkDomains {
        let mut names: Vec<String> = self
            .other_vpns
            .get()
            .iter()
            .flat_map(|others| others.link_domains())
            .cloned()
            .collect();
        if !self.lookup.split {
            return LinkDomains {
                names,
                completing: Vec::new(),
            };
        }
        let network = self
            .automatic
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .network()
            .iter()
            .map(|pattern| pattern.name().to_owned())
            .collect::<Vec<_>>();
        let mut completing = Vec::new();
        for name in &network {
            if self.left_to_the_network(name).await {
                completing.push(name.clone());
            }
        }
        names.extend(network);
        LinkDomains { names, completing }
    }

    /// Whether every name under `domain`, one of this computer's search
    /// domains, is asked of this computer's own DNS servers: nothing in it is
    /// the VPN's, another VPN's, ruled into the tunnel or wired to another
    /// resolver, and it is no registry's.
    async fn left_to_the_network(&self, domain: &str) -> bool {
        // No hostname has this label, so no pattern names it.
        let any_name = format!("_.{domain}");
        if registry_name(domain)
            || self.other_vpn_servers(&any_name).is_some()
            || self.lookup_for(Some(&any_name)).await.target != LookupTarget::Network
        {
            return false;
        }
        let within = |name: &str| lies_in(name, domain);
        let automatic = self
            .automatic
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let mut elsewhere = self
            .rules
            .tunnel()
            .iter()
            .chain(automatic.vpn())
            .chain(self.lookup.routes.wired_elsewhere());
        let mut others = self
            .other_vpns
            .get()
            .into_iter()
            .flat_map(|others| others.link_domains());
        !elsewhere.any(|pattern| within(pattern.name())) && !others.any(|name| within(name))
    }

    /// This computer's own search domains; their names go direct. Ignored
    /// without split DNS. Returns whether they changed.
    pub fn set_network_names(&self, names: Vec<String>) -> bool {
        if !self.lookup.split {
            return false;
        }
        let mut sources = self
            .automatic_sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if sources.1 == names {
            return false;
        }
        sources.1 = names;
        *self
            .automatic
            .write()
            .unwrap_or_else(PoisonError::into_inner) = AutomaticNames::new(&sources.0, &sources.1);
        true
    }

    pub fn set_tunnel_servers(&self, servers: &[IpAddr]) {
        *self
            .tunnel_servers
            .write()
            .unwrap_or_else(PoisonError::into_inner) = servers.to_vec();
    }

    pub fn tunnel_servers(&self) -> Vec<IpAddr> {
        self.tunnel_servers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Every resolver asked through a tunnel whose own servers are `own`.
    #[cfg(any(windows, target_os = "macos", test))]
    pub fn tunnel_resolvers(&self, own: &[IpAddr]) -> Vec<IpAddr> {
        let mut servers = own.to_vec();
        servers.extend(self.lookup.routes.servers(DomainExit::Tunnel));
        servers
    }

    /// Replaces this computer's own DNS servers. The caller updates the
    /// guard's set first, so no query reaches a server it does not allow.
    pub fn set_direct_servers(&self, servers: Vec<DirectServer>) {
        *self
            .direct_servers
            .write()
            .unwrap_or_else(PoisonError::into_inner) = servers;
    }

    pub fn direct_servers(&self) -> Vec<DirectServer> {
        self.direct_servers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Replaces the interfaces the added direct resolvers are reached
    /// through; ordered like [`set_direct_servers`](Self::set_direct_servers).
    pub fn set_added_direct(&self, servers: Vec<(IpAddr, u32)>) {
        *self
            .added_direct
            .write()
            .unwrap_or_else(PoisonError::into_inner) = servers;
    }

    pub fn added_direct(&self) -> Vec<(IpAddr, u32)> {
        self.added_direct
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Every DNS server the forwarder may ask around the tunnel now.
    pub fn direct_addresses(&self) -> BTreeSet<IpAddr> {
        let network = self.direct_servers();
        network
            .iter()
            .map(|server| server.address)
            .chain(self.added_direct().iter().map(|(address, _)| *address))
            .collect()
    }

    /// What the guard's set of those servers changes when they become
    /// `servers` and `added`. One listed by both leaves with the last.
    pub fn direct_change(&self, servers: &[DirectServer], added: &[(IpAddr, u32)]) -> DirectChange {
        let now: BTreeSet<IpAddr> = servers
            .iter()
            .map(|server| server.address)
            .chain(added.iter().map(|(address, _)| *address))
            .collect();
        let before = self.direct_addresses();
        DirectChange {
            add: now.difference(&before).copied().collect(),
            remove: before.difference(&now).copied().collect(),
        }
    }

    /// Counts a lookup answered "no such name" by the map or the options.
    pub fn count_blocked(&self) {
        let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        counters.blocked = counters.blocked.saturating_add(1);
    }

    /// Counts one query's outcome at `server`.
    pub fn count(&self, target: LookupTarget, server: IpAddr, answered: bool) {
        let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        // Bounded by the servers a session can have (16 per list, plus the
        // direct servers seen across network changes, cut at 64).
        let full = |table: &BTreeMap<IpAddr, (u32, u32)>| {
            table.len() >= 64 && !table.contains_key(&server)
        };
        let entry = match target {
            LookupTarget::Tunnel if !full(&counters.tunnel) => {
                counters.tunnel.entry(server).or_default()
            }
            LookupTarget::Network if !full(&counters.direct) => {
                counters.direct.entry(server).or_default()
            }
            LookupTarget::Custom(position) => counters.added.entry(position).or_default(),
            _ => return,
        };
        if answered {
            entry.0 = entry.0.saturating_add(1);
        } else {
            entry.1 = entry.1.saturating_add(1);
        }
    }

    /// The status view of the session's DNS servers and automatic names.
    pub fn dns_summary(&self) -> SessionDns {
        let counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        let activity =
            |address: IpAddr, interface: Option<String>, table: &BTreeMap<IpAddr, (u32, u32)>| {
                let (answered, failed) = table.get(&address).copied().unwrap_or_default();
                ResolverActivity {
                    address: address.to_string(),
                    interface,
                    answered,
                    failed,
                }
            };
        let automatic = self
            .automatic
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let names = |patterns: &[mastervpn_core::domain::DomainPattern]| {
            patterns.iter().map(ToString::to_string).collect()
        };
        SessionDns {
            tunnel: self
                .tunnel_servers()
                .into_iter()
                .map(|address| activity(address, None, &counters.tunnel))
                .collect(),
            direct: if self.lookup.split {
                self.direct_servers()
                    .into_iter()
                    .map(|server| {
                        activity(server.address, Some(server.interface), &counters.direct)
                    })
                    .collect()
            } else {
                Vec::new()
            },
            split: self.lookup.split,
            vpn_names: names(automatic.vpn()),
            network_names: if self.lookup.split {
                names(automatic.network())
            } else {
                Vec::new()
            },
            added: self
                .lookup
                .routes
                .resolvers()
                .iter()
                .enumerate()
                .map(|(position, resolver)| {
                    let (answered, failed) =
                        counters.added.get(&position).copied().unwrap_or_default();
                    AddedResolverActivity {
                        id: resolver.id.clone(),
                        answered,
                        failed,
                    }
                })
                .collect(),
            blocked: counters.blocked,
        }
    }

    /// The session's routing as status reports it. Without a forwarder,
    /// `tunnel` lists the DNS servers known before connecting.
    pub(crate) fn session_routing(
        routes: &RoutePlan,
        state: Option<&DomainState>,
        tunnel: &[IpAddr],
    ) -> mastervpn_core::connection::model::SessionRouting {
        let mut summary = routes.summary();
        summary.domains = state
            .filter(|state| !state.rules().is_empty())
            .map(DomainState::activity);
        summary.dns = Some(match state {
            Some(state) => state.dns_summary(),
            None => SessionDns {
                tunnel: tunnel
                    .iter()
                    .map(|address| ResolverActivity {
                        address: address.to_string(),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            },
        });
        summary
    }

    /// Ties an answer's CNAME targets to `ruling` until at least `deadline`;
    /// `false` when one did not fit.
    pub fn remember(&self, ruling: Ruling, names: &[String], deadline: Instant) -> bool {
        let now = Instant::now();
        let mut aliases = self.aliases.lock().unwrap_or_else(PoisonError::into_inner);
        if ruling.local_only {
            aliases.pushed.record(ruling.exit, names, deadline, now)
        } else {
            aliases.ruled.record(ruling.exit, names, deadline, now)
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn set_carriable(&self, carriable: Carriable) {
        let _ = self.carriable.set(carriable);
    }

    /// For one attempt of a phone's session, in place of an earlier one's.
    #[cfg(mobile)]
    pub fn replace_carriable(&self, carriable: Carriable) {
        *self
            .carried_now
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(carriable);
    }

    pub fn set_other_vpns(&self, others: Arc<OtherVpns>) {
        let _ = self.other_vpns.set(others);
    }

    /// Every domain the other VPNs claim.
    #[cfg(any(windows, target_os = "macos"))]
    pub fn other_vpn_domains(&self) -> Vec<String> {
        self.other_vpns
            .get()
            .into_iter()
            .flat_map(|others| others.link_domains())
            .cloned()
            .collect()
    }

    /// Whether another VPN the session keeps reachable takes `address`.
    pub fn other_vpn_takes(&self, address: IpAddr) -> bool {
        self.other_vpns
            .get()
            .is_some_and(|others| others.takes(address))
    }

    /// The other VPN `name` belongs to: its interface and the servers that
    /// may be asked, none while it is blocked. A name on the user's map comes
    /// first, then one the profile or our server assigned: another VPN's
    /// administrator cannot claim it.
    pub fn other_vpn_servers(&self, name: &str) -> Option<(u32, &[IpAddr])> {
        let ours = || {
            self.automatic
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .vpn()
                .iter()
                .any(|pattern| pattern.matches(name))
        };
        if self.lookup.routes.wired(&self.rules, name).is_some() || ours() {
            return None;
        }
        self.other_vpns.get()?.resolvers_for(name)
    }

    /// Whether every name under `domain` (normalized) is asked of the reachable
    /// VPN on `index` alone: none is on the user's map, the session's own or
    /// claimed by a third VPN.
    #[cfg(any(windows, test))]
    pub fn left_to_other_vpn(&self, domain: &str, index: u32) -> bool {
        let within = |name: &str| lies_in(name, domain);
        // No hostname has this label, so no pattern names it.
        self.other_vpn_servers(&format!("_.{domain}"))
            .is_some_and(|(owner, servers)| owner == index && !servers.is_empty())
            && !self
                .rules
                .tunnel()
                .iter()
                .chain(self.rules.direct())
                .chain(self.lookup.routes.wired_names())
                .chain(
                    self.automatic
                        .read()
                        .unwrap_or_else(PoisonError::into_inner)
                        .vpn(),
                )
                .any(|pattern| within(pattern.name()))
            && !self
                .other_vpns
                .get()
                .is_some_and(|others| others.claimed_beside(index, within))
    }

    /// Until the tunnel's addresses are known nothing can be carried, so
    /// tunnel-ruled answers are withheld rather than sent direct.
    pub fn carriable(&self) -> Carriable {
        #[cfg(mobile)]
        if let Some(now) = &*self
            .carried_now
            .read()
            .unwrap_or_else(PoisonError::into_inner)
        {
            return now.clone();
        }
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
    pub(crate) async fn lock_unsettled(&self) -> MutexGuard<'_, Learned> {
        self.learned.lock().await
    }

    /// Starts a change to the learned sets; call with the lock held, before
    /// recording, and keep the guard until the change is installed.
    pub(crate) fn begin(self: &Arc<Self>) -> Change {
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
    pub(crate) fn generation(&self) -> u64 {
        *self.generation.borrow()
    }

    /// Runs a slow `read` (an nft listing, a route dump) against a copy of
    /// the learned sets without holding the lock across it, so ruled DNS
    /// answers are not held up meanwhile. A read that overlapped a change is
    /// repeated; the last attempt holds the settled lock throughout.
    pub(crate) async fn read_consistent<T, E, F, Fut>(&self, mut read: F) -> Result<T, E>
    where
        F: FnMut(Learned) -> Fut,
        Fut: std::future::Future<Output = Result<T, E>>,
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
    pub(crate) async fn settled(&self) {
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
        self.retired
            .store(count(learned.retired().len()), Ordering::Relaxed);
        self.withheld.store(
            u32::try_from(learned.refused()).unwrap_or(u32::MAX),
            Ordering::Relaxed,
        );
    }

    /// Whether any protected address has no route (see [`Learned::retire`]).
    pub fn has_retired(&self) -> bool {
        self.retired.load(Ordering::Relaxed) > 0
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

/// The guard's sets for the learned addresses: protected (tunnel-ruled),
/// direct, and the DNS servers the forwarder asks around the tunnel. The
/// Windows host keeps its own sets, changed one address at a time.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn guard_sets(learned: &Learned, state: &DomainState) -> GuardSets {
    GuardSets {
        tunnel: learned.protected().copied().collect(),
        direct: learned.direct().iter().copied().collect(),
        resolvers: state.direct_addresses().into_iter().collect(),
    }
}

/// What [`guard_sets`] returns; each platform's guard holds these.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GuardSets {
    pub tunnel: Vec<IpAddr>,
    pub direct: Vec<IpAddr>,
    pub resolvers: Vec<IpAddr>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn learned_routes(learned: &Learned) -> LearnedRoutes {
    LearnedRoutes {
        tunnel: learned.tunnel().iter().copied().collect(),
        direct: learned.direct().iter().copied().collect(),
    }
}

/// Loopback addresses a forwarder may use; never resolved's own 127.0.0.53/54.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) use mastervpn_core::other_vpn::FORWARDER_RANGE;

/// A fresh per-session loopback address for the forwarder. Nothing off this
/// computer can reach 127.0.0.0/8, and systemd-resolved accepts it as a
/// per-link server (experiments/domain-rules: a listener on the tunnel's own
/// address sees resolved's queries arrive tagged with the tunnel's interface,
/// so it could tell them from a peer's only by source address).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn forwarder_address() -> IpAddr {
    let bytes = uuid::Uuid::new_v4().into_bytes();
    let host = 1 + bytes[1] % 254;
    IpAddr::V4(std::net::Ipv4Addr::new(
        FORWARDER_RANGE[0],
        FORWARDER_RANGE[1],
        bytes[0],
        host,
    ))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn is_forwarder_address(address: IpAddr) -> bool {
    matches!(address, IpAddr::V4(value)
        if value.octets()[..2] == FORWARDER_RANGE && !matches!(value.octets()[3], 0 | 255))
}

/// Everything else wired to one added resolver.
#[cfg(test)]
pub(crate) fn resolver_choice(address: &str, exit: DomainExit) -> DnsChoice {
    DnsChoice {
        resolvers: vec![mastervpn_core::model::DnsResolver {
            id: "added".into(),
            addresses: vec![address.into()],
            exit,
        }],
        fallback: Some("added".into()),
        ..Default::default()
    }
}

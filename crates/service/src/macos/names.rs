//! The macOS host for the shared DNS forwarder ([`crate::names::forwarder`]).
//! UNVERIFIED on a real Mac: see the module root.
//!
//! - The forwarder listens on a fixed lo0 alias ([`LISTEN`]), published as
//!   the tunnel's only DNS server in the dynamic store.
//! - Learned addresses go into the guard's pf tables first, then routes: a
//!   tunnel-ruled address gets a host route into the utun, a direct-ruled one
//!   (which the tunnel's routes carry) a host route through the physical
//!   default gateway. Direct routes outlive the utun, so they are recorded
//!   beside the journal and removed by [`remove_owned`] after a crash.
//! - Upstream sockets are bound to their interface (`IP_BOUND_IF`); a direct
//!   one leaves by the physical interface whatever the tunnel's routes say,
//!   and the guard passes it as root's.
use super::{
    commands::{self, DSCACHEUTIL, IFCONFIG, KILLALL, NETSTAT, PFCTL, run},
    dynamic_store::{self, Value},
    guard::ANCHOR,
    laid_routes::LaidRoutes,
    net::{self, DefaultRoute},
    steps::Steps,
};
use crate::names::{
    bind_to_index,
    darwin::{
        self, DIRECT_TABLE, DNS_TABLE, LISTEN, TUNNEL_TABLE, TableVerb, parse_host_routes,
        table_commands,
    },
    forwarder::{Apply, Context, Forwarder, Host, Upstream, Work, primed_names},
    host_routes::Step,
    state::{DirectServer, DomainState},
};
use mastervpn_core::{
    connection::model::FailureCode,
    domain::{DomainExit, Learned, Placement},
};
use std::{
    collections::BTreeMap,
    io,
    net::IpAddr,
    os::fd::RawFd,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::task::JoinHandle;

/// Direct host routes, recorded so a restarted controller removes them.
const LEARNED_ROUTES: &str = "learned-routes";

/// The link that carries one address family into the tunnel.
#[derive(Clone, Debug)]
struct Link {
    name: String,
    index: u32,
}

pub(super) struct MacHost {
    /// Where tunnel-ruled addresses are routed, per family: one utun for
    /// WireGuard, OpenVPN, PPTP and SSTP, a ppp link for L2TP, and for IKEv2 a
    /// utun per virtual address.
    v4: Option<Link>,
    v6: Option<Link>,
    directory: PathBuf,
    /// Direct host routes this session made; one of another program's that
    /// leads the same way is not among them.
    direct: Mutex<LaidRoutes>,
}

impl MacHost {
    pub(super) fn new(v4: Option<&str>, v6: Option<&str>, directory: &Path) -> io::Result<Self> {
        let link = |name: Option<&str>| -> io::Result<Option<Link>> {
            name.map(|name| {
                if !commands::is_link(name) {
                    return Err(io::Error::other("not a tunnel interface"));
                }
                Ok(Link {
                    name: name.to_owned(),
                    index: net::interface_index(name)?.get(),
                })
            })
            .transpose()
        };
        let (v4, v6) = (link(v4)?, link(v6)?);
        if v4.is_none() && v6.is_none() {
            return Err(io::Error::other("no tunnel interface"));
        }
        Ok(Self {
            v4,
            v6,
            directory: directory.to_path_buf(),
            direct: Mutex::default(),
        })
    }

    fn link_for(&self, address: IpAddr) -> Option<&Link> {
        if address.is_ipv4() {
            self.v4.as_ref()
        } else {
            self.v6.as_ref()
        }
    }

    /// The tunnel's index the forwarder is started with.
    fn index(&self) -> u32 {
        self.v4
            .as_ref()
            .or(self.v6.as_ref())
            .map_or(0, |link| link.index)
    }

    fn is_tunnel(&self, interface: &str) -> bool {
        [&self.v4, &self.v6]
            .into_iter()
            .flatten()
            .any(|link| link.name == interface)
    }

    fn installed(&self) -> std::sync::MutexGuard<'_, LaidRoutes> {
        self.direct.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record(&self) -> io::Result<()> {
        self.installed().write(&self.directory, LEARNED_ROUTES)
    }

    async fn install(&self, add: &[(IpAddr, Placement)]) -> io::Result<()> {
        let additions = darwin::additions(add);
        // Before anything changes: another program's route is never moved, so
        // an address that has one elsewhere is not learned.
        let mut direct = Vec::new();
        for address in &additions.direct {
            let via = net::physical_default(address.is_ipv6())
                .await?
                .ok_or_else(|| io::Error::other("no route outside the tunnel"))?;
            let laid = self.installed().ways(*address);
            let step =
                net::plan_host_route(*address, &via, &laid, |link| self.is_tunnel(link)).await?;
            direct.push((*address, via, step));
        }
        table(TUNNEL_TABLE, TableVerb::Add, &additions.protected).await?;
        table(DIRECT_TABLE, TableVerb::Add, &additions.direct).await?;
        for address in &additions.routed {
            // A family without a link is never placed in the tunnel (it is
            // not carriable), so this is only a backstop.
            let link = self
                .link_for(*address)
                .ok_or_else(|| io::Error::other("the tunnel does not carry this family"))?;
            let laid = self.installed().ways(*address);
            net::add_tunnel_host(&link.name, *address, &laid).await?;
            let moved = self.installed().forget(*address);
            if moved {
                self.record()?;
            }
        }
        direct.retain(|(_, _, step)| *step != Step::Present);
        if direct.is_empty() {
            return Ok(());
        }
        // Recorded before it exists, so a crash never leaves one unrecorded.
        for (address, via, _) in &direct {
            self.installed().add(*address, via.clone());
        }
        self.record()?;
        let mut moved = false;
        for (address, via, step) in direct {
            let placed = net::place_host_route(address, &via, step).await;
            if placed.as_ref().is_err_and(net::already_there) {
                self.installed().forget(address);
                self.record()?;
            }
            placed?;
            self.installed().settle(address, via);
            moved |= step == Step::Replace;
        }
        if moved { self.record() } else { Ok(()) }
    }

    /// The reverse of [`Self::install`] for expired direct addresses: the
    /// route first, so the address falls back into the tunnel while the
    /// guard still passes it, then the table entry. That one goes whatever
    /// fails before it, so the guard blocks an address whose route is left.
    async fn remove_expired(&self, addresses: &[IpAddr]) -> io::Result<()> {
        let mut result = Ok(());
        for address in addresses {
            let laid = self.installed().ways(*address);
            if laid.is_empty() {
                continue;
            }
            match net::delete_laid_route(*address, &laid).await {
                Ok(()) => _ = self.installed().forget(*address),
                Err(error) => result = Err(error),
            }
        }
        table(DIRECT_TABLE, TableVerb::Delete, addresses).await?;
        self.record()?;
        result
    }

    /// Removes the routes of retired tunnel addresses. The guard's table
    /// keeps blocking them outside the tunnel.
    async fn remove_retired(&self, addresses: &[IpAddr]) -> io::Result<()> {
        for address in addresses {
            if let Some(link) = self.link_for(*address) {
                let laid = DefaultRoute {
                    gateway: None,
                    interface: link.name.clone(),
                };
                net::delete_laid_route(*address, &[laid]).await?;
            }
        }
        Ok(())
    }

    /// Learned routes leave where they should: tunnel-ruled ones by the
    /// utun, direct ones by anything else. One `netstat` per family.
    pub(super) async fn routes_match(&self, learned: &Learned) -> io::Result<bool> {
        let mut routes = BTreeMap::new();
        for family in ["inet", "inet6"] {
            let listed = run(NETSTAT, &["-rn", "-f", family]).await?;
            if !listed.success {
                return Err(commands::failed("netstat", &listed));
            }
            routes.extend(parse_host_routes(&listed.stdout));
        }
        Ok(learned.tunnel().iter().all(|address| {
            self.link_for(*address)
                .is_some_and(|link| routes.get(address) == Some(&link.name))
        }) && learned.direct().iter().all(|address| {
            routes
                .get(address)
                .is_some_and(|interface| !self.is_tunnel(interface) && interface != "lo0")
        }))
    }
}

impl Apply for MacHost {
    async fn apply(&self, work: &Work) -> bool {
        if !work.expire.is_empty() {
            let _ = self.remove_expired(&work.expire).await;
        }
        if !work.retire.is_empty() {
            let _ = self.remove_retired(&work.retire).await;
        }
        work.add.is_empty() || self.install(&work.add).await.is_ok()
    }
}

impl Host for MacHost {
    fn prepare_upstream(&self, fd: RawFd, upstream: &Upstream) -> io::Result<()> {
        let ipv6 = upstream.target.is_ipv6();
        // A tunnel server leaves by its family's link, which for IKEv2 may
        // not be the one the forwarder was started with.
        let index = match self.link_for(upstream.target.ip()) {
            Some(link) if !upstream.direct => link.index,
            _ => upstream.index,
        };
        bind_to_index(fd, index, ipv6)
    }
}

/// The lo0 listener, this computer's own DNS servers in the guard, then the
/// forwarder on the listener, relaying to `upstream` through the tunnel.
pub(super) async fn start_forwarder(
    state: &Arc<DomainState>,
    upstream: &[IpAddr],
    host: MacHost,
) -> io::Result<Forwarder<MacHost>> {
    add_listener().await?;
    refresh_direct(state).await?;
    // A retry in the same session: the earlier attempt's routes went with
    // its link and its reconcile, but the addresses are still learned.
    let learned: Vec<(IpAddr, Placement)> = {
        let learned = state.lock().await;
        learned
            .tunnel()
            .iter()
            .map(|address| (*address, Placement::Tunnel))
            .chain(
                learned
                    .direct()
                    .iter()
                    .map(|address| (*address, Placement::Direct)),
            )
            .collect()
    };
    host.install(&learned).await?;
    Forwarder::start(Context {
        state: state.clone(),
        upstream: upstream.to_vec(),
        listen: IpAddr::V4(LISTEN),
        index: host.index(),
        host,
    })
    .await
    .map_err(|error| io::Error::other(format!("the DNS forwarder did not start: {error:?}")))
}

/// The forwarder runs, this computer's own DNS servers are current, and every
/// learned address is routed where its rule says.
pub(super) async fn check(
    state: &DomainState,
    forwarder: Option<&Forwarder<MacHost>>,
) -> Result<(), FailureCode> {
    let failed = |what: &str| {
        crate::log_error!("tunnel", "{what}");
        FailureCode::PolicyVerificationFailed
    };
    let forwarder = forwarder
        .filter(|forwarder| forwarder.is_running())
        .ok_or_else(|| failed("The DNS forwarder is not running."))?;
    if let Err(error) = refresh_direct(state).await {
        return Err(failed(&format!(
            "This Mac's own DNS servers could not be read: {error}"
        )));
    }
    let routed = state
        .read_consistent(|learned| async move { forwarder.host().routes_match(&learned).await })
        .await
        .map_err(|error| failed(&format!("Reading learned routes failed: {error}")))?;
    if routed {
        Ok(())
    } else {
        Err(failed(
            "A learned address is not routed where its rule says.",
        ))
    }
}

async fn table(name: &str, verb: TableVerb, addresses: &[IpAddr]) -> io::Result<()> {
    for args in table_commands(ANCHOR, name, verb, addresses) {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = run(PFCTL, &args).await?;
        if !output.success {
            return Err(commands::failed("pfctl -T", &output));
        }
    }
    Ok(())
}

/// Adds the forwarder's lo0 alias. One that is already there is kept.
pub(super) async fn add_listener() -> io::Result<()> {
    if has_listener().await? {
        return Ok(());
    }
    let added = run(
        IFCONFIG,
        &[
            "lo0",
            "alias",
            &LISTEN.to_string(),
            "netmask",
            "255.255.255.255",
        ],
    )
    .await?;
    if added.success {
        Ok(())
    } else {
        Err(commands::failed("ifconfig lo0 alias", &added))
    }
}

async fn has_listener() -> io::Result<bool> {
    let shown = run(IFCONFIG, &["lo0"]).await?;
    let wanted = format!("inet {LISTEN} ");
    Ok(shown.success
        && shown
            .stdout
            .lines()
            .any(|line| line.trim_start().starts_with(&wanted)))
}

/// Removes what a session's names left: recorded direct routes and the
/// listener alias. The tables go with the guard's anchor. Removing what is
/// already gone is success.
pub(super) async fn remove_owned(directory: &Path) -> io::Result<()> {
    let mut steps = Steps::default();
    let routes = net::delete_recorded_routes(directory, LEARNED_ROUTES).await;
    steps.note("learned routes", routes);
    steps.note("DNS address", remove_listener().await);
    steps.finish()
}

async fn remove_listener() -> io::Result<()> {
    if !has_listener().await? {
        return Ok(());
    }
    let removed = run(IFCONFIG, &["lo0", "-alias", &LISTEN.to_string()]).await?;
    if removed.success {
        Ok(())
    } else {
        Err(commands::failed("ifconfig lo0 -alias", &removed))
    }
}

/// This computer's own DNS servers and search domains: the primary
/// service's DNS entry, from IPv4's primary service, else IPv6's. A tunnel's
/// is never this computer's own.
pub(super) fn ordinary() -> io::Result<(Vec<DirectServer>, Vec<String>)> {
    for family in ["IPv4", "IPv6"] {
        let Some(global) = dynamic_store::get(&format!("State:/Network/Global/{family}"))? else {
            continue;
        };
        let (Some(Value::Text(service)), Some(Value::Text(interface))) =
            (global.get("PrimaryService"), global.get("PrimaryInterface"))
        else {
            continue;
        };
        if net::carried_by_tunnel(interface) {
            continue;
        }
        let Ok(index) = net::interface_index(interface) else {
            continue;
        };
        let Some(dns) = dynamic_store::get(&format!("State:/Network/Service/{service}/DNS"))?
        else {
            return Ok((Vec::new(), Vec::new()));
        };
        let texts = |key: &str| -> Vec<String> {
            dns.get(key)
                .map(Value::items)
                .unwrap_or_default()
                .iter()
                .filter_map(|item| match item {
                    Value::Text(text) => Some(text.clone()),
                    _ => None,
                })
                .collect()
        };
        let domain = match dns.get("DomainName") {
            Some(Value::Text(text)) => Some(text.as_str()),
            _ => None,
        };
        return Ok(darwin::ordinary(
            &texts("ServerAddresses"),
            &texts("SearchDomains"),
            domain,
            interface,
            index.get(),
        ));
    }
    Ok((Vec::new(), Vec::new()))
}

/// Re-reads the DNS servers asked around the tunnel, this computer's own
/// under split DNS and those of resolvers the user added: new ones are
/// allowed before they are used, gone ones disallowed after.
pub(super) async fn refresh_direct(state: &DomainState) -> io::Result<()> {
    if !state.lookup().asks_direct() {
        return Ok(());
    }
    let (servers, names) = if state.lookup().split {
        ordinary()?
    } else {
        Default::default()
    };
    let mut added = Vec::new();
    for ipv6 in [false, true] {
        let resolvers: Vec<IpAddr> = state
            .lookup()
            .routes
            .servers(DomainExit::Direct)
            .filter(|address| address.is_ipv6() == ipv6)
            .collect();
        if resolvers.is_empty() {
            continue;
        }
        if let Some(route) = net::physical_default(ipv6).await? {
            let index = net::interface_index(&route.interface)?.get();
            added.extend(resolvers.into_iter().map(|address| (address, index)));
        }
    }
    let change = state.direct_change(&servers, &added);
    table(DNS_TABLE, TableVerb::Add, &change.add).await?;
    state.set_direct_servers(servers);
    state.set_added_direct(added);
    table(DNS_TABLE, TableVerb::Delete, &change.remove).await?;
    state.set_network_names(names);
    Ok(())
}

/// Drops cached answers, so names looked up before the session are resolved
/// again under its rules.
pub(super) async fn flush_caches() -> io::Result<()> {
    let flushed = run(DSCACHEUTIL, &["-flushcache"]).await?;
    if !flushed.success {
        return Err(commands::failed("dscacheutil", &flushed));
    }
    // mDNSResponder holds its own cache; HUP empties it.
    let _ = run(KILLALL, &["-HUP", "mDNSResponder"]).await?;
    Ok(())
}

/// Flushes the system's caches and looks up the exact ruled names through
/// it, so the forwarder places their addresses before anyone asks.
pub(super) fn prime(state: Arc<DomainState>) -> JoinHandle<()> {
    tokio::spawn(async move {
        if flush_caches().await.is_err() {
            return;
        }
        for name in primed_names(state.rules(), &state.lookup().routes) {
            let _ =
                tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((name, 0)))
                    .await;
        }
    })
}

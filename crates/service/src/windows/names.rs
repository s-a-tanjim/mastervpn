//! The Windows host for the shared DNS forwarder ([`crate::names::forwarder`]).
//!
//! - The forwarder listens on [`LISTEN`] (all of 127.0.0.0/8 is loopback on
//!   Windows, so no address is added), published as the tunnel's only DNS
//!   server.
//! - Learned addresses go into the guard's name sets ([`NameSets`]) first,
//!   then routes: a tunnel-ruled address gets a host route on the tunnel's
//!   interface, a direct-ruled one a host route through the physical default
//!   gateway. Direct routes outlive the tunnel, so they are recorded in the
//!   data directory before they exist and removed by [`remove_owned`] after a
//!   crash or on "Restore networking".
//! - The names other VPNs claim are sent to the forwarder by name rules
//!   ([`super::name_rules`]), which come before any interface's servers.
//! - Upstream sockets are bound to their interface (`IP_UNICAST_IF`). Under
//!   split DNS this computer's own servers are asked outside the tunnel,
//!   which the name sets permit to the service only.
use super::{
    net::{self, HostRoute},
    ras,
    wfp::{NameSets, Persistence},
};
use crate::names::{
    forwarder::{Apply, Context, Forwarder, Host, RawSock, Upstream, Work, primed_names},
    host_routes::{Step, plan},
    state::{DirectServer, DomainState, GuardSets},
};
use crate::{bounded::within, store_windows::LEARNED_ROUTES};
use ipnet::IpNet;
use mastervpn_core::{
    connection::model::FailureCode,
    domain::{DomainExit, Learned, Placement},
};
use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::task::JoinHandle;
use windows_sys::Win32::{
    NetworkManagement::Ndis::NET_LUID_LH,
    Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, setsockopt,
    },
};

/// The forwarder's address, inside
/// [`FORWARDER_RANGE`](crate::names::state::FORWARDER_RANGE), as on macOS.
pub(super) const LISTEN: Ipv4Addr = Ipv4Addr::new(127, 77, 77, 53);

/// At most this many of this computer's own DNS servers, as on Linux.
const MAX_SERVERS: usize = 16;
/// At most this many of this computer's search domains, as on Linux.
const MAX_NAMES: usize = 256;

/// Each command of Windows' own that the service runs ends at once.
const COMMAND_LIMIT: Duration = Duration::from_secs(5);
/// How long [`listener_gone`] waits.
const LISTENER_LIMIT: Duration = Duration::from_secs(3);

/// What the name sets hold, kept whole: each change replaces the filters.
#[derive(Default)]
struct Sets {
    tunnel: BTreeSet<IpAddr>,
    direct: BTreeSet<IpAddr>,
    resolvers: Vec<IpAddr>,
}

impl Sets {
    fn guard_sets(&self) -> GuardSets {
        GuardSets {
            tunnel: self.tunnel.iter().copied().collect(),
            direct: self.direct.iter().copied().collect(),
            resolvers: self.resolvers.clone(),
        }
    }
}

pub(super) struct WinHost {
    /// The tunnel's interface: its index and LUID value.
    index: u32,
    luid: u64,
    ipv4: bool,
    ipv6: bool,
    /// LUID values that are not this computer's physical network: the
    /// tunnel and MasterVPN's other adapters.
    exclude: Vec<u64>,
    directory: PathBuf,
    sets: Mutex<(NameSets, Sets)>,
    /// Direct host routes this session made; one of another program's that
    /// leads the same way is not among them.
    routes: Mutex<Vec<HostRoute>>,
    /// Tunnel-ruled addresses without a route: they were this computer's own.
    unrouted: Mutex<BTreeSet<IpAddr>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl WinHost {
    /// `luid` and `index` name the tunnel's interface; `ipv4` and `ipv6` the
    /// families it carries. `application` is the service's WFP application ID.
    pub(super) fn new(
        luid: NET_LUID_LH,
        index: u32,
        (ipv4, ipv6): (bool, bool),
        application: Vec<u8>,
        persistence: Persistence,
        directory: &Path,
    ) -> io::Result<Self> {
        if index == 0 || !(ipv4 || ipv6) {
            return Err(io::Error::other("no tunnel interface"));
        }
        // SAFETY: reading the integer view of the LUID union.
        let luid = unsafe { luid.Value };
        let mut exclude = vec![luid];
        exclude.extend(own_adapters());
        Ok(Self {
            index,
            luid,
            ipv4,
            ipv6,
            exclude,
            directory: directory.to_path_buf(),
            sets: Mutex::new((NameSets::open(persistence, application)?, Sets::default())),
            routes: Mutex::default(),
            unrouted: Mutex::default(),
        })
    }

    fn carries(&self, address: IpAddr) -> bool {
        if address.is_ipv4() {
            self.ipv4
        } else {
            self.ipv6
        }
    }

    /// Changes the sets and replaces their filters.
    fn change_sets(&self, change: impl FnOnce(&mut Sets)) -> io::Result<()> {
        let mut held = lock(&self.sets);
        let (filters, sets) = &mut *held;
        change(sets);
        filters.replace(&sets.guard_sets())
    }

    fn install(&self, add: &[(IpAddr, Placement)]) -> io::Result<()> {
        let planned = self.plan_direct(add)?;
        self.change_sets(|sets| {
            for (address, placement) in add {
                match placement {
                    Placement::Tunnel | Placement::Held => {
                        sets.direct.remove(address);
                        sets.tunnel.insert(*address);
                    }
                    Placement::Direct => {
                        sets.tunnel.remove(address);
                        sets.direct.insert(*address);
                    }
                    Placement::Unchanged | Placement::Blocked => {}
                }
            }
        })?;
        let tunnel = NET_LUID_LH { Value: self.luid };
        let own = net::addresses_beside(tunnel)?;
        for (address, placement) in add {
            if *placement == Placement::Tunnel {
                // A family the tunnel lacks is never placed in it (it is
                // not carriable), so this is only a backstop.
                if !self.carries(*address) {
                    return Err(io::Error::other("the tunnel does not carry this family"));
                }
                // As in `net::add_routes`: any server can name this address.
                if own.contains(address) {
                    lock(&self.unrouted).insert(*address);
                    continue;
                }
                net::add_route(tunnel, IpNet::from(*address))?;
                lock(&self.unrouted).remove(address);
            }
        }
        if planned.is_empty() {
            return Ok(());
        }
        // Recorded before they exist, so a crash never leaves one unrecorded.
        let mut routes = lock(&self.routes);
        routes.extend(&planned);
        record(&self.directory, &routes)?;
        for route in &planned {
            if !net::add_host_route(route)? {
                // Another program made it meanwhile: it stays that program's.
                routes.retain(|known| known != route);
                record(&self.directory, &routes)?;
            }
        }
        Ok(())
    }

    /// The routes to make for the direct addresses of `add`, before anything
    /// changes: an address another program routes elsewhere is an error, and
    /// one it routes the same way needs no route of ours.
    fn plan_direct(&self, add: &[(IpAddr, Placement)]) -> io::Result<Vec<HostRoute>> {
        let direct: Vec<IpAddr> = add
            .iter()
            .filter(|(_, placement)| *placement == Placement::Direct)
            .map(|(address, _)| *address)
            .collect();
        let mut planned = Vec::new();
        for ipv6 in [false, true] {
            if !direct.iter().any(|address| address.is_ipv6() == ipv6) {
                continue;
            }
            let (interface, next_hop) = net::physical_default(ipv6, &self.exclude)?
                .ok_or_else(|| io::Error::other("no route outside the tunnel"))?;
            planned.extend(
                direct
                    .iter()
                    .filter(|address| address.is_ipv6() == ipv6)
                    .map(|address| HostRoute {
                        destination: *address,
                        interface,
                        next_hop,
                    }),
            );
        }
        if planned.is_empty() {
            return Ok(planned);
        }
        let existing: Vec<HostRoute> = net::host_routes()?
            .into_iter()
            .filter(|route| route.interface != self.luid)
            .collect();
        missing_routes(planned, &existing, &lock(&self.routes))
    }

    /// The reverse of [`Self::install`] for expired direct addresses: the
    /// route first, so the address falls back into the tunnel while the
    /// guard still permits it, then the set entry.
    fn remove_expired(&self, addresses: &[IpAddr]) -> io::Result<()> {
        {
            // Held throughout, so `follow_default` never replaces a route
            // that is being removed.
            let mut routes = lock(&self.routes);
            for route in routes.iter() {
                if addresses.contains(&route.destination) {
                    net::delete_host_route(route)?;
                }
            }
            routes.retain(|route| !addresses.contains(&route.destination));
            record(&self.directory, &routes)?;
        }
        self.change_sets(|sets| {
            for address in addresses {
                sets.direct.remove(address);
            }
        })
    }

    /// Moves the direct routes to the physical default route of now, after a
    /// change of gateway or network.
    fn follow_default(&self) -> io::Result<()> {
        let mut routes = lock(&self.routes);
        if routes.is_empty() {
            return Ok(());
        }
        let moved = moved_routes(
            &routes,
            net::physical_default(false, &self.exclude)?,
            net::physical_default(true, &self.exclude)?,
        );
        if moved.is_empty() {
            return Ok(());
        }
        // Old and new are both recorded while both may exist.
        let known = routes.clone();
        routes.extend(moved.iter().map(|(_, new)| *new));
        record(&self.directory, &routes)?;
        for (old, new) in &moved {
            // One that was there already is another program's, unless recorded.
            if !net::add_host_route(new)? && !known.contains(new) {
                routes.retain(|route| route != new);
            }
            net::delete_host_route(old)?;
        }
        routes.retain(|route| !moved.iter().any(|(old, _)| old == route));
        record(&self.directory, &routes)?;
        crate::log_info!(
            "tunnel",
            "Moved {} direct routes to this network's gateway.",
            moved.len()
        );
        Ok(())
    }

    /// Removes the routes of retired tunnel addresses. The name sets keep
    /// blocking them outside the tunnel.
    fn remove_retired(&self, addresses: &[IpAddr]) -> io::Result<()> {
        let tunnel = NET_LUID_LH { Value: self.luid };
        for address in addresses {
            net::delete_route(tunnel, IpNet::from(*address))?;
        }
        Ok(())
    }

    /// The DNS servers asked around the tunnel in the name sets.
    fn set_resolvers(&self, resolvers: Vec<IpAddr>) -> io::Result<()> {
        if lock(&self.sets).1.resolvers == resolvers {
            return Ok(());
        }
        self.change_sets(|sets| sets.resolvers = resolvers)
    }

    /// The name sets are intact and learned routes leave where they should:
    /// tunnel-ruled ones by the tunnel unless they were this computer's own,
    /// direct ones by anything else.
    fn routes_match(&self, learned: &Learned) -> io::Result<bool> {
        if !lock(&self.sets).0.verify() {
            return Ok(false);
        }
        let routes = net::host_routes()?;
        let on = |address: &IpAddr, tunnel: bool| {
            routes.iter().any(|route| {
                route.destination == *address && (route.interface == self.luid) == tunnel
            })
        };
        let unrouted = lock(&self.unrouted);
        Ok(learned
            .tunnel()
            .iter()
            .all(|address| on(address, true) || unrouted.contains(address))
            && learned.direct().iter().all(|address| on(address, false)))
    }
}

/// Those of `wanted` that are not there yet. `recorded` are the session's own.
fn missing_routes(
    wanted: Vec<HostRoute>,
    existing: &[HostRoute],
    recorded: &[HostRoute],
) -> io::Result<Vec<HostRoute>> {
    let mut missing = Vec::new();
    for route in wanted {
        let there: Vec<HostRoute> = existing
            .iter()
            .filter(|other| other.destination == route.destination)
            .copied()
            .collect();
        // One of ours that leads elsewhere is moved by `follow_default`.
        if plan(&route, &there, |other| recorded.contains(other))? != Step::Present {
            missing.push(route);
        }
    }
    Ok(missing)
}

/// The routes that do not leave by their family's default route, each with
/// its replacement. Without a default route there is nowhere to move them.
fn moved_routes(
    routes: &[HostRoute],
    ipv4: Option<(u64, IpAddr)>,
    ipv6: Option<(u64, IpAddr)>,
) -> Vec<(HostRoute, HostRoute)> {
    routes
        .iter()
        .filter_map(|old| {
            let (interface, next_hop) = if old.destination.is_ipv6() {
                ipv6
            } else {
                ipv4
            }?;
            let new = HostRoute {
                destination: old.destination,
                interface,
                next_hop,
            };
            (new != *old).then_some((*old, new))
        })
        .collect()
}

impl Apply for WinHost {
    async fn apply(&self, work: &Work) -> bool {
        if !work.expire.is_empty() {
            let _ = self.remove_expired(&work.expire);
        }
        if !work.retire.is_empty() {
            let _ = self.remove_retired(&work.retire);
        }
        work.add.is_empty() || self.install(&work.add).is_ok()
    }
}

impl Host for WinHost {
    fn prepare_upstream(&self, socket: RawSock, upstream: &Upstream) -> io::Result<()> {
        let index = if upstream.direct {
            upstream.index
        } else {
            self.index
        };
        bind_to_index(socket, index, upstream.target.is_ipv6())
    }
}

/// Binds a socket's outgoing traffic to one interface. IPv4 takes the index
/// in network byte order, IPv6 in host order.
pub(crate) fn bind_to_index(socket: RawSock, index: u32, ipv6: bool) -> io::Result<()> {
    let (level, option, value) = if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    };
    // SAFETY: a live socket and a u32 of the given size.
    let result = unsafe {
        setsockopt(
            socket as SOCKET,
            level,
            option,
            (&value as *const u32).cast(),
            size_of::<u32>() as i32,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// This service's WFP application ID: the forwarder's upstream sockets are
/// its own.
pub(super) fn application_id() -> io::Result<Vec<u8>> {
    super::wfp::application_id(&std::env::current_exe()?)
}

/// LUID values of MasterVPN's own adapters that exist now.
pub(super) fn own_adapters() -> Vec<u64> {
    [super::tunnel::ADAPTER_GUID, super::openvpn::ADAPTER_GUID]
        .iter()
        .filter_map(|guid| net::luid_of(guid).ok())
        .collect()
}

/// The name sets as they stand, this computer's own DNS servers read, and
/// the forwarder on [`LISTEN`], relaying to `upstream` through the tunnel.
pub(super) async fn start_forwarder(
    state: &Arc<DomainState>,
    upstream: &[IpAddr],
    host: WinHost,
) -> io::Result<Forwarder<WinHost>> {
    refresh_direct(state, &host)?;
    // A retry in the same session: the earlier attempt's routes went with
    // its tunnel, but the addresses are still learned.
    let learned: Vec<(IpAddr, Placement)> = {
        let learned = state.lock().await;
        learned
            .protected()
            .map(|address| {
                // A retired one is protected without a route, like a held one.
                let placement = if learned.tunnel().contains(address) {
                    Placement::Tunnel
                } else {
                    Placement::Held
                };
                (*address, placement)
            })
            .chain(
                learned
                    .direct()
                    .iter()
                    .map(|address| (*address, Placement::Direct)),
            )
            .collect()
    };
    host.install(&learned)?;
    let index = host.index;
    let forwarder = Forwarder::start(Context {
        state: state.clone(),
        upstream: upstream.to_vec(),
        listen: IpAddr::V4(LISTEN),
        index,
        host,
    })
    .await
    .map_err(|error| io::Error::other(format!("the DNS forwarder did not start: {error:?}")))?;
    super::name_rules::claim(&state.other_vpn_domains())?;
    Ok(forwarder)
}

/// The forwarder runs, this computer's own DNS servers are current, other
/// VPNs' names are sent to the forwarder, direct routes follow the default
/// route, and every learned address is filtered and routed where its rule says.
pub(super) async fn check(
    state: &DomainState,
    forwarder: Option<&Forwarder<WinHost>>,
) -> Result<(), FailureCode> {
    let failed = |what: &str| {
        crate::log_error!("tunnel", "{what}");
        FailureCode::PolicyVerificationFailed
    };
    let forwarder = forwarder.ok_or_else(|| failed("The DNS forwarder is not running."))?;
    if let Err(error) = refresh_direct(state, forwarder.host()) {
        return Err(failed(&format!(
            "This computer's own DNS servers could not be read: {error}"
        )));
    }
    if !super::name_rules::verify(&state.other_vpn_domains())
        .map_err(|error| failed(&format!("Reading the name rules failed: {error}")))?
    {
        return Err(failed("The rules for other VPNs' names are not in place."));
    }
    if let Err(error) = forwarder.host().follow_default() {
        return Err(failed(&format!(
            "Direct routes could not follow the default route: {error}"
        )));
    }
    let routed = state
        .read_consistent(|learned| async move { forwarder.host().routes_match(&learned) })
        .await
        .map_err(|error| failed(&format!("Reading learned routes failed: {error}")))?;
    if routed {
        Ok(())
    } else {
        Err(failed(
            "A learned address is not filtered or routed where its rule says.",
        ))
    }
}

/// This computer's own DNS servers and search domains: those of the
/// interface that holds the physical default route, IPv4's first.
pub(super) fn ordinary(exclude: &[u64]) -> io::Result<(Vec<DirectServer>, Vec<String>)> {
    let adapters = ras::adapters()?;
    for ipv6 in [false, true] {
        let Some((luid, _)) = net::physical_default(ipv6, exclude)? else {
            continue;
        };
        let Some(adapter) = adapters.iter().find(|adapter| adapter.view.luid == luid) else {
            continue;
        };
        return Ok(servers_of(adapter));
    }
    Ok((Vec::new(), Vec::new()))
}

/// Every DNS server of this computer's own adapters, those of the physical
/// default route first: what lockdown lets the service ask for a server's
/// name while no tunnel exists.
pub(super) fn host_servers() -> io::Result<Vec<DirectServer>> {
    let own = own_adapters();
    let (mut servers, _) = ordinary(&own)?;
    for adapter in ras::adapters()? {
        if own.contains(&adapter.view.luid) {
            continue;
        }
        for server in servers_of(&adapter).0 {
            if servers.len() == MAX_SERVERS {
                return Ok(servers);
            }
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
    }
    Ok(servers)
}

fn servers_of(adapter: &ras::Adapter) -> (Vec<DirectServer>, Vec<String>) {
    let mut found: Vec<DirectServer> = Vec::new();
    for address in &adapter.dns {
        // Windows lists unset IPv6 servers as fec0:0:0:ffff::1-3.
        let site_local = matches!(address, IpAddr::V6(v6) if v6.segments()[0] == 0xfec0);
        if address.is_loopback() || address.is_unspecified() || address.is_multicast() || site_local
        {
            continue;
        }
        let server = DirectServer {
            address: *address,
            index: adapter.index,
            interface: adapter.view.name.clone(),
        };
        if !found.contains(&server) && found.len() < MAX_SERVERS {
            found.push(server);
        }
    }
    let mut names: Vec<String> = [adapter.suffix.as_str()]
        .into_iter()
        .map(|name| name.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|name| !name.is_empty() && name.len() <= 253)
        .collect();
    names.truncate(MAX_NAMES);
    (found, names)
}

/// Re-reads the DNS servers asked around the tunnel, this computer's own
/// under split DNS and those of resolvers the user added: new ones are
/// permitted before they are used, gone ones withdrawn after.
fn refresh_direct(state: &DomainState, host: &WinHost) -> io::Result<()> {
    if !state.lookup().asks_direct() {
        return Ok(());
    }
    let (servers, names) = if state.lookup().split {
        ordinary(&host.exclude)?
    } else {
        Default::default()
    };
    let mut added = Vec::new();
    for ipv6 in [false, true] {
        let mut resolvers = state
            .lookup()
            .routes
            .servers(DomainExit::Direct)
            .filter(|address| address.is_ipv6() == ipv6)
            .peekable();
        if resolvers.peek().is_none() {
            continue;
        }
        if let Some((luid, _)) = net::physical_default(ipv6, &host.exclude)? {
            let index = net::index_of(NET_LUID_LH { Value: luid })?;
            added.extend(resolvers.map(|address| (address, index)));
        }
    }
    let change = state.direct_change(&servers, &added);
    let mut allowed = state.direct_addresses();
    allowed.extend(change.add);
    host.set_resolvers(allowed.into_iter().collect())?;
    state.set_direct_servers(servers);
    state.set_added_direct(added);
    host.set_resolvers(state.direct_addresses().into_iter().collect())?;
    state.set_network_names(names);
    Ok(())
}

/// Drops cached answers, so names looked up before the session are resolved
/// again under its rules.
fn flush_caches() -> io::Result<()> {
    run("ipconfig.exe", &["/flushdns"])
}

/// Runs one of Windows' own programs to its end, for at most [`COMMAND_LIMIT`].
fn run(program: &'static str, arguments: &'static [&'static str]) -> io::Result<()> {
    within(COMMAND_LIMIT, super::store::interrupt, move || {
        run_unbounded(program, arguments)
    })
}

fn run_unbounded(program: &str, arguments: &[&str]) -> io::Result<()> {
    let system = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let path = system.join("System32").join(program);
    let _kept = super::public_files::keep(&path)?;
    let status = std::process::Command::new(&path)
        .args(arguments)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{program} {} failed",
            arguments.join(" ")
        )))
    }
}

/// Makes Windows read the name rules again and forget what it looked up
/// under the earlier ones.
pub(super) async fn reread_rules() -> io::Result<()> {
    tokio::task::spawn_blocking(|| {
        if let Err(error) = run("sc.exe", &["control", "Dnscache", "paramchange"]) {
            crate::log_warn!(
                "dns",
                "Windows was not told that the name rules changed: {error}"
            );
        }
        flush_caches()
    })
    .await
    .map_err(io::Error::other)?
}

/// Waits until [`LISTEN`]'s DNS port is free: an answer under way holds the
/// socket of a listener that ended.
pub(super) async fn listener_gone() -> io::Result<()> {
    let limit = tokio::time::Instant::now() + LISTENER_LIMIT;
    loop {
        match tokio::net::UdpSocket::bind((LISTEN, 53)).await {
            Err(error)
                if error.kind() == io::ErrorKind::AddrInUse
                    && tokio::time::Instant::now() < limit =>
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            bound => return bound.map(drop),
        }
    }
}

/// Flushes the system's cache and looks up the exact ruled names through it,
/// so the forwarder places their addresses before anyone asks.
pub(super) fn prime(state: Arc<DomainState>) -> JoinHandle<()> {
    tokio::spawn(async move {
        if tokio::task::spawn_blocking(flush_caches)
            .await
            .map_or(true, |flushed| flushed.is_err())
        {
            return;
        }
        for name in primed_names(state.rules(), &state.lookup().routes) {
            let _ =
                tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((name, 0)))
                    .await;
        }
    })
}

fn record(directory: &Path, routes: &[HostRoute]) -> io::Result<()> {
    let path = directory.join(LEARNED_ROUTES);
    if routes.is_empty() {
        return match std::fs::remove_file(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        };
    }
    let text: String = routes
        .iter()
        .map(|route| {
            format!(
                "{} {} {}\n",
                route.destination, route.interface, route.next_hop
            )
        })
        .collect();
    // Through a file beside it, so a crash never leaves half a record. The
    // data directory's ACL protects both.
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, text)?;
    std::fs::rename(&temporary, &path)
}

fn recorded(directory: &Path) -> Vec<HostRoute> {
    std::fs::read(directory.join(LEARNED_ROUTES))
        .map(|record| parse_routes(&record))
        .unwrap_or_default()
}

/// Lines that are not understood are left out.
fn parse_routes(record: &[u8]) -> Vec<HostRoute> {
    String::from_utf8_lossy(record)
        .lines()
        .filter_map(parse_route)
        .collect()
}

fn parse_route(line: &str) -> Option<HostRoute> {
    let mut words = line.split_whitespace();
    let route = HostRoute {
        destination: words.next()?.parse().ok()?,
        interface: words.next()?.parse().ok()?,
        next_hop: words.next()?.parse().ok()?,
    };
    words.next().is_none().then_some(route)
}

/// Removes what a session's names left outside the tunnel: the recorded
/// direct routes and our name rules. The name sets go with the guard.
/// Removing what is already gone is success.
pub(super) fn remove_owned(directory: &Path) -> io::Result<()> {
    super::name_rules::remove()?;
    delete_routes(&recorded(directory))?;
    record(directory, &[])
}

/// Removes the direct routes that the content of a record lists.
pub(super) fn remove_recorded(record: &[u8]) -> io::Result<()> {
    delete_routes(&parse_routes(record))
}

fn delete_routes(routes: &[HostRoute]) -> io::Result<()> {
    routes.iter().try_for_each(net::delete_host_route)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_routes_round_trip_and_refuse_noise() {
        let route = HostRoute {
            destination: "203.0.113.7".parse().unwrap(),
            interface: 1_689_399_632_855_040,
            next_hop: "192.0.2.1".parse().unwrap(),
        };
        assert_eq!(
            parse_route("203.0.113.7 1689399632855040 192.0.2.1"),
            Some(route)
        );
        assert_eq!(parse_route("203.0.113.7 1689399632855040"), None);
        assert_eq!(parse_route("203.0.113.7 x 192.0.2.1"), None);
        assert_eq!(parse_route("203.0.113.7 1 192.0.2.1 extra"), None);
    }

    #[test]
    fn another_programs_host_route_is_neither_recorded_nor_overruled() {
        let route = |interface, next_hop: &str| HostRoute {
            destination: "203.0.113.7".parse().unwrap(),
            interface,
            next_hop: next_hop.parse().unwrap(),
        };
        let (wanted, elsewhere) = (route(1, "192.0.2.1"), route(2, "198.51.100.1"));
        let missing = |existing: &[HostRoute], recorded: &[HostRoute]| {
            missing_routes(vec![wanted], existing, recorded)
        };
        assert_eq!(missing(&[], &[]).unwrap(), [wanted]);
        assert_eq!(missing(&[wanted], &[]).unwrap(), []);
        assert!(missing(&[elsewhere], &[]).is_err());
        // Our own from before a network change.
        assert_eq!(missing(&[elsewhere], &[elsewhere]).unwrap(), [wanted]);
    }

    #[test]
    fn direct_routes_follow_the_default_route_of_their_family() {
        let route = |destination: &str, interface, next_hop: &str| HostRoute {
            destination: destination.parse().unwrap(),
            interface,
            next_hop: next_hop.parse().unwrap(),
        };
        let routes = [
            route("203.0.113.7", 1, "192.0.2.1"),
            route("2001:db8::7", 1, "fe80::1"),
        ];
        let same = Some((1, "192.0.2.1".parse().unwrap()));
        let same6 = Some((1, "fe80::1".parse().unwrap()));
        assert_eq!(moved_routes(&routes, same, same6), []);
        // Another gateway on the same interface, and another interface.
        assert_eq!(
            moved_routes(&routes, Some((1, "192.0.2.254".parse().unwrap())), same6),
            [(routes[0], route("203.0.113.7", 1, "192.0.2.254"))]
        );
        assert_eq!(
            moved_routes(&routes, same, Some((2, "fe80::1".parse().unwrap()))),
            [(routes[1], route("2001:db8::7", 2, "fe80::1"))]
        );
        assert_eq!(moved_routes(&routes, None, None), []);
    }

    #[test]
    fn own_servers_skip_placeholders_and_keep_the_suffix() {
        let adapter = ras::Adapter {
            view: crate::remote_access_windows::AdapterView {
                luid: 7,
                ppp: false,
                up: true,
                name: "Ethernet".into(),
                addresses: Vec::new(),
            },
            dns: ["192.0.2.53", "fec0:0:0:ffff::1", "127.0.0.1", "192.0.2.53"]
                .iter()
                .map(|text| text.parse().unwrap())
                .collect(),
            index: 4,
            suffix: "Corp.Example.".into(),
            guid: String::new(),
            kind: 6,
        };
        let (servers, names) = servers_of(&adapter);
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].address, "192.0.2.53".parse::<IpAddr>().unwrap());
        assert_eq!(servers[0].index, 4);
        assert_eq!(names, ["corp.example"]);
    }
}

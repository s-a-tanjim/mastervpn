//! Name rules and DNS choices on a phone, for sessions that need them: the
//! shared [`forwarder`](crate::names::forwarder) behind an address inside the
//! TUN.
//!
//! ```text
//! app ── resolver:53/UDP ─→ TUN ─→ Gate ─→ Forwarder ─┬ tunnel: a packet made here, into the engine
//!                                    │                ├ direct: a socket kept out of the VPN
//!                                    │                └ blocked: no such name
//!                                    └ translated address → the real one → engine (and back)
//! ```
//!
//! The system is told of one DNS server, the [`resolver`] of a range that is
//! routed from the start. It answers UDP on port 53 and resets TCP. What a
//! tunnel name resolves to is told as an address of the range
//! ([`translation`](super::translation)), so no route has to change while the
//! session runs.
//!
//! A lookup through the tunnel never uses a socket: its packet is given to the
//! engine, and [`Gate::inbound`] takes the reply out of what the engine
//! delivers. Between attempts nobody answers, so lookups fail.
use super::{
    TunnelHost, TunnelSettings,
    host::{Underlying, ask},
    packets::{self, End, addresses, parse_udp, readdress},
    translation::{RANGE_V4, in_range, ranges, resolver},
    tun::OpenTun,
};
use crate::names::{
    darwin::ordinary,
    forwarder::{Apply, Forwarder, Host, RawSock, Upstream, Work, unspecified},
    state::DomainState,
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use ipnet::IpNet;
use mastervpn_core::{
    app_rules::{AppMode, PackageRules},
    connection::model::FailureCode,
    domain::{
        DomainExit, Placement,
        message::{
            Query, RCODE_SERVFAIL, fitted, inspect_answer, is_reply_to, parse_query, query_edns,
            readdressed, relayed_query, reply_with,
        },
    },
    policy::is_local_address,
};
use std::{
    collections::HashMap,
    ffi::CString,
    io,
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use uuid::Uuid;

const PORT: u16 = 53;
/// Queries answered at a time, and as many waiting; more are dropped, and the
/// system asks again.
const MAX_IN_FLIGHT: usize = 64;
/// Lookups that wait for a reply through the tunnel: several servers may be
/// asked for one query.
const MAX_WAITING: usize = 256;
/// A cached address of the range means nothing after the session.
const LONGEST_TTL: u32 = 60;
/// What every client of DNS takes in a datagram, and what fits every link
/// with IPv6 (1280) behind its headers.
const SHORTEST_MESSAGE: u16 = 512;
const LONGEST_MESSAGE: u16 = 1232;
/// The longest headers before a DNS message.
const HEADERS: u16 = 48;
/// Where packets that this controller makes get their source ports.
const FIRST_PORT: u16 = 49_152;

/// Refuses what a phone could only ignore: `None` when these names can be
/// looked up and routed as the user asked. `known` are the addresses the
/// session is known to use inside the tunnel.
pub(super) fn unsupported(
    state: &DomainState,
    apps: Option<&PackageRules>,
    local: &[IpNet],
    known: &[IpAddr],
) -> Option<&'static str> {
    let apps_alone = apps.is_some_and(|apps| apps.mode == AppMode::TunnelOnly);
    let (rules, routes, lookup) = (state.rules(), state.routes(), state.lookup());
    if apps_alone && (!rules.direct().is_empty() || lookup.asks_direct()) {
        return Some("Apps that use nothing but the tunnel cannot have names outside it.");
    }
    if !rules.direct().is_empty() {
        // What the tunnel carries for another reason than a network wired by
        // hand, a direct name would have to be taken out of.
        let resolvers = lookup.routes.servers(DomainExit::Tunnel);
        let wired: Vec<IpNet> = rules
            .fixed()
            .iter()
            .copied()
            .chain(resolvers.chain(known.iter().copied()).map(IpNet::from))
            .collect();
        let wired = IpNet::aggregate(&wired);
        // An internal address stays in the tunnel whatever name leads to it.
        let stays = |route: &IpNet| {
            wired.iter().any(|network| network.contains(route)) || is_internal(route)
        };
        if routes.everything_else_tunneled() || !routes.destinations().iter().all(stays) {
            return Some("Names cannot leave a tunnel that takes everything else.");
        }
    }
    let known = known.iter().copied().chain(
        [DomainExit::Tunnel, DomainExit::Direct]
            .into_iter()
            .flat_map(|exit| lookup.routes.servers(exit)),
    );
    // One that takes everything else holds the ranges too, where nobody is.
    let routed = routes
        .destinations()
        .iter()
        .filter(|route| !routes.everything_else_tunneled() || within_ranges(route));
    let taken = routed.chain(rules.fixed()).chain(local).any(overlaps)
        || known.map(IpNet::from).any(|address| overlaps(&address));
    taken.then_some("A network overlaps the addresses that stand for names.")
}

/// Whether all of `network` is of one kind that is never on the Internet. One
/// wider than /8 may begin in one kind and end in another, so none is taken.
fn is_internal(network: &IpNet) -> bool {
    network.prefix_len() >= 8
        && is_local_address(network.network())
        && is_local_address(network.broadcast())
}

fn within_ranges(network: &IpNet) -> bool {
    ranges().iter().any(|range| range.contains(network))
}

fn overlaps(network: &IpNet) -> bool {
    within_ranges(network) || ranges().iter().any(|range| network.contains(range))
}

/// Refuses addresses that the server assigned out of the ranges.
pub(super) fn require_apart(settings: &TunnelSettings, dns: &[IpAddr]) -> Result<(), FailureCode> {
    let mut own = settings.addresses.iter().map(IpNet::addr);
    if own.any(in_range) || dns.iter().copied().any(in_range) {
        crate::log_error!(
            "names",
            "The server assigned an address of those that stand for names."
        );
        return Err(FailureCode::UnsupportedConfiguration);
    }
    Ok(())
}

/// Refuses a network under the VPN on which names cannot work.
pub(super) fn require_usable(underlying: &Underlying) -> Result<(), FailureCode> {
    if underlying.private_dns {
        crate::log_error!(
            "names",
            "Private DNS names a provider, so the system asks nobody else. Set it to automatic or off."
        );
        return Err(FailureCode::UnsupportedConfiguration);
    }
    if underlying.addresses.iter().any(overlaps) {
        crate::log_error!(
            "names",
            "The device's network overlaps the addresses that stand for names."
        );
        return Err(FailureCode::UnsupportedConfiguration);
    }
    Ok(())
}

/// Asks the device for its networks, and refuses as [`require_usable`].
pub(super) async fn usable_network(host: &Arc<dyn TunnelHost>) -> Result<Underlying, FailureCode> {
    let underlying = ask(host, |host| host.underlying()).await?;
    require_usable(&underlying)?;
    Ok(underlying)
}

/// The routes of a placeholder for a session with names: with its range, there
/// is a network to hold also where names alone use the tunnel.
pub(super) fn held_routes(routes: &[IpNet]) -> Vec<IpNet> {
    let mut held = routes.to_vec();
    held.push(RANGE_V4.into());
    held
}

/// Makes the resolver the only DNS server of `settings`, and routes the range
/// of each family the tunnel has an address in.
pub(super) fn with_resolver(mut settings: TunnelSettings) -> TunnelSettings {
    let has = |ipv4: bool| {
        let mut own = settings.addresses.iter();
        own.any(|address| address.addr().is_ipv4() == ipv4)
    };
    let routed = ranges()
        .into_iter()
        .filter(|range| has(range.addr().is_ipv4()));
    let routed: Vec<IpNet> = routed.collect();
    settings.dns_servers = vec![resolver(has(true))];
    settings.routes.extend(routed);
    settings
}

/// Where a packet from an app goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Way {
    /// Where it would go without names: the session's networks decide.
    Ordinary,
    /// Into the engine: it has the real address of a tunnel name now.
    Tunnel,
    /// Nowhere: it was for the resolver, or for an address nobody has.
    Taken,
}

/// Something an app sent to the resolver.
enum Asked {
    Query {
        client: SocketAddr,
        message: Vec<u8>,
    },
    /// The packet that answers another one.
    Reset(Vec<u8>),
}

/// Stands between the TUN and the engine, for the packets of both ways.
pub(super) struct Gate {
    state: Arc<DomainState>,
    resolver: SocketAddr,
    own: Vec<IpAddr>,
    waiting: Mutex<HashMap<u16, Waiting>>,
    asked: mpsc::Sender<Asked>,
}

/// A lookup sent through the tunnel, by the port it was sent from.
struct Waiting {
    client: SocketAddr,
    server: SocketAddr,
    id: u16,
    query: Query,
    reply: oneshot::Sender<Vec<u8>>,
}

/// Forgets a lookup that nobody waits for any more.
struct Registered<'a> {
    gate: &'a Gate,
    port: u16,
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        self.gate.waiting().remove(&self.port);
    }
}

impl Gate {
    fn waiting(&self) -> MutexGuard<'_, HashMap<u16, Waiting>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes what is for the resolver, and gives a packet for a translated
    /// address the real one.
    pub(super) fn outbound(&self, packet: &mut [u8]) -> Way {
        let Some((source, destination)) = addresses(packet) else {
            return Way::Taken;
        };
        if destination == self.resolver.ip() {
            if self.own.contains(&source) {
                self.ask(packet);
            }
            return Way::Taken;
        }
        if !in_range(destination) {
            return Way::Ordinary;
        }
        let translation = self.state.translation();
        if readdress(packet, End::Destination, |address| {
            translation.for_tunnel(address)
        }) {
            Way::Tunnel
        } else {
            Way::Taken
        }
    }

    /// Where too much waits already, the packet is dropped like any on a full
    /// link.
    fn ask(&self, packet: &[u8]) {
        let asked = match parse_udp(packet) {
            Some(datagram) if datagram.destination == self.resolver => Asked::Query {
                client: datagram.source,
                message: datagram.payload.to_vec(),
            },
            Some(_) => return,
            None => match packets::reset(packet) {
                Some(reset) => Asked::Reset(reset),
                None => return,
            },
        };
        let _ = self.asked.try_send(asked);
    }

    /// Whether a packet from the engine may go on to the apps; it then has the
    /// addresses they know.
    pub(super) fn inbound(&self, packet: &mut [u8]) -> bool {
        if self.take_reply(packet) {
            return false;
        }
        if !addresses(packet).is_some_and(|(_, destination)| !in_range(destination)) {
            return false;
        }
        let translation = self.state.translation();
        readdress(packet, End::Source, |address| translation.for_apps(address))
    }

    /// Takes a reply that exactly one waiting lookup asked for.
    fn take_reply(&self, packet: &[u8]) -> bool {
        let Some(datagram) = parse_udp(packet) else {
            return false;
        };
        let port = datagram.destination.port();
        let mut waiting = self.waiting();
        let expected = waiting.get(&port).is_some_and(|waiting| {
            waiting.client == datagram.destination
                && waiting.server == datagram.source
                && is_reply_to(&waiting.query, waiting.id, datagram.payload)
        });
        if expected && let Some(waiting) = waiting.remove(&port) {
            let _ = waiting.reply.send(datagram.payload.to_vec());
        }
        expected
    }

    /// A lookup from a port that no other one waits at.
    fn register(
        &self,
        own: IpAddr,
        server: SocketAddr,
        id: u16,
        query: Query,
    ) -> Option<(Registered<'_>, SocketAddr, oneshot::Receiver<Vec<u8>>)> {
        let mut waiting = self.waiting();
        if waiting.len() >= MAX_WAITING {
            return None;
        }
        let port = loop {
            let port = FIRST_PORT + random() % (u16::MAX - FIRST_PORT);
            if !waiting.contains_key(&port) {
                break port;
            }
        };
        let client = SocketAddr::new(own, port);
        let (reply, answered) = oneshot::channel();
        waiting.insert(
            port,
            Waiting {
                client,
                server,
                id,
                query,
                reply,
            },
        );
        Some((Registered { gate: self, port }, client, answered))
    }
}

/// From the system's source of randomness, which also makes UUIDs.
fn random() -> u16 {
    Uuid::new_v4().as_u128() as u16
}

/// The forwarder's way to its servers, and its table of addresses.
struct PhoneHost {
    host: Arc<dyn TunnelHost>,
    gate: Arc<Gate>,
    engine: mpsc::Sender<Vec<u8>>,
    /// The longest DNS message that fits the tunnel.
    longest: u16,
    refusal_told: AtomicBool,
}

impl PhoneHost {
    async fn through_the_tunnel(
        &self,
        server: SocketAddr,
        query: Query,
        message: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut own = self.gate.own.iter().copied();
        let own = own
            .find(|address| address.is_ipv4() == server.is_ipv4())
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        let id = random();
        let message = relayed_query(&query, message, id, self.longest);
        let (_registered, client, answered) = self
            .gate
            .register(own, server, id, query)
            .ok_or(io::ErrorKind::QuotaExceeded)?;
        let packet = packets::udp(client, server, &message).ok_or(io::ErrorKind::InvalidInput)?;
        self.engine
            .try_send(packet)
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        answered
            .await
            .map_err(|_| io::ErrorKind::ConnectionAborted.into())
    }

    async fn around_the_tunnel(
        &self,
        server: SocketAddr,
        query: Query,
        message: &[u8],
    ) -> io::Result<Vec<u8>> {
        let socket = std::net::UdpSocket::bind(SocketAddr::new(unspecified(server.ip()), 0))?;
        socket.set_nonblocking(true)?;
        let (socket, protected) = ask(&self.host, move |host| {
            let protected = host.protect(socket.as_raw_fd());
            (socket, protected)
        })
        .await
        .map_err(|_| io::ErrorKind::PermissionDenied)?;
        if !protected {
            if !self.refusal_told.swap(true, Ordering::Relaxed) {
                crate::log_error!(
                    "names",
                    "The system did not keep a lookup out of the tunnel."
                );
            }
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let socket = UdpSocket::from_std(socket)?;
        socket.connect(server).await?;
        let id = random();
        let message = relayed_query(&query, message, id, LONGEST_MESSAGE);
        socket.send(&message).await?;
        let mut reply = vec![0; usize::from(u16::MAX)];
        loop {
            let length = socket.recv(&mut reply).await?;
            let received = reply.get(..length).unwrap_or_default();
            if is_reply_to(&query, id, received) {
                return Ok(received.to_vec());
            }
        }
    }
}

impl Host for PhoneHost {
    /// Not used: no socket goes through the tunnel, and those around it are
    /// protected where they are made.
    fn prepare_upstream(&self, _: RawSock, _: &Upstream) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    async fn exchange(&self, upstream: Upstream, message: &[u8], _: bool) -> io::Result<Vec<u8>> {
        let query = parse_query(message).map_err(|_| io::ErrorKind::InvalidInput)?;
        let id = query.id.to_be_bytes();
        let mut reply = if upstream.direct {
            let server = upstream.target;
            #[cfg(test)]
            let server = self.host.whereabouts(server);
            self.around_the_tunnel(server, query, message).await?
        } else {
            self.through_the_tunnel(upstream.target, query, message)
                .await?
        };
        if let Some(first) = reply.get_mut(..2) {
            first.copy_from_slice(&id);
        }
        Ok(reply)
    }
}

impl Apply for PhoneHost {
    /// All of the batch, also after one that failed: the others are learned
    /// and will not come again.
    async fn apply(&self, work: &Work) -> bool {
        let translation = self.gate.state.translation();
        for address in &work.retire {
            translation.hold(*address);
        }
        let mut applied = true;
        for (address, placement) in &work.add {
            applied &= match placement {
                Placement::Tunnel => translation.assign(*address),
                Placement::Held | Placement::Blocked => {
                    translation.hold(*address);
                    true
                }
                Placement::Unchanged => true,
                // Refused at Connect (`unsupported`): the TUN's routes would
                // take it into the tunnel.
                Placement::Direct => false,
            };
        }
        applied
    }
}

/// What the packet path of an engine needs for names.
pub(super) struct NamesPath {
    pub gate: Arc<Gate>,
    /// Packets that this controller sends through the tunnel.
    pub made: mpsc::Receiver<Vec<u8>>,
}

/// The next packet that the controller itself sends through the tunnel; never
/// for a session without names.
pub(super) async fn made(path: &mut Option<NamesPath>) -> Vec<u8> {
    if let Some(path) = path
        && let Some(packet) = path.made.recv().await
    {
        return packet;
    }
    std::future::pending().await
}

/// The names side of one attempt, running from [`PhoneNames::start`] to
/// [`PhoneNames::stop`], or until it is dropped.
pub(super) struct PhoneNames {
    state: Arc<DomainState>,
    forwarder: Arc<Forwarder<PhoneHost>>,
    server: JoinHandle<()>,
}

impl PhoneNames {
    /// `settings` are in force on `tun`, and `dns` the VPN's own servers.
    pub(super) async fn start(
        state: &Arc<DomainState>,
        host: &Arc<dyn TunnelHost>,
        tun: &Arc<OpenTun>,
        settings: &TunnelSettings,
        dns: &[IpAddr],
    ) -> Result<(Self, NamesPath), FailureCode> {
        let resolver = settings.dns_servers.first().copied();
        let resolver = resolver.ok_or(FailureCode::DnsMissing)?;
        follow(state, &usable_network(host).await?);
        restore(state).await;
        let (asked, queries) = mpsc::channel(MAX_IN_FLIGHT);
        let (engine, made) = mpsc::channel(MAX_WAITING);
        let gate = Arc::new(Gate {
            state: state.clone(),
            resolver: SocketAddr::new(resolver, PORT),
            own: settings.addresses.iter().map(IpNet::addr).collect(),
            waiting: Mutex::default(),
            asked,
        });
        let longest = settings
            .mtu
            .saturating_sub(HEADERS)
            .clamp(SHORTEST_MESSAGE, LONGEST_MESSAGE);
        let phone = PhoneHost {
            host: host.clone(),
            gate: gate.clone(),
            engine,
            longest,
            refusal_told: AtomicBool::new(false),
        };
        let forwarder = Forwarder::without_listener(state.clone(), dns.to_vec(), phone);
        let forwarder = Arc::new(forwarder.map_err(|_| FailureCode::DnsMissing)?);
        let names = Self {
            state: state.clone(),
            server: tokio::spawn(serve(tun.clone(), forwarder.clone(), queries)),
            forwarder,
        };
        Ok((names, NamesPath { gate, made }))
    }

    /// Whether lookups are answered.
    pub(super) fn require_running(&self) -> Result<(), FailureCode> {
        if self.server.is_finished() || !self.forwarder.is_running() {
            crate::log_error!("names", "The DNS forwarder is not running.");
            return Err(FailureCode::PolicyVerificationFailed);
        }
        Ok(())
    }

    /// A regular look: the forwarder runs, and asks the servers of the network
    /// the device is on now.
    pub(super) async fn check(&self) -> Result<(), FailureCode> {
        self.require_running()?;
        follow(
            &self.state,
            &usable_network(&self.forwarder.host().host).await?,
        );
        Ok(())
    }

    /// When this returns, no lookup is answered and the TUN is let go.
    pub(super) async fn stop(mut self) {
        self.server.abort();
        let _ = (&mut self.server).await;
    }
}

impl Drop for PhoneNames {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Takes the DNS servers and search domains of the device's network.
fn follow(state: &DomainState, underlying: &Underlying) {
    let interface = underlying.interface.as_deref().unwrap_or_default();
    let index = index_of(interface);
    let servers: Vec<String> = underlying
        .dns_servers
        .iter()
        .filter(|server| !in_range(**server))
        .map(IpAddr::to_string)
        .collect();
    let (servers, names) = ordinary(&servers, &underlying.search_domains, None, interface, index);
    state.set_direct_servers(servers);
    state.set_network_names(names);
    let added = state.lookup().routes.servers(DomainExit::Direct);
    state.set_added_direct(added.map(|address| (address, index)).collect());
}

/// The interface's number, which a link-local address needs; 0 for none.
fn index_of(interface: &str) -> u32 {
    let Ok(name) = CString::new(interface) else {
        return 0;
    };
    // SAFETY: a NUL-terminated string that lives during the call.
    unsafe { libc::if_nametoindex(name.as_ptr()) }
}

/// Gives every address that an earlier attempt learned what it is to the apps:
/// that attempt may have ended before it did.
async fn restore(state: &DomainState) {
    let translation = state.translation();
    let learned = state.lock().await;
    for address in learned.tunnel() {
        translation.assign(*address);
    }
    for address in learned.held().iter().chain(learned.retired()) {
        translation.hold(*address);
    }
}

/// Answers the resolver's queries until it is stopped. An answer is written
/// only after [`PhoneHost::apply`] took its addresses.
async fn serve(
    tun: Arc<OpenTun>,
    forwarder: Arc<Forwarder<PhoneHost>>,
    mut queries: mpsc::Receiver<Asked>,
) {
    let mut answers = FuturesUnordered::new();
    loop {
        let packet = tokio::select! {
            Some(asked) = queries.recv(), if answers.len() < MAX_IN_FLIGHT => match asked {
                Asked::Reset(packet) => Some(packet),
                Asked::Query { client, message } => {
                    answers.push(answer(&forwarder, client, message));
                    None
                }
            },
            Some(packet) = answers.next() => packet,
            else => return,
        };
        if let Some(packet) = packet {
            // A TUN that takes no more drops it, as any link does.
            let _ = tun.write(&packet).await;
        }
    }
}

/// The packet that answers `message`, or `None` to stay silent.
async fn answer(
    forwarder: &Forwarder<PhoneHost>,
    client: SocketAddr,
    message: Vec<u8>,
) -> Option<Vec<u8>> {
    let host = forwarder.host();
    let query = parse_query(&message).ok()?;
    let edns = query_edns(&query, &message).ok()?;
    let reply = forwarder.answer(&message).await?;
    let takes = edns.map_or(SHORTEST_MESSAGE, |edns| edns.size.max(SHORTEST_MESSAGE));
    let longest = usize::from(takes.min(host.longest));
    let translation = host.gate.state.translation();
    let reply = inspect_answer(&query, &reply)
        .and_then(|answer| {
            readdressed(&query, &reply, &answer, LONGEST_TTL, |address| {
                translation.for_apps(address)
            })
        })
        .and_then(|changed| fitted(&query, changed.as_deref().unwrap_or(&reply), edns, longest))
        .unwrap_or_else(|_| reply_with(&query, &message, RCODE_SERVFAIL));
    packets::udp(host.gate.resolver, client, &reply)
}

#[cfg(test)]
pub(super) mod tests;

//! The domain-rule DNS forwarder, shared by Linux, macOS and Windows.
//!
//! The system resolver's only server for the tunnel is this forwarder, on a
//! loopback address (Linux: systemd-resolved's per-link server; macOS: the
//! dynamic store's DNS entry; Windows: the tunnel adapter's DNS server). It relays every query to the profile's DNS
//! servers through the tunnel. When the queried name matches a rule, it places
//! the answer's addresses (host routes and guard sets) *before* relaying the
//! answer, so an application's first packet already takes the ruled exit.
//!
//! Queries are served only when they come from this computer: UDP must arrive
//! on the loopback device (or the tunnel) from a loopback source, TCP from a
//! loopback peer. The kernel drops packets from outside that claim a loopback
//! source address. Windows reports no arrival interface here; its stack
//! accepts loopback sources only from the loopback interface, so the source
//! alone decides there.
//!
//! What touches the platform's guard, routes and sockets is a [`Host`].
//!
//! On phones no socket leads here: the app's own controller takes the queries
//! from the TUN and asks [`Forwarder::answer`].
use super::state::{Change, Chosen, DomainState, Lookup, Ruling};
use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
use mastervpn_core::{
    domain::{
        Admission, DomainExit, DomainRules, FIREFOX_CANARY, Learned, MAX_LEARNED,
        MAX_NEW_PER_ANSWER, Placement, expiry_deadline, is_app_dns,
        lookup::{LookupRoutes, LookupTarget, MAX_RESOLVERS},
        message::{
            Answer, AnswerAddress, MAX_MESSAGE, Query, RCODE_NXDOMAIN, RCODE_SERVFAIL, TYPE_A,
            TYPE_AAAA, TYPE_HTTPS, TYPE_SVCB, address_reply, inspect_answer, parse_query,
            reply_with, without_records, without_strays,
        },
    },
    policy::is_local_address,
};
use socket2::{Domain, Socket, Type};
use std::{
    collections::{BTreeSet, HashMap},
    future::Future,
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    panic::AssertUnwindSafe,
    sync::{
        Arc, MutexGuard, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::{Notify, watch},
    task::{AbortHandle, JoinSet},
    time::{Instant, MissedTickBehavior},
};

const PORT: u16 = 53;
/// Each upstream server gets this long to answer one query.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
/// A query unanswered this long is also sent to the next server.
const HEDGE_DELAY: Duration = Duration::from_millis(400);
/// How often learned direct addresses are checked for expiry.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
/// The longest an answer waits for its addresses' installation.
const INSTALL_WAIT: Duration = Duration::from_secs(30);
/// Each read of a TCP query, so idle connections free their slot soon.
const TCP_IDLE: Duration = Duration::from_secs(3);
const MAX_IN_FLIGHT: usize = 64;
const MAX_TCP_CONNECTIONS: usize = 16;
/// Before a socket is asked again after two errors in a row.
const ERROR_PAUSE: Duration = Duration::from_millis(250);
const MAX_UDP: usize = 4096;
/// The TTL of an answer relayed without its CNAMEs (see [`without_aliases`]).
const PLAIN_TTL: u32 = 60;
/// Exact names looked up one after another at connect (see [`primed_names`]).
const MAX_PRIMED: usize = 256;

/// A socket as the platform names it: a descriptor on Unix, a handle on
/// Windows.
#[cfg(unix)]
pub(crate) type RawSock = std::os::fd::RawFd;
#[cfg(windows)]
pub(crate) type RawSock = std::os::windows::io::RawSocket;

#[cfg(unix)]
pub(crate) fn raw(socket: &impl std::os::fd::AsRawFd) -> RawSock {
    socket.as_raw_fd()
}

#[cfg(windows)]
pub(crate) fn raw(socket: &impl std::os::windows::io::AsRawSocket) -> RawSock {
    socket.as_raw_socket()
}

/// The platform under the forwarder.
pub(crate) trait Host: Apply + Send + Sync + 'static {
    /// Readies an upstream socket before it connects: a tunnel server's
    /// socket leaves through the tunnel, a direct one around it.
    fn prepare_upstream(&self, socket: RawSock, upstream: &Upstream) -> io::Result<()>;

    /// One query to one server, and its reply.
    fn exchange(
        &self,
        upstream: Upstream,
        message: &[u8],
        tcp: bool,
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send
    where
        Self: Sized,
    {
        async move {
            if tcp {
                relay_tcp(self, upstream, message).await
            } else {
                relay_udp(self, upstream, message).await
            }
        }
    }

    /// Whether no client may learn `address` of a name that uses the tunnel,
    /// though the rules leave it where it is: for a platform on which nothing
    /// but its routes keeps a packet to it in the tunnel.
    fn withholds(&self, _address: IpAddr) -> bool {
        false
    }
}

pub(crate) struct Context<H> {
    pub state: Arc<DomainState>,
    /// The profile's DNS servers, reached through the tunnel.
    pub upstream: Vec<IpAddr>,
    pub listen: IpAddr,
    /// The tunnel's interface index.
    pub index: u32,
    pub host: H,
}

/// Why the forwarder did not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartError {
    /// No upstream server or no tunnel interface.
    InvalidConfiguration,
    /// The listen address could not be bound.
    Unavailable,
}

/// What the forwarder's tasks share.
struct Shared<H> {
    context: Context<H>,
    /// The tunnel server that answered last; queries start there.
    preferred: AtomicUsize,
    /// The same for this computer's own DNS servers (split DNS).
    direct_preferred: AtomicUsize,
    /// The same for each resolver the user added.
    added_preferred: [AtomicUsize; MAX_RESOLVERS],
    installs: Installs,
}

/// Tasks that serve until this is dropped; none ends by itself.
#[derive(Default)]
pub(super) struct Tasks {
    set: JoinSet<()>,
    started: Vec<AbortHandle>,
}

impl Tasks {
    fn spawn(&mut self, task: impl Future<Output = ()> + Send + 'static) {
        self.started.push(self.set.spawn(task));
    }

    fn all_run(&self) -> bool {
        self.started.iter().all(|task| !task.is_finished())
    }
}

/// Owns the listener, installer and expiry tasks; dropping it stops serving.
/// Its address is free for the next forwarder only after [`Self::stop`].
pub(crate) struct Forwarder<H> {
    tasks: Tasks,
    shared: Arc<Shared<H>>,
}

impl<H> Drop for Forwarder<H> {
    fn drop(&mut self) {
        // Answers waiting for a batch nobody will install now fail.
        self.shared.installs.abandon();
    }
}

impl<H> Forwarder<H> {
    /// The host the forwarder installs through.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub(crate) fn host(&self) -> &H {
        &self.shared.context.host
    }

    /// Whether its own tasks still run; they never end by themselves.
    pub(crate) fn is_running(&self) -> bool {
        self.tasks.all_run()
    }

    /// Ends the lookups under way too, and returns once the sockets are closed.
    pub async fn stop(mut self) {
        self.tasks.set.shutdown().await;
    }
}

impl<H: Host> Forwarder<H> {
    pub async fn start(context: Context<H>) -> Result<Self, StartError> {
        if context.upstream.is_empty() || context.index == 0 {
            return Err(StartError::InvalidConfiguration);
        }
        let listener = Listener::bind(context.listen, context.index)
            .await
            .map_err(|_| StartError::Unavailable)?;
        Ok(Self::serving(listener, context))
    }

    fn serving(listener: Listener, context: Context<H>) -> Self {
        Self::run(context, |shared| listener.serve(shared))
    }

    /// One that only [`Self::answer`] asks.
    #[cfg(mobile)]
    pub fn without_listener(
        state: Arc<DomainState>,
        upstream: Vec<IpAddr>,
        host: H,
    ) -> Result<Self, StartError> {
        if upstream.is_empty() {
            return Err(StartError::InvalidConfiguration);
        }
        let context = Context {
            state,
            upstream,
            listen: std::net::Ipv4Addr::UNSPECIFIED.into(),
            index: 0,
            host,
        };
        Ok(Self::run(context, |_| Tasks::default()))
    }

    /// The reply for one query, or `None` to stay silent (malformed input).
    #[cfg(mobile)]
    pub async fn answer(&self, message: &[u8]) -> Option<Vec<u8>> {
        answer(&self.shared, message, false).await
    }

    /// `serve` starts the tasks that take queries.
    fn run(context: Context<H>, serve: impl FnOnce(Arc<Shared<H>>) -> Tasks) -> Self {
        context.state.set_tunnel_servers(&context.upstream);
        let shared = Arc::new(Shared {
            context,
            preferred: AtomicUsize::new(0),
            direct_preferred: AtomicUsize::new(0),
            added_preferred: Default::default(),
            installs: Installs::default(),
        });
        let installer = shared.clone();
        let sweeper = shared.clone();
        let mut tasks = serve(shared.clone());
        tasks.spawn(async move {
            installer.installs.run(&installer.context.host).await;
        });
        tasks.spawn(async move {
            let mut ticker =
                tokio::time::interval_at(Instant::now() + SWEEP_INTERVAL, SWEEP_INTERVAL);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                sweep(
                    &sweeper.context.state,
                    &sweeper.installs,
                    Instant::now().into_std(),
                )
                .await;
            }
        });
        Self { tasks, shared }
    }
}

/// What answers the queries a [`Listener`] takes.
pub(super) trait Answers: Send + Sync + 'static {
    /// The reply for one query, or `None` to stay silent (malformed input).
    fn answer(&self, message: &[u8], tcp: bool) -> impl Future<Output = Option<Vec<u8>>> + Send;
}

impl<H: Host> Answers for Shared<H> {
    async fn answer(&self, message: &[u8], tcp: bool) -> Option<Vec<u8>> {
        answer(self, message, tcp).await
    }
}

/// The DNS sockets of one loopback address, for this computer's queries only.
pub(super) struct Listener {
    udp: UdpSocket,
    tcp: TcpListener,
    listen: IpAddr,
    loopback: u32,
    /// The interface whose resolver settings name this address.
    index: u32,
}

impl Listener {
    pub async fn bind(listen: IpAddr, index: u32) -> io::Result<Self> {
        Self::bind_to(SocketAddr::new(listen, PORT), index)
    }

    fn bind_to(address: SocketAddr, index: u32) -> io::Result<Self> {
        let listen = address.ip();
        let udp = UdpSocket::from_std(bound(address, Type::DGRAM)?.into())?;
        #[cfg(unix)]
        enable_packet_info(&udp, listen)?;
        let tcp = bound(address, Type::STREAM)?;
        tcp.listen(32)?;
        Ok(Self {
            udp,
            tcp: TcpListener::from_std(tcp.into())?,
            listen,
            loopback: loopback_index()?,
            index,
        })
    }

    /// The tasks that serve it. They own the sockets and every query under
    /// way, so all of it ends with them.
    pub fn serve(self, answers: Arc<impl Answers>) -> Tasks {
        let Self {
            udp,
            tcp,
            listen,
            loopback,
            index,
        } = self;
        let mut tasks = Tasks::default();
        tasks.spawn(serve_udp(udp, answers.clone(), listen, [loopback, index]));
        tasks.spawn(serve_tcp(tcp, answers));
        tasks
    }
}

/// A socket on `address` that no other program can share.
fn bound(address: SocketAddr, kind: Type) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind, None)?;
    // On Windows `SO_REUSEADDR` would let any account's socket bind the same
    // address and take queries.
    #[cfg(windows)]
    take_exclusively(&socket)?;
    // On Unix it only passes over connections of an earlier listener that are
    // still closing; two listeners never share an address.
    #[cfg(unix)]
    if kind == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    Ok(socket)
}

/// Before it is bound, so nothing else binds the same address after it.
#[cfg(windows)]
fn take_exclusively(socket: &Socket) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        SO_EXCLUSIVEADDRUSE, SOCKET, SOL_SOCKET, setsockopt,
    };
    let enable: i32 = 1;
    // SAFETY: a live socket and an i32 of the given size.
    let result = unsafe {
        setsockopt(
            raw(socket) as SOCKET,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&enable as *const i32).cast(),
            size_of::<i32>() as i32,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Runs one query or connection inside the task that serves its socket. A panic
/// ends only this one.
async fn contained(work: impl Future<Output = ()>) {
    let _ = AssertUnwindSafe(work).catch_unwind().await;
}

/// Errors of a socket. It is asked again at once after one, as a single
/// connection that failed is no fault of the socket, and otherwise only after
/// a pause.
#[derive(Default)]
struct Faults {
    in_a_row: u32,
    resume: Option<Instant>,
}

impl Faults {
    /// What `taken` holds, after counting it.
    fn seen<T>(&mut self, taken: io::Result<T>) -> Option<T> {
        match taken {
            Ok(taken) => {
                self.in_a_row = 0;
                Some(taken)
            }
            Err(_) => {
                self.in_a_row = self.in_a_row.saturating_add(1);
                self.resume = (self.in_a_row > 1).then(|| Instant::now() + ERROR_PAUSE);
                None
            }
        }
    }

    /// Goes on where it was when it is dropped and asked again.
    async fn pause(&mut self) {
        if let Some(resume) = self.resume {
            tokio::time::sleep_until(resume).await;
            self.resume = None;
        }
    }
}

async fn serve_udp<A: Answers>(
    socket: UdpSocket,
    answers: Arc<A>,
    listen: IpAddr,
    interfaces: [u32; 2],
) {
    let mut queries = FuturesUnordered::new();
    let mut buffer = vec![0u8; MAX_UDP];
    let mut faults = Faults::default();
    loop {
        let received = tokio::select! {
            biased;
            Some(()) = queries.next() => continue,
            received = async {
                faults.pause().await;
                receive(&socket, &mut buffer, listen).await
            } => received,
        };
        let Some((length, source, arrived)) = faults.seen(received) else {
            continue;
        };
        // Only this computer: the resolver's queries come from loopback, and
        // the kernel drops 127.0.0.0/8 sources arriving from any other device.
        let local = match arrived {
            Arrival::Interface(index) => interfaces.contains(&index),
            Arrival::Unknown => cfg!(windows),
        };
        if !local || !source.ip().is_loopback() {
            continue;
        }
        // Over capacity: drop, and let the resolver retry.
        if queries.len() >= MAX_IN_FLIGHT {
            continue;
        }
        let message = buffer[..length].to_vec();
        let (socket, answers) = (&socket, &answers);
        queries.push(contained(async move {
            if let Some(reply) = answers.answer(&message, false).await {
                let _ = socket.send_to(&reply, source).await;
            }
        }));
    }
}

async fn serve_tcp<A: Answers>(listener: TcpListener, answers: Arc<A>) {
    let mut connections = FuturesUnordered::new();
    let mut faults = Faults::default();
    loop {
        let accepted = tokio::select! {
            biased;
            Some(()) = connections.next() => continue,
            accepted = async {
                faults.pause().await;
                listener.accept().await
            } => accepted,
        };
        let Some((stream, peer)) = faults.seen(accepted) else {
            continue;
        };
        // A connection still closing would keep the next listener from the
        // address, which is taken exclusively: end it at once. Its replies
        // were read by then, or the client's time was over.
        #[cfg(windows)]
        if stream.set_zero_linger().is_err() {
            continue;
        }
        if !peer.ip().is_loopback() {
            continue;
        }
        if connections.len() >= MAX_TCP_CONNECTIONS {
            continue;
        }
        let answers = &answers;
        connections.push(contained(async move {
            let _ = serve_stream(stream, &**answers).await;
        }));
    }
}

async fn serve_stream(mut stream: TcpStream, answers: &impl Answers) -> io::Result<()> {
    loop {
        let mut length = [0u8; 2];
        match tokio::time::timeout(TCP_IDLE, stream.read_exact(&mut length)).await {
            Ok(Ok(_)) => {}
            _ => return Ok(()),
        }
        let mut message = vec![0u8; usize::from(u16::from_be_bytes(length))];
        tokio::time::timeout(TCP_IDLE, stream.read_exact(&mut message))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
        let Some(reply) = answers.answer(&message, true).await else {
            return Ok(());
        };
        let Ok(size) = u16::try_from(reply.len()) else {
            return Ok(());
        };
        stream.write_all(&size.to_be_bytes()).await?;
        stream.write_all(&reply).await?;
    }
}

/// The reply for one query, or `None` to stay silent (malformed input).
async fn answer<H: Host>(shared: &Shared<H>, message: &[u8], tcp: bool) -> Option<Vec<u8>> {
    let query = parse_query(message).ok()?;
    let name = query.name();
    let state = &shared.context.state;
    if name.as_deref() == Some(FIREFOX_CANARY)
        || (state.lookup().block_app_dns && name.as_deref().is_some_and(is_app_dns))
    {
        state.count_blocked();
        return Some(reply_with(&query, message, RCODE_NXDOMAIN));
    }
    let asked = query.lookup_name();
    if let Some((index, servers)) = asked
        .as_deref()
        .and_then(|name| state.other_vpn_servers(name))
    {
        // Its own servers or nobody: no other resolver learns the name.
        let upstreams = directly(servers.iter().map(|server| (*server, index)));
        let reply = ask(shared, &upstreams, &AtomicUsize::new(0), None, message, tcp).await;
        return Some(match reply {
            Some(reply) => settle(shared, &query, message, reply, None, DomainExit::Direct).await,
            None => reply_with(&query, message, RCODE_SERVFAIL),
        });
    }
    let lookup = state.lookup_for(asked.as_deref()).await;
    if lookup.target == LookupTarget::Blocked {
        state.count_blocked();
        return Some(reply_with(&query, message, RCODE_NXDOMAIN));
    }
    let Some((mut answered_by, mut reply)) = relay(shared, lookup, message, tcp).await else {
        return Some(reply_with(&query, message, RCODE_SERVFAIL));
    };
    // An answer that leads into the tunnel is placed there, whoever gave it.
    // One from outside is also asked again through the tunnel where the
    // traffic chose the resolver, so its addresses suit that exit; a resolver
    // the map names stays the only one that learns the name.
    let crossed = leads_into_tunnel(state, &query, &reply, answered_by);
    if crossed.is_some() && answered_by == DomainExit::Direct && lookup.chosen == Chosen::Traffic {
        let tunnel = Lookup {
            target: LookupTarget::Tunnel,
            ..lookup
        };
        match relay(shared, tunnel, message, tcp).await {
            Some((exit, tunneled)) => (answered_by, reply) = (exit, tunneled),
            None => return Some(reply_with(&query, message, RCODE_SERVFAIL)),
        }
    }
    if lookup.chosen == Chosen::Wire
        && answered_by == DomainExit::Tunnel
        && let Ok(answer) = inspect_answer(&query, &reply)
        && !state.tie(lookup.target, &answer.aliases, alias_deadline(&answer))
    {
        match without_aliases(&query, message, &answer) {
            Some(plain) => reply = plain,
            None => return Some(reply_with(&query, message, RCODE_SERVFAIL)),
        }
    }
    let ruled = name.as_deref().and_then(|name| state.ruling(name));
    let ruling = strictest([ruled, crossed]);
    Some(settle(shared, &query, message, reply, ruling, answered_by).await)
}

/// The ruling that keeps the most in the tunnel.
fn strictest(rulings: impl IntoIterator<Item = Option<Ruling>>) -> Option<Ruling> {
    rulings
        .into_iter()
        .flatten()
        .max_by_key(|ruling| (ruling.exit == DomainExit::Tunnel, !ruling.local_only))
}

/// The tunnel ruling an answer leads into, if any: that of a name it gives
/// the same addresses (see [`tunneled_names`]), or for one from outside the
/// tunnel, that of an address in a network wired to the tunnel by hand
/// (networks win over names, so its traffic would use the tunnel).
fn leads_into_tunnel(
    state: &DomainState,
    query: &Query,
    reply: &[u8],
    answered_by: DomainExit,
) -> Option<Ruling> {
    let answer = inspect_answer(query, reply).ok()?;
    let wired = answered_by == DomainExit::Direct
        && answer.addresses.iter().any(|found| {
            state
                .rules()
                .fixed()
                .iter()
                .any(|network| network.contains(&found.address))
                && state
                    .routes()
                    .destinations()
                    .iter()
                    .any(|route| route.contains(&found.address))
        });
    let wired = wired.then(|| DomainExit::Tunnel.into());
    strictest([wired, tunneled_names(state, &answer)])
}

/// The strictest tunnel ruling among the names `answer` gives its addresses
/// besides the question's: those of its CNAME chain, and any other whose
/// records it holds. A cache may answer such a name from this very answer, so
/// the forwarder would not be asked for it. A pushed domain alone keeps its
/// local-only ruling.
fn tunneled_names(state: &DomainState, answer: &Answer) -> Option<Ruling> {
    let strays = answer.strays.iter().filter(|stray| stray.same_address);
    strictest(
        answer
            .aliases
            .iter()
            .chain(strays.map(|stray| &stray.name))
            .map(|name| state.ruling(name).filter(tunneled)),
    )
}

fn tunneled(ruling: &Ruling) -> bool {
    ruling.exit == DomainExit::Tunnel
}

/// Places what `reply` holds, then returns what may be relayed of it.
/// `message` is the client's query, `ruled` the ruling known so far, and
/// `answered_by` the exit whose DNS servers gave `reply`.
async fn settle<H: Host>(
    shared: &Shared<H>,
    query: &Query,
    message: &[u8],
    mut reply: Vec<u8>,
    ruled: Option<Ruling>,
    answered_by: DomainExit,
) -> Vec<u8> {
    let servfail = || reply_with(query, message, RCODE_SERVFAIL);
    let state = &shared.context.state;
    let Ok(mut answer) = inspect_answer(query, &reply) else {
        // Where it leads cannot be told; one without answers leads nowhere.
        let empty = reply.get(6..8) == Some(&[0, 0]);
        return if ruled.is_none() && empty {
            reply
        } else {
            servfail()
        };
    };
    let ruling = strictest([ruled, tunneled_names(state, &answer)]);
    // The client asks for a tunnel-ruled name itself, or its addresses would
    // not be placed. A cached DNAME would lead names there unseen. Nor is an
    // address told beside the answer placed.
    let unasked = |name: &str| state.ruling(name).as_ref().is_some_and(tunneled);
    let unplaced = answer.addressed_beside && ruling.as_ref().is_some_and(tunneled);
    if answer.renames || unplaced || answer.strays.iter().any(|stray| unasked(&stray.name)) {
        let Ok(clean) = without_strays(query, &reply, &answer) else {
            return servfail();
        };
        let Ok(inspected) = inspect_answer(query, &clean) else {
            return servfail();
        };
        (answer, reply) = (inspected, clean);
    }
    match ruling {
        Some(ruling) => place(shared, query, message, reply, answer, ruling, answered_by).await,
        None => revive(shared, query, message, reply, &answer).await,
    }
}

/// How long an answer's CNAME targets are remembered at least: a cache may ask
/// for them by name until then.
fn alias_deadline(answer: &Answer) -> std::time::Instant {
    expiry_deadline(Instant::now().into_std(), answer.alias_ttl())
}

/// `answer` as if its addresses were the queried name's own, for when its
/// CNAME targets must not be relayed: the client learns none of them, so it
/// never asks for one. Only address queries have such a form; a service query
/// gets none of its optional records.
fn without_aliases(query: &Query, message: &[u8], answer: &Answer) -> Option<Vec<u8>> {
    if !matches!(query.qtype, TYPE_A | TYPE_AAAA | TYPE_HTTPS | TYPE_SVCB) {
        return None;
    }
    if answer.truncated {
        // Still truncated, so the client asks again over TCP.
        let mut reply = reply_with(query, message, 0);
        reply[2] |= 0x02;
        return Some(reply);
    }
    if answer.rcode != 0 {
        return Some(reply_with(query, message, answer.rcode));
    }
    let addresses: Vec<IpAddr> = answer.addresses.iter().map(|found| found.address).collect();
    let ttl = answer
        .addresses
        .iter()
        .filter_map(|found| answer.ttl(found.record))
        .fold(PLAIN_TTL, u32::min);
    Some(address_reply(query, message, &addresses, ttl))
}

/// The exit a ruled answer's CNAME targets keep, given whether the DNS server
/// that answered is inside the tunnel. One outside it may not tie a name to
/// Direct: its answer could otherwise carve any name out of the tunnel.
fn alias_exit(exit: DomainExit, answered_by: DomainExit) -> Option<DomainExit> {
    match (exit, answered_by) {
        (DomainExit::Tunnel, _) => Some(DomainExit::Tunnel),
        (DomainExit::Direct, DomainExit::Tunnel) => Some(DomainExit::Direct),
        (DomainExit::Direct, DomainExit::Direct) => None,
    }
}

/// What one ruled answer requires, decided under the domain lock.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Decision {
    /// Addresses to install before relaying, with their placement.
    pub new: Vec<(IpAddr, Placement)>,
    /// Direct addresses to forget first: to make room for `new`, or because
    /// `new` moves them into the tunnel.
    pub evict: Vec<IpAddr>,
    /// Tunnel addresses that give up their route first, for the same.
    pub retire: Vec<IpAddr>,
    /// Addresses of a tunnel-ruled name that need no route, to keep from
    /// direct rules (see [`Learned::claim`]).
    pub claim: BTreeSet<IpAddr>,
    /// Answer records to remove from the relayed answer.
    pub withheld: BTreeSet<usize>,
    /// Fail the query: a tunnel-ruled address could not be placed.
    pub fail: bool,
}

/// Places an answer's addresses. Whatever a direct-ruled name resolves to, an
/// address a tunnel-ruled name resolved to stays in the tunnel, and one that
/// went direct before is taken back. `busy` marks addresses whose installation
/// or removal is in flight; they are never evicted to make room.
pub(crate) fn decide(
    state: &DomainState,
    learned: &Learned,
    ruling: Ruling,
    addresses: &[AnswerAddress],
    upstream: &[IpAddr],
    busy: impl Fn(IpAddr) -> bool,
) -> Decision {
    let carriable = state.carriable();
    let now = Instant::now().into_std();
    let mut decision = Decision::default();
    let mut room = MAX_LEARNED.saturating_sub(learned.len());
    let mut full = Vec::new();
    let mut fresh = 0;
    for found in addresses {
        // The forwarder's own upstream must keep using the tunnel.
        if upstream.contains(&found.address) {
            continue;
        }
        // Another VPN's networks come before every rule of ours.
        if state.other_vpn_takes(found.address) {
            continue;
        }
        // What a direct rule would do with it, and whether this is the name of
        // a tunnel rule that keeps it from that.
        let place = |exit| {
            state
                .rules()
                .place(exit, found.address, state.routes(), &carriable)
        };
        let unruled = ruling.local_only && !is_local_address(found.address);
        let tunneled = ruling.exit == DomainExit::Tunnel && !unruled;
        let known = learned.placement_of(found.address);
        let reclaimed = tunneled && known == Some(Placement::Direct);
        let placement = match known {
            Some(_) if reclaimed && carriable.carries(found.address) => Placement::Tunnel,
            Some(_) if reclaimed => Placement::Held,
            Some(placement) => placement,
            None if unruled => Placement::Unchanged,
            None => match place(ruling.exit) {
                Placement::Direct if learned.is_claimed(found.address, now) => Placement::Unchanged,
                placement => placement,
            },
        };
        if tunneled
            && placement == Placement::Unchanged
            && place(DomainExit::Direct) == Placement::Direct
            && !decision.claim.contains(&found.address)
        {
            // Nor can one answer fill the claims: the client does not learn
            // an address that is not claimed.
            if decision.claim.len() == MAX_NEW_PER_ANSWER {
                decision.withheld.insert(found.record);
                continue;
            }
            decision.claim.insert(found.address);
        }
        let admission = if reclaimed {
            Admission::New
        } else {
            learned.admit(placement, found.address)
        };
        match admission {
            Admission::New | Admission::Full => {
                let entry = (found.address, placement);
                if decision.new.contains(&entry) || full.contains(&entry) {
                } else if fresh == MAX_NEW_PER_ANSWER {
                    // One answer cannot fill the session: past the cap a
                    // tunnel-ruled address is withheld, a direct one stays
                    // tunneled.
                    if placement != Placement::Direct {
                        decision.withheld.insert(found.record);
                    }
                    continue;
                } else if reclaimed {
                    // It takes its own room.
                    fresh += 1;
                    decision.evict.push(found.address);
                    decision.new.push(entry);
                } else if room > 0 {
                    fresh += 1;
                    room -= 1;
                    decision.new.push(entry);
                } else {
                    fresh += 1;
                    full.push(entry);
                }
            }
            Admission::Known => {}
        }
        if matches!(placement, Placement::Held | Placement::Blocked) {
            decision.withheld.insert(found.record);
        }
    }
    if !full.is_empty() {
        // Make room by forgetting the least recently answered addresses whose
        // fallback is the tunnel; tunnel-ruled addresses get room first, and
        // may also take that of tunnel-ruled ones whose answers expired.
        full.sort_by_key(|(_, placement)| *placement == Placement::Direct);
        let named: BTreeSet<_> = addresses.iter().map(|found| found.address).collect();
        let mut candidates = learned
            .oldest_expiring(full.len(), |address| {
                named.contains(&address) || busy(address)
            })
            .into_iter();
        let mut retirable = learned
            .retirable(full.len(), now, |address| {
                named.contains(&address) || busy(address)
            })
            .into_iter();
        for entry in full {
            if let Some(old) = candidates.next() {
                decision.evict.push(old);
                decision.new.push(entry);
            } else if entry.1 == Placement::Direct {
                // A direct-ruled address that cannot be learned stays tunneled.
            } else if let Some(old) = retirable.next() {
                decision.retire.push(old);
                decision.new.push(entry);
            } else {
                // Never let a tunnel-ruled address fall back to direct.
                decision.fail = true;
            }
        }
    }
    decision
}

/// Whether an answer's CNAME chain passes a name that goes direct. A cache
/// that knew the chain would ask for that name instead, or have its addresses
/// already, and the tunnel-ruled name that led to it would go direct too.
fn leads_to_direct(state: &DomainState, answer: &Answer) -> bool {
    answer.aliases.iter().any(|alias| {
        state
            .ruling(alias)
            .is_some_and(|ruling| ruling.exit == DomainExit::Direct)
    })
}

/// Places a ruled answer's addresses, then returns what may be relayed.
/// `message` is the client's query; `answered_by` the exit whose DNS
/// servers gave `reply`, which reads as `answer`.
async fn place<H: Host>(
    shared: &Shared<H>,
    query: &Query,
    message: &[u8],
    mut reply: Vec<u8>,
    mut answer: Answer,
    ruling: Ruling,
    answered_by: DomainExit,
) -> Vec<u8> {
    let servfail = || reply_with(query, message, RCODE_SERVFAIL);
    let state = &shared.context.state;
    // A resolver that still caches this name's CNAME asks for the target by
    // name next time. A target of a tunnel-ruled name that goes direct, or
    // that cannot be remembered, would then leave the tunnel, so the client
    // does not learn it, or the query fails.
    let remember = |exit| {
        let ruling = Ruling { exit, ..ruling };
        state.remember(ruling, &answer.aliases, alias_deadline(&answer))
    };
    let relayable = match alias_exit(ruling.exit, answered_by) {
        Some(DomainExit::Tunnel) => {
            !leads_to_direct(state, &answer) && remember(DomainExit::Tunnel)
        }
        Some(DomainExit::Direct) => {
            remember(DomainExit::Direct);
            true
        }
        None => true,
    };
    if !relayable {
        let Some(plain) = without_aliases(query, message, &answer) else {
            return servfail();
        };
        let Ok(inspected) = inspect_answer(query, &plain) else {
            return servfail();
        };
        (answer, reply) = (inspected, plain);
    }
    finish(
        shared,
        query,
        message,
        &reply,
        ruling,
        &answer,
        &answer.addresses,
    )
    .await
}

/// An answer no rule governs, relayed as it is unless it names an address an
/// earlier tunnel rule still protects without a route: that one is routed
/// again, or the name would lead to a blocked address.
async fn revive<H: Host>(
    shared: &Shared<H>,
    query: &Query,
    message: &[u8],
    reply: Vec<u8>,
    answer: &Answer,
) -> Vec<u8> {
    let state = &shared.context.state;
    if !state.has_retired() {
        return reply;
    }
    let retired: Vec<AnswerAddress> = {
        let learned = state.lock_unsettled().await;
        answer
            .addresses
            .iter()
            .filter(|found| learned.retired().contains(&found.address))
            .copied()
            .collect()
    };
    if retired.is_empty() {
        return reply;
    }
    let ruling = DomainExit::Tunnel.into();
    finish(shared, query, message, &reply, ruling, answer, &retired).await
}

/// Places `addresses` of `answer` under `ruling`, then returns what may be
/// relayed of `reply`.
async fn finish<H: Host>(
    shared: &Shared<H>,
    query: &Query,
    message: &[u8],
    reply: &[u8],
    ruling: Ruling,
    answer: &Answer,
    addresses: &[AnswerAddress],
) -> Vec<u8> {
    let servfail = || reply_with(query, message, RCODE_SERVFAIL);
    let state = &shared.context.state;
    let now = Instant::now().into_std();
    // A resolver asked around the tunnel, this network's or an added one, is
    // placed like any address: its rule protects everything else at it, and
    // the forwarder's own sockets pass anyway.
    let mut upstream = shared.context.upstream.clone();
    upstream.extend(state.lookup().routes.servers(DomainExit::Tunnel));
    let Some(admitted) = admit(
        state,
        &shared.installs,
        &upstream,
        ruling,
        addresses,
        |found| expiry_deadline(now, answer.ttl(found.record).unwrap_or(0)),
    )
    .await
    else {
        return servfail();
    };
    // Nothing is relayed before every address in it is installed, including
    // addresses an earlier answer recorded whose installation is in flight.
    if !wait(admitted.tickets).await {
        return servfail();
    }
    let mut withheld = admitted.withheld;
    if tunneled(&ruling) {
        let host = &shared.context.host;
        let kept = addresses
            .iter()
            .filter(|found| host.withholds(found.address));
        withheld.extend(kept.map(|found| found.record));
    }
    if withheld.is_empty() {
        return reply.to_vec();
    }
    without_records(query, reply, answer, &withheld).unwrap_or_else(|_| servfail())
}

struct Admitted {
    withheld: BTreeSet<usize>,
    /// Installations the answer must wait for.
    tickets: Vec<Ticket>,
}

/// Records a ruled answer's addresses and schedules their installation;
/// `None` fails the query. The lock is held only for this bookkeeping.
async fn admit(
    state: &Arc<DomainState>,
    installs: &Installs,
    upstream: &[IpAddr],
    ruling: Ruling,
    addresses: &[AnswerAddress],
    deadline: impl Fn(&AnswerAddress) -> std::time::Instant,
) -> Option<Admitted> {
    let mut learned = state.lock_unsettled().await;
    let decision = decide(state, &learned, ruling, addresses, upstream, |address| {
        installs.busy(address)
    });
    if decision.fail {
        return None;
    }
    let now = Instant::now().into_std();
    for found in addresses {
        if decision.claim.contains(&found.address) {
            learned.claim(found.address, deadline(found), now);
        }
    }
    if !decision.new.is_empty() {
        // Learned is the intended state: record before installing, so a
        // partial failure shows up in verification instead of being hidden.
        let change = state.begin();
        for address in &decision.evict {
            learned.forget(*address);
        }
        for address in &decision.retire {
            learned.retire(*address);
        }
        for (address, placement) in &decision.new {
            learned.record(*placement, *address);
        }
        installs.schedule(
            change,
            Work {
                add: decision.new,
                expire: decision.evict,
                retire: decision.retire,
            },
        );
    }
    for found in addresses {
        learned.seen(found.address, deadline(found));
    }
    for _ in &decision.withheld {
        learned.note_refused();
    }
    state.publish(&learned);
    let tickets = installs.tickets(addresses.iter().map(|found| found.address));
    Some(Admitted {
        withheld: decision.withheld,
        tickets,
    })
}

/// Forgets direct addresses whose answers expired and schedules their
/// removal. Only placements whose fallback is the tunnel ever expire
/// ([`Placement::expires`]), and addresses with work in flight are skipped.
async fn sweep(state: &Arc<DomainState>, installs: &Installs, now: std::time::Instant) {
    let mut learned = state.lock_unsettled().await;
    let expired = learned.expired(now, |address| installs.busy(address));
    if expired.is_empty() {
        return;
    }
    let change = state.begin();
    for address in &expired {
        learned.forget(*address);
    }
    state.publish(&learned);
    installs.schedule(
        change,
        Work {
            expire: expired,
            ..Default::default()
        },
    );
}

/// Guard and route work for one batch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Work {
    /// Addresses to protect or allow, then route.
    pub add: Vec<(IpAddr, Placement)>,
    /// Direct addresses to forget, before `add`: route first, then guard. One
    /// that `add` names too moves into the tunnel.
    pub expire: Vec<IpAddr>,
    /// Tunnel addresses whose route goes, before `add`; the guard keeps
    /// protecting them (see [`Learned::retire`]).
    pub retire: Vec<IpAddr>,
}

/// Applies one batch of [`Work`]: for `add`, the guard first, then routes
/// (a tunnel-ruled address is protected before it is routed, a direct one
/// allowed before its route leaves the tunnel); for `expire`, the reverse.
pub(crate) trait Apply {
    /// `false` when an added address may not be installed. A failed removal
    /// leaves the platform ahead of the learned sets; verification reports
    /// it, and it does not fail the answers.
    fn apply(&self, work: &Work) -> impl Future<Output = bool> + Send;
}

/// Group commit for learned addresses. Answers record under the domain lock
/// and add their new addresses to the open batch; one installer takes the
/// whole batch at a time, so every answer that arrived while the previous
/// batch was installing shares one nft transaction and one route batch.
#[derive(Default)]
struct Installs {
    pending: std::sync::Mutex<Pending>,
    wake: Notify,
}

#[derive(Default)]
struct Pending {
    next: u64,
    /// The batch answers still add to.
    open: Option<Batch>,
    /// Addresses with work scheduled or running, and the batch doing it.
    in_flight: HashMap<IpAddr, Ticket>,
}

struct Batch {
    id: u64,
    work: Work,
    done: watch::Sender<Option<bool>>,
    /// Keeps the generation odd until the batch is applied.
    _change: Change,
}

/// A wait for one batch: `Some(installed)` once applied.
#[derive(Clone)]
struct Ticket {
    batch: u64,
    done: watch::Receiver<Option<bool>>,
}

impl Installs {
    fn pending(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn busy(&self, address: IpAddr) -> bool {
        self.pending().in_flight.contains_key(&address)
    }

    /// Adds `work`, recorded within `change`, to the open batch. Call with
    /// the domain lock held, so a later answer that finds these addresses
    /// learned also finds them here.
    fn schedule(&self, change: Change, work: Work) {
        let mut pending = self.pending();
        let Pending {
            next,
            open,
            in_flight,
        } = &mut *pending;
        // A batch already open holds a change of its own, so `change` can end
        // here without the generation settling.
        let batch = open.get_or_insert_with(|| {
            *next += 1;
            Batch {
                id: *next,
                work: Work::default(),
                done: watch::Sender::new(None),
                _change: change,
            }
        });
        let ticket = Ticket {
            batch: batch.id,
            done: batch.done.subscribe(),
        };
        for address in work.expire {
            // Still to be installed: it never is, so nothing is removed.
            if let Some(position) = batch.work.add.iter().position(|(new, _)| *new == address) {
                batch.work.add.swap_remove(position);
                continue;
            }
            in_flight.insert(address, ticket.clone());
            batch.work.expire.push(address);
        }
        for address in work.retire {
            in_flight.insert(address, ticket.clone());
            batch.work.retire.push(address);
        }
        for (address, placement) in work.add {
            // Forgotten or retired and named again before its removal ran: it
            // is still installed as it was, so cancel the removal instead.
            let removals = match placement {
                Placement::Direct => &mut batch.work.expire,
                _ => &mut batch.work.retire,
            };
            if let Some(position) = removals.iter().position(|old| *old == address) {
                removals.swap_remove(position);
                in_flight.remove(&address);
                continue;
            }
            in_flight.insert(address, ticket.clone());
            batch.work.add.push((address, placement));
        }
        drop(pending);
        self.wake.notify_one();
    }

    /// The batches `addresses` wait for. Call with the domain lock held.
    fn tickets(&self, addresses: impl IntoIterator<Item = IpAddr>) -> Vec<Ticket> {
        let pending = self.pending();
        let mut tickets: Vec<Ticket> = Vec::new();
        for address in addresses {
            if let Some(ticket) = pending.in_flight.get(&address)
                && !tickets.iter().any(|known| known.batch == ticket.batch)
            {
                tickets.push(ticket.clone());
            }
        }
        tickets
    }

    /// The single installer: applies one batch at a time, forever.
    async fn run(&self, apply: &(impl Apply + Sync)) {
        loop {
            let batch = self.pending().open.take();
            let Some(batch) = batch else {
                self.wake.notified().await;
                continue;
            };
            let installed = apply.apply(&batch.work).await;
            self.pending()
                .in_flight
                .retain(|_, ticket| ticket.batch != batch.id);
            batch.done.send_replace(Some(installed));
            // Dropping the batch ends its change.
        }
    }

    /// Drops work no installer will take; its answers fail.
    fn abandon(&self) {
        let mut pending = self.pending();
        pending.open = None;
        pending.in_flight.clear();
    }
}

/// `true` once every ticket's batch installed; `false` if one failed, was
/// abandoned, or took longer than [`INSTALL_WAIT`].
async fn wait(tickets: Vec<Ticket>) -> bool {
    for mut ticket in tickets {
        let outcome =
            tokio::time::timeout(INSTALL_WAIT, ticket.done.wait_for(Option::is_some)).await;
        match outcome {
            Ok(Ok(value)) if *value == Some(true) => {}
            _ => return false,
        }
    }
    true
}

/// Where one upstream query goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Upstream {
    pub target: SocketAddr,
    /// The interface the socket leaves by: the tunnel's, or for a direct
    /// server the one it was found on.
    pub index: u32,
    /// A DNS server outside the tunnel: the socket must go around the
    /// tunnel's routes.
    pub direct: bool,
}

/// Sends the query to the DNS servers `lookup` names, starting with the one
/// that answered last (see [`hedged`]). Nobody else is asked when they fail.
/// Only where the traffic chose this computer's own servers and it has none,
/// the tunnel's answer instead. Returns the exit the answer came through.
async fn relay<H: Host>(
    shared: &Shared<H>,
    lookup: Lookup,
    message: &[u8],
    tcp: bool,
) -> Option<(DomainExit, Vec<u8>)> {
    let context = &shared.context;
    let state = &context.state;
    let network = state.direct_servers();
    let target = match lookup {
        Lookup {
            target: LookupTarget::Network,
            chosen: Chosen::Traffic,
        } if network.is_empty() => LookupTarget::Tunnel,
        lookup => lookup.target,
    };
    let through_tunnel = |servers: &[IpAddr]| -> Vec<Upstream> {
        servers
            .iter()
            .map(|address| Upstream {
                target: SocketAddr::new(*address, PORT),
                index: context.index,
                direct: false,
            })
            .collect()
    };
    let (exit, upstreams, preferred) = match target {
        LookupTarget::Blocked => return None,
        LookupTarget::Tunnel => (
            DomainExit::Tunnel,
            through_tunnel(&context.upstream),
            &shared.preferred,
        ),
        LookupTarget::Network => (
            DomainExit::Direct,
            directly(network.iter().map(|server| (server.address, server.index))),
            &shared.direct_preferred,
        ),
        LookupTarget::Custom(position) => {
            let resolver = state.lookup().routes.resolvers().get(position)?;
            let upstreams = match resolver.exit {
                DomainExit::Tunnel => {
                    let carriable = state.carriable();
                    let mut servers = resolver.addresses.clone();
                    servers.retain(|address| carriable.carries(*address));
                    through_tunnel(&servers)
                }
                // Never around the tunnel at an address that turned out to
                // be the VPN's own server or another VPN's.
                DomainExit::Direct => {
                    directly(state.added_direct().into_iter().filter(|(address, _)| {
                        resolver.addresses.contains(address)
                            && !context.upstream.contains(address)
                            && !state.other_vpn_takes(*address)
                    }))
                }
            };
            (
                resolver.exit,
                upstreams,
                shared.added_preferred.get(position)?,
            )
        }
    };
    let reply = ask(shared, &upstreams, preferred, Some(target), message, tcp).await?;
    Some((exit, reply))
}

/// Servers reached around the tunnel, each through its own interface.
pub(super) fn directly(servers: impl Iterator<Item = (IpAddr, u32)>) -> Vec<Upstream> {
    servers
        .map(|(address, index)| Upstream {
            target: direct_target(address, index),
            index,
            direct: true,
        })
        .collect()
}

/// The first reply of `upstreams`, asked from the one that answered last.
/// `counted` is the resolver whose status figures the queries belong to.
async fn ask<H: Host>(
    shared: &Shared<H>,
    upstreams: &[Upstream],
    preferred: &AtomicUsize,
    counted: Option<LookupTarget>,
    message: &[u8],
    tcp: bool,
) -> Option<Vec<u8>> {
    if upstreams.is_empty() {
        return None;
    }
    let context = &shared.context;
    let start = preferred.load(Ordering::Relaxed) % upstreams.len();
    let state = &context.state;
    let (server, reply) = hedged(
        upstreams.len(),
        start,
        |position| context.host.exchange(upstreams[position], message, tcp),
        |position, answered| {
            if let Some(target) = counted {
                state.count(target, upstreams[position].target.ip(), answered);
            }
        },
    )
    .await?;
    preferred.store(server, Ordering::Relaxed);
    Some(reply)
}

/// A link-local server is only meaningful on its own link.
fn direct_target(address: IpAddr, index: u32) -> SocketAddr {
    match address {
        IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80 => {
            SocketAddr::V6(SocketAddrV6::new(v6, PORT, 0, index))
        }
        _ => SocketAddr::new(address, PORT),
    }
}

/// Asks `count` servers in turn from `start`, returning the first reply and
/// who sent it. The next server is asked [`HEDGE_DELAY`] after the previous
/// one, or at once when every server asked so far has failed; earlier ones
/// keep their chance to answer. Each server gets [`UPSTREAM_TIMEOUT`], so the
/// whole query is bounded by `(count - 1) * HEDGE_DELAY + UPSTREAM_TIMEOUT`.
/// `settled` hears each server that answered (true), or that failed or was
/// silent for its whole time; one still asked when another answers is neither.
pub(super) async fn hedged<F, Fut>(
    count: usize,
    start: usize,
    ask: F,
    settled: impl Fn(usize, bool),
) -> Option<(usize, Vec<u8>)>
where
    F: Fn(usize) -> Fut,
    Fut: Future<Output = io::Result<Vec<u8>>>,
{
    let mut running = FuturesUnordered::new();
    let mut asked = 0;
    let mut hedge_at = Instant::now();
    loop {
        if asked < count && (running.is_empty() || Instant::now() >= hedge_at) {
            let position = (start + asked) % count;
            asked += 1;
            running.push(
                tokio::time::timeout(UPSTREAM_TIMEOUT, ask(position))
                    .map(move |result| (position, result)),
            );
            hedge_at = Instant::now() + HEDGE_DELAY;
            continue;
        }
        if running.is_empty() {
            return None;
        }
        tokio::select! {
            Some((position, result)) = running.next() => {
                let reply = result.ok().and_then(Result::ok);
                settled(position, reply.is_some());
                if let Some(reply) = reply {
                    return Some((position, reply));
                }
                // That server failed: ask the next one now.
                hedge_at = Instant::now();
            }
            () = tokio::time::sleep_until(hedge_at), if asked < count => {}
        }
    }
}

async fn relay_udp(host: &impl Host, upstream: Upstream, message: &[u8]) -> io::Result<Vec<u8>> {
    let target = upstream.target;
    let socket = UdpSocket::bind(SocketAddr::new(unspecified(target.ip()), 0)).await?;
    host.prepare_upstream(raw(&socket), &upstream)?;
    socket.connect(target).await?;
    socket.send(message).await?;
    let mut buffer = vec![0u8; MAX_UDP];
    let length = socket.recv(&mut buffer).await?;
    buffer.truncate(length);
    Ok(buffer)
}

async fn relay_tcp(host: &impl Host, upstream: Upstream, message: &[u8]) -> io::Result<Vec<u8>> {
    let target = upstream.target;
    let socket = if target.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    host.prepare_upstream(raw(&socket), &upstream)?;
    let mut stream = socket.connect(target).await?;
    let length = u16::try_from(message.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(message).await?;
    let mut size = [0u8; 2];
    stream.read_exact(&mut size).await?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(size))];
    stream.read_exact(&mut reply).await?;
    if reply.len() > MAX_MESSAGE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(reply)
}

pub(crate) fn unspecified(address: IpAddr) -> IpAddr {
    if address.is_ipv4() {
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    }
}

/// Where a datagram arrived.
#[derive(Clone, Copy)]
enum Arrival {
    #[cfg_attr(windows, allow(dead_code))]
    Interface(u32),
    /// Not reported (Windows), or absent from the control data.
    Unknown,
}

#[cfg(windows)]
fn loopback_index() -> io::Result<u32> {
    Ok(0)
}

#[cfg(unix)]
fn loopback_index() -> io::Result<u32> {
    #[cfg(target_os = "macos")]
    let name = c"lo0";
    #[cfg(not(target_os = "macos"))]
    let name = c"lo";
    // SAFETY: a NUL-terminated static name.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(index)
    }
}

#[cfg(unix)]
fn enable_packet_info(socket: &UdpSocket, listen: IpAddr) -> io::Result<()> {
    use std::{mem::size_of, os::fd::AsRawFd};
    let enable: libc::c_int = 1;
    let (level, option) = if listen.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_PKTINFO)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
    };
    // SAFETY: a valid descriptor and a live c_int of the given size.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&enable as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// One datagram with its source and the interface it arrived on.
#[cfg(unix)]
async fn receive(
    socket: &UdpSocket,
    buffer: &mut [u8],
    listen: IpAddr,
) -> io::Result<(usize, SocketAddr, Arrival)> {
    use std::os::fd::AsRawFd;
    socket
        .async_io(tokio::io::Interest::READABLE, || {
            receive_now(socket.as_raw_fd(), buffer, listen)
        })
        .await
}

/// One datagram with its source; Windows does not say where it arrived.
#[cfg(windows)]
async fn receive(
    socket: &UdpSocket,
    buffer: &mut [u8],
    listen: IpAddr,
) -> io::Result<(usize, SocketAddr, Arrival)> {
    let (length, source) = socket.recv_from(buffer).await?;
    if source.is_ipv4() != listen.is_ipv4() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((length, source, Arrival::Unknown))
}

#[cfg(unix)]
fn receive_now(
    fd: i32,
    buffer: &mut [u8],
    listen: IpAddr,
) -> io::Result<(usize, SocketAddr, Arrival)> {
    use std::mem::{size_of, zeroed};
    // SAFETY: every pointer below refers to a live, correctly sized local
    // buffer for the duration of recvmsg, and the control data is walked
    // only with the libc CMSG macros within `msg_controllen`.
    unsafe {
        let mut source: libc::sockaddr_storage = zeroed();
        let mut control = [0u8; 128];
        let mut vector = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        let mut header: libc::msghdr = zeroed();
        header.msg_name = (&mut source as *mut libc::sockaddr_storage).cast();
        header.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        header.msg_iov = &mut vector;
        header.msg_iovlen = 1;
        header.msg_control = control.as_mut_ptr().cast();
        header.msg_controllen = control.len() as _;
        let length = libc::recvmsg(fd, &mut header, libc::MSG_DONTWAIT);
        if length < 0 {
            return Err(io::Error::last_os_error());
        }
        if header.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut arrived = Arrival::Unknown;
        let mut message = libc::CMSG_FIRSTHDR(&header);
        while !message.is_null() {
            let item = &*message;
            if item.cmsg_level == libc::IPPROTO_IP && item.cmsg_type == libc::IP_PKTINFO {
                let info: libc::in_pktinfo =
                    std::ptr::read_unaligned(libc::CMSG_DATA(message).cast());
                arrived = Arrival::Interface(info.ipi_ifindex as u32);
            } else if item.cmsg_level == libc::IPPROTO_IPV6 && item.cmsg_type == libc::IPV6_PKTINFO
            {
                let info: libc::in6_pktinfo =
                    std::ptr::read_unaligned(libc::CMSG_DATA(message).cast());
                arrived = Arrival::Interface(info.ipi6_ifindex as u32);
            }
            message = libc::CMSG_NXTHDR(&header, message);
        }
        let source = match i32::from(source.ss_family) {
            libc::AF_INET if listen.is_ipv4() => {
                let address: libc::sockaddr_in =
                    std::ptr::read_unaligned((&source as *const libc::sockaddr_storage).cast());
                SocketAddr::new(
                    IpAddr::V4(u32::from_be(address.sin_addr.s_addr).into()),
                    u16::from_be(address.sin_port),
                )
            }
            libc::AF_INET6 if listen.is_ipv6() => {
                let address: libc::sockaddr_in6 =
                    std::ptr::read_unaligned((&source as *const libc::sockaddr_storage).cast());
                SocketAddr::new(
                    IpAddr::V6(address.sin6_addr.s6_addr.into()),
                    u16::from_be(address.sin6_port),
                )
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        Ok((length as usize, source, arrived))
    }
}

/// The names to look up at connect, so answers cached before the session are
/// replaced by ruled ones: at most [`MAX_PRIMED`], shortest first, then
/// alphabetical. Each answer is learned, so a map of bundled service lists
/// must not resolve all of its names at connect; the flush already makes the
/// rest go through the forwarder on their next lookup. A whole top-level
/// domain is no host to look up, and a blocked name has no answer.
pub(crate) fn primed_names<'a>(rules: &'a DomainRules, lookups: &LookupRoutes) -> Vec<&'a str> {
    let mut names: Vec<&str> = rules
        .exact_names()
        .filter(|name| name.contains('.'))
        .filter(|name| lookups.wired(rules, name) != Some(Some(LookupTarget::Blocked)))
        .collect();
    names.sort_unstable_by(|one, other| one.len().cmp(&other.len()).then(one.cmp(other)));
    names.truncate(MAX_PRIMED);
    names
}

#[cfg(test)]
mod tests {
    use super::super::state::{DirectServer, LookupPolicy, guard_sets};
    use super::*;
    use mastervpn_core::domain::{Carriable, DomainRules, MAX_ALIASES};
    use mastervpn_core::policy::RoutePlan;
    use std::sync::atomic::AtomicBool;
    use tokio::{sync::Semaphore, task::JoinHandle};

    /// One of many distinct addresses.
    fn numbered(index: u32) -> IpAddr {
        let first = u128::from("2001:db8:1::".parse::<std::net::Ipv6Addr>().unwrap());
        IpAddr::V6((first + u128::from(index)).into())
    }

    /// `fixed`: networks wired by hand; `destinations`: what the map tunnels.
    fn state(
        tunnel: &[&str],
        direct: &[&str],
        fixed: &[&str],
        destinations: &[&str],
        v6: bool,
    ) -> Arc<DomainState> {
        let strings = |values: &[&str]| {
            values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
        };
        let rules =
            DomainRules::compile(&strings(tunnel), &strings(direct), &strings(fixed)).unwrap();
        let routes = RoutePlan::from_destinations(
            &destinations
                .iter()
                .map(|prefix| prefix.parse().unwrap())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let mut addresses = vec!["10.8.0.2/32".parse().unwrap()];
        if v6 {
            addresses.push("fd00::2/128".parse().unwrap());
        }
        DomainState::new(rules, routes, Some(Carriable::new(&addresses, None)))
    }

    #[test]
    fn the_map_and_the_sessions_names_come_before_another_vpns_claim() {
        use crate::other_vpns::{OtherVpn, OtherVpns, Reachable};
        let state = state(
            &["wired.example.com"],
            &["direct.example.com"],
            &[],
            &["10.0.0.0/8"],
            false,
        );
        let others = OtherVpns::new(vec!["wg0".into()]).unwrap();
        let server: IpAddr = "198.51.100.53".parse().unwrap();
        others.pin(vec![OtherVpn {
            index: 7,
            luid: 0,
            guid: String::new(),
            untrusted: false,
            generation: None,
            interface: "wg0".into(),
            program: mastervpn_core::other_vpn::OtherVpnProgram::Unknown,
            reachable: Some(Reachable {
                networks: vec!["198.51.100.0/24".parse().unwrap()],
                resolvers: vec![server],
            }),
            domains: ["example.com", "office.example", "db.office.example"]
                .map(String::from)
                .into(),
        }]);
        state.set_other_vpns(others);
        for ours in ["wired.example.com", "www.direct.example.com"] {
            assert_eq!(state.other_vpn_servers(ours), None, "{ours}");
        }
        // The session's names: the profile's, or those its server assigned. A
        // longer claim does not beat them either.
        let office = ["www.office.example", "db.office.example"];
        for own in [DomainState::set_profile_names, DomainState::set_vpn_names] {
            own(&state, Vec::new());
            assert!(
                office
                    .iter()
                    .all(|name| state.other_vpn_servers(name).is_some())
            );
            own(&state, vec!["office.example".into()]);
            assert!(
                office
                    .iter()
                    .all(|name| state.other_vpn_servers(name).is_none())
            );
        }
        assert_eq!(
            state.other_vpn_servers("www.example.com"),
            Some((7, &[server][..]))
        );
    }

    #[test]
    fn priming_looks_up_a_bounded_number_of_the_shortest_exact_names() {
        let strings = |values: &[&str]| {
            values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
        };
        let small = DomainRules::compile(
            &strings(&["b.test", "*.wild.test", "a.example", "microsoft"]),
            &strings(&["cdn.a.example", "aa.test"]),
            &[],
        )
        .unwrap();
        assert_eq!(
            primed_names(&small, &LookupRoutes::default()),
            ["b.test", "aa.test", "a.example", "cdn.a.example"]
        );

        let (mut tunnel, mut direct) = (Vec::new(), Vec::new());
        for index in 0..600 {
            let name = format!("host{index}.example");
            if index % 2 == 0 {
                tunnel.push(name);
            } else {
                direct.push(name);
            }
        }
        tunnel.push("a.much.longer.name.example".into());
        let large = DomainRules::compile(&tunnel, &direct, &[]).unwrap();
        // Unpadded numbers sort by length, then text, in numeric order.
        let expected: Vec<String> = (0..MAX_PRIMED)
            .map(|index| format!("host{index}.example"))
            .collect();
        assert_eq!(primed_names(&large, &LookupRoutes::default()), expected);
    }

    fn found(values: &[(&str, usize)]) -> Vec<AnswerAddress> {
        values
            .iter()
            .map(|(address, record)| AnswerAddress {
                address: address.parse().unwrap(),
                record: *record,
            })
            .collect()
    }

    #[test]
    fn tunnel_rules_route_new_addresses_and_withhold_what_the_tunnel_cannot_carry() {
        // Everything else direct; the DNS server's network is tunneled by hand.
        let state = state(
            &["example.com"],
            &[],
            &["10.8.0.0/24"],
            &["10.8.0.0/24"],
            false,
        );
        let learned = Learned::default();
        let answer = found(&[
            ("203.0.113.5", 0),
            ("2001:db8::5", 1),
            ("10.8.0.9", 2),
            ("10.8.0.1", 3),
        ]);
        let upstream = ["10.8.0.1".parse().unwrap()];
        let decision = decide(
            &state,
            &learned,
            DomainExit::Tunnel.into(),
            &answer,
            &upstream,
            |_| false,
        );
        assert_eq!(
            decision.new,
            [
                ("203.0.113.5".parse().unwrap(), Placement::Tunnel),
                ("2001:db8::5".parse().unwrap(), Placement::Held),
            ]
        );
        // The IPv6 record is withheld; the fixed and upstream addresses are left alone.
        assert_eq!(decision.withheld, BTreeSet::from([1]));
        assert!(!decision.fail);
    }

    #[test]
    fn direct_rules_carve_learned_addresses_out_of_the_tunnel() {
        let state = state(&[], &["video.test"], &[], &["0.0.0.0/0", "::/0"], true);
        let mut learned = Learned::default();
        let answer = found(&[("198.51.100.7", 0), ("2001:db8::7", 1)]);
        let decision = decide(
            &state,
            &learned,
            DomainExit::Direct.into(),
            &answer,
            &[],
            |_| false,
        );
        assert_eq!(decision.new.len(), 2);
        assert!(
            decision
                .new
                .iter()
                .all(|(_, placement)| *placement == Placement::Direct)
        );
        assert!(decision.withheld.is_empty());
        for (address, placement) in &decision.new {
            learned.record(*placement, *address);
        }
        // Known addresses keep their placement for a direct rule.
        let again = decide(
            &state,
            &learned,
            DomainExit::Direct.into(),
            &answer,
            &[],
            |_| false,
        );
        assert!(again.new.is_empty() && again.withheld.is_empty() && !again.fail);
    }

    #[test]
    fn a_tunnel_rule_takes_an_address_back_and_keeps_it_in_either_order() {
        let state = state(
            &["example.com"],
            &["video.test"],
            &[],
            &["0.0.0.0/0", "::/0"],
            false,
        );
        let answer = found(&[("198.51.100.7", 0), ("2001:db8::7", 1), ("10.1.2.3", 2)]);
        let (shared, uncarried) = (ip("198.51.100.7"), ip("2001:db8::7"));
        let decide = |learned: &Learned, ruling: Ruling| {
            super::decide(&state, learned, ruling, &answer, &[], |_| false)
        };
        let tunnel: Ruling = DomainExit::Tunnel.into();
        let pushed = Ruling {
            local_only: true,
            ..tunnel
        };

        // Direct first: a tunnel rule moves it, or blocks what the tunnel
        // cannot carry. A domain the server pushed moves no public address.
        let mut learned = Learned::default();
        learned.record(Placement::Direct, shared);
        learned.record(Placement::Direct, uncarried);
        let moved = decide(&learned, tunnel);
        assert_eq!(moved.evict, [shared, uncarried]);
        assert_eq!(
            moved.new,
            [(shared, Placement::Tunnel), (uncarried, Placement::Held)]
        );
        assert_eq!(moved.withheld, BTreeSet::from([1]));
        assert_eq!(decide(&learned, pushed), Decision::default());

        // Tunnel first: nothing to install, and a later direct answer leaves
        // it there. A pushed domain claims nothing.
        let learned = &mut Learned::default();
        let claimed = decide(learned, tunnel);
        assert_eq!(claimed.claim, BTreeSet::from([shared, uncarried]));
        assert!(claimed.new.is_empty() && claimed.withheld.is_empty());
        assert_eq!(decide(learned, pushed), Decision::default());
        let direct: Ruling = DomainExit::Direct.into();
        assert_eq!(decide(learned, direct).new.len(), 2);
        let now = std::time::Instant::now();
        learned.claim(shared, now, now);
        assert_eq!(
            decide(learned, direct).new,
            [(uncarried, Placement::Direct)]
        );
    }

    #[test]
    fn a_full_session_fails_tunnel_answers_but_not_direct_ones() {
        let state = state(
            &["example.com"],
            &["video.test"],
            &["10.8.0.0/24"],
            &["10.8.0.0/24"],
            false,
        );
        let mut learned = Learned::default();
        for index in 0..MAX_LEARNED as u32 {
            learned.record(Placement::Tunnel, numbered(index));
        }
        let answer = found(&[("203.0.113.5", 0)]);
        assert!(
            decide(
                &state,
                &learned,
                DomainExit::Tunnel.into(),
                &answer,
                &[],
                |_| { false },
            )
            .fail
        );
        // Direct-ruled addresses outside the tunnel are already direct.
        let direct = decide(
            &state,
            &learned,
            DomainExit::Direct.into(),
            &answer,
            &[],
            |_| false,
        );
        assert!(!direct.fail && direct.new.is_empty());
    }

    #[test]
    fn a_ruled_names_cname_target_keeps_its_exit() {
        let state = state(
            &["intranet.test"],
            &["video.test"],
            &[],
            &["0.0.0.0/0", "::/0"],
            true,
        );
        let target = "lb-1.cloud.example".to_string();
        assert_eq!(
            state.ruling("api.video.test").map(|ruling| ruling.exit),
            Some(DomainExit::Direct)
        );
        assert_eq!(state.ruling(&target).map(|ruling| ruling.exit), None);
        // The resolver later asks for the target itself, not `api.video.test`.
        assert!(state.remember(
            DomainExit::Direct.into(),
            std::slice::from_ref(&target),
            later()
        ));
        assert_eq!(
            state.ruling(&target).map(|ruling| ruling.exit),
            Some(DomainExit::Direct)
        );
        // A pattern still decides its own names.
        assert!(state.remember(
            DomainExit::Direct.into(),
            &["www.intranet.test".to_string()],
            later(),
        ));
        assert_eq!(
            state.ruling("www.intranet.test").map(|ruling| ruling.exit),
            Some(DomainExit::Tunnel)
        );
    }

    #[test]
    fn until_openvpn_negotiates_nothing_is_carriable() {
        let rules = DomainRules::compile(&["example.com".into()], &[], &[]).unwrap();
        let routes = RoutePlan::from_destinations(&["10.8.0.0/24".parse().unwrap()]).unwrap();
        let state = DomainState::new(rules, routes, None);
        let answer = found(&[("203.0.113.5", 0)]);
        let decision = decide(
            &state,
            &Learned::default(),
            DomainExit::Tunnel.into(),
            &answer,
            &[],
            |_| false,
        );
        assert_eq!(
            decision.new,
            [("203.0.113.5".parse().unwrap(), Placement::Held)]
        );
        state.set_carriable(Carriable::new(&["10.8.0.2/32".parse().unwrap()], None));
        let decision = decide(
            &state,
            &Learned::default(),
            DomainExit::Tunnel.into(),
            &answer,
            &[],
            |_| false,
        );
        assert_eq!(
            decision.new,
            [("203.0.113.5".parse().unwrap(), Placement::Tunnel)]
        );
    }

    #[test]
    fn nobody_shares_a_bound_address() {
        for kind in [Type::DGRAM, Type::STREAM] {
            let first = bound("127.0.0.1:0".parse().unwrap(), kind).unwrap();
            if kind == Type::STREAM {
                first.listen(1).unwrap();
            }
            let address = first.local_addr().unwrap().as_socket().unwrap();
            assert!(bound(address, kind).is_err());
            let sharing = Socket::new(Domain::IPV4, kind, None).unwrap();
            sharing.set_reuse_address(true).unwrap();
            assert!(sharing.bind(&address.into()).is_err());
        }
    }

    const LOCALHOST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    /// A listener on a free port, and its address.
    fn free_listener() -> (Listener, SocketAddr) {
        loop {
            let any = bound(SocketAddr::new(LOCALHOST, 0), Type::DGRAM).unwrap();
            let address = any.local_addr().unwrap().as_socket().unwrap();
            drop(any);
            if let Ok(listener) = Listener::bind_to(address, 9) {
                return (listener, address);
            }
        }
    }

    /// Counts the lookups under way; none is ever answered.
    #[derive(Default)]
    struct Unanswered(watch::Sender<usize>);

    impl Apply for Unanswered {
        async fn apply(&self, _: &Work) -> bool {
            true
        }
    }

    impl Host for Unanswered {
        fn prepare_upstream(&self, _: RawSock, _: &Upstream) -> io::Result<()> {
            unreachable!("no real sockets")
        }

        async fn exchange(&self, _: Upstream, _: &[u8], _: bool) -> io::Result<Vec<u8>> {
            struct UnderWay<'a>(&'a watch::Sender<usize>);
            impl Drop for UnderWay<'_> {
                fn drop(&mut self) {
                    self.0.send_modify(|count| *count -= 1);
                }
            }
            self.0.send_modify(|count| *count += 1);
            let _under_way = UnderWay(&self.0);
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn a_stopped_forwarder_leaves_no_lookup_and_a_free_address() {
        let (listener, address) = free_listener();
        let host = Unanswered::default();
        let mut under_way = host.0.subscribe();
        let forwarder = Forwarder::serving(
            listener,
            Context {
                state: state(&["example.com"], &[], &[], &["10.200.0.0/24"], false),
                upstream: vec![ip(VPN_DNS)],
                listen: LOCALHOST,
                index: 9,
                host,
            },
        );
        let (query, _) = exchange("example.com", &[]);
        let asker = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
        asker.send_to(&query, address).await.unwrap();
        let mut stream = TcpStream::connect(address).await.unwrap();
        let length = u16::try_from(query.len()).unwrap();
        stream.write_all(&length.to_be_bytes()).await.unwrap();
        stream.write_all(&query).await.unwrap();
        under_way.wait_for(|count| *count == 2).await.unwrap();

        forwarder.stop().await;

        assert_eq!(*under_way.borrow(), 0);
        Listener::bind_to(address, 9).unwrap();
    }

    #[tokio::test]
    async fn a_forwarder_that_lost_a_task_is_not_running() {
        // The two that take queries, the installer and the expiry.
        for lost in 0..4 {
            let (listener, _) = free_listener();
            let forwarder = Forwarder::serving(
                listener,
                Context {
                    state: state(&["example.com"], &[], &[], &["10.200.0.0/24"], false),
                    upstream: vec![ip(VPN_DNS)],
                    listen: LOCALHOST,
                    index: 9,
                    host: Unanswered::default(),
                },
            );
            tokio::task::yield_now().await;
            assert!(forwarder.is_running());
            assert_eq!(forwarder.tasks.started.len(), 4);
            forwarder.tasks.started[lost].abort();
            tokio::time::timeout(Duration::from_secs(5), async {
                while forwarder.is_running() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_socket_that_goes_on_failing_is_asked_only_after_pauses() {
        let mut faults = Faults::default();
        let failed = || Err::<(), _>(io::Error::from(io::ErrorKind::ConnectionReset));
        let start = Instant::now();
        // One error, and one after a success, delay nothing.
        for taken in [failed(), Ok(()), failed()] {
            faults.seen(taken);
            faults.pause().await;
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
        for _ in 0..8 {
            faults.seen(failed());
            faults.pause().await;
        }
        assert_eq!(start.elapsed(), 8 * ERROR_PAUSE);
        // An answer that is ready meanwhile ends the wait, but not the pause.
        faults.seen(failed());
        let cut = tokio::time::timeout(ERROR_PAUSE / 2, faults.pause()).await;
        assert!(cut.is_err());
        faults.pause().await;
        assert_eq!(start.elapsed(), 9 * ERROR_PAUSE);
    }

    /// Answers with the query itself, once the gate is open.
    struct Echo {
        asked: AtomicUsize,
        gate: watch::Sender<bool>,
    }

    impl Answers for Echo {
        async fn answer(&self, message: &[u8], _: bool) -> Option<Vec<u8>> {
            self.asked.fetch_add(1, Ordering::Relaxed);
            assert_ne!(message, b"panic");
            self.gate.subscribe().wait_for(|open| *open).await.ok()?;
            Some(message.to_vec())
        }
    }

    /// The paused clock moves only when every task waits, so a sleep ends
    /// after all that was sent has been taken.
    #[tokio::test(start_paused = true)]
    async fn queries_over_capacity_are_dropped_and_finished_ones_make_room() {
        let (listener, address) = free_listener();
        let answers = Arc::new(Echo {
            asked: AtomicUsize::new(0),
            gate: watch::Sender::new(false),
        });
        let _tasks = listener.serve(answers.clone());
        let asker = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
        // One that panics takes no place and ends nothing else.
        asker.send_to(b"panic", address).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        for _ in 0..MAX_IN_FLIGHT + 5 {
            asker.send_to(b"early", address).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(answers.asked.load(Ordering::Relaxed), 1 + MAX_IN_FLIGHT);

        answers.gate.send_replace(true);
        let mut reply = [0u8; 16];
        for _ in 0..MAX_IN_FLIGHT {
            let length = asker.recv(&mut reply).await.unwrap();
            assert_eq!(&reply[..length], b"early");
        }
        asker.send_to(b"later", address).await.unwrap();
        let length = asker.recv(&mut reply).await.unwrap();
        assert_eq!(&reply[..length], b"later");
    }

    /// A deadline no test reaches.
    fn later() -> std::time::Instant {
        std::time::Instant::now() + Duration::from_secs(3600)
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Applies batches only when the test releases them, one at a time.
    struct Gated {
        applied: std::sync::Mutex<Vec<Work>>,
        started: Notify,
        release: Semaphore,
        fail: AtomicBool,
    }

    impl Gated {
        fn new(released: usize) -> Arc<Self> {
            Arc::new(Self {
                applied: std::sync::Mutex::default(),
                started: Notify::new(),
                release: Semaphore::new(released),
                fail: AtomicBool::new(false),
            })
        }

        fn applied(&self) -> Vec<Work> {
            self.applied.lock().unwrap().clone()
        }
    }

    impl Apply for Gated {
        async fn apply(&self, work: &Work) -> bool {
            self.applied.lock().unwrap().push(work.clone());
            self.started.notify_one();
            self.release.acquire().await.unwrap().forget();
            !self.fail.load(Ordering::Relaxed)
        }
    }

    fn installer(installs: &Arc<Installs>, gate: &Arc<Gated>) -> JoinHandle<()> {
        let (installs, gate) = (installs.clone(), gate.clone());
        tokio::spawn(async move { installs.run(&*gate).await })
    }

    fn soon(_: &AnswerAddress) -> std::time::Instant {
        std::time::Instant::now()
    }

    async fn settle() {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn concurrent_answers_share_one_install_and_wait_for_addresses_in_flight() {
        let state = state(
            &["example.com"],
            &[],
            &["10.8.0.0/24"],
            &["10.8.0.0/24"],
            false,
        );
        let installs = Arc::new(Installs::default());
        let gate = Gated::new(0);
        let task = installer(&installs, &gate);
        let generation = state.generation();
        assert_eq!(generation % 2, 0);
        let tunnel: Ruling = DomainExit::Tunnel.into();

        let first = admit(
            &state,
            &installs,
            &[],
            tunnel,
            &found(&[("203.0.113.1", 0)]),
            soon,
        )
        .await
        .unwrap();
        assert_eq!(state.generation(), generation + 1);
        gate.started.notified().await;
        let first = tokio::spawn(wait(first.tickets));
        // `.1` is recorded but still installing; `.2` and `.3` are new.
        let second = admit(
            &state,
            &installs,
            &[],
            tunnel,
            &found(&[("203.0.113.1", 0), ("203.0.113.2", 1)]),
            soon,
        )
        .await
        .unwrap();
        assert_eq!(second.tickets.len(), 2);
        let third = admit(
            &state,
            &installs,
            &[],
            tunnel,
            &found(&[("203.0.113.3", 0)]),
            soon,
        )
        .await
        .unwrap();
        let (second, third) = (
            tokio::spawn(wait(second.tickets)),
            tokio::spawn(wait(third.tickets)),
        );
        settle().await;
        assert!(!first.is_finished() && !second.is_finished() && !third.is_finished());

        gate.release.add_permits(1);
        assert!(first.await.unwrap());
        // The second answer still waits for `.2`, in the next batch.
        gate.started.notified().await;
        settle().await;
        assert!(!second.is_finished() && !third.is_finished());
        assert_eq!(state.generation() % 2, 1);

        gate.release.add_permits(1);
        assert!(second.await.unwrap() && third.await.unwrap());
        let applied = gate.applied();
        assert_eq!(applied.len(), 2, "one install per batch: {applied:?}");
        assert_eq!(applied[0].add, [(ip("203.0.113.1"), Placement::Tunnel)]);
        assert_eq!(
            applied[1].add,
            [
                (ip("203.0.113.2"), Placement::Tunnel),
                (ip("203.0.113.3"), Placement::Tunnel)
            ]
        );
        assert_eq!(state.generation(), generation + 2);
        assert!(!installs.busy(ip("203.0.113.1")));
        assert_eq!(state.lock().await.tunnel().len(), 3);
        task.abort();
    }

    #[tokio::test]
    async fn a_failed_install_fails_its_waiters_and_stays_recorded_for_verification() {
        let state = state(
            &["example.com"],
            &[],
            &["10.8.0.0/24"],
            &["10.8.0.0/24"],
            false,
        );
        let installs = Arc::new(Installs::default());
        let gate = Gated::new(1);
        gate.fail.store(true, Ordering::Relaxed);
        let task = installer(&installs, &gate);
        let answer = found(&[("203.0.113.1", 0)]);
        let admitted = admit(
            &state,
            &installs,
            &[],
            DomainExit::Tunnel.into(),
            &answer,
            soon,
        )
        .await
        .unwrap();
        assert!(!wait(admitted.tickets).await);
        assert_eq!(
            state.lock().await.placement_of(ip("203.0.113.1")),
            Some(Placement::Tunnel)
        );
        assert_eq!(state.generation() % 2, 0);
        task.abort();

        // Work nobody will install (the forwarder stopped) fails too.
        let installs = Installs::default();
        let answer = found(&[("203.0.113.2", 0)]);
        let admitted = admit(
            &state,
            &installs,
            &[],
            DomainExit::Tunnel.into(),
            &answer,
            soon,
        )
        .await
        .unwrap();
        assert_eq!(state.generation() % 2, 1);
        installs.abandon();
        assert_eq!(state.generation() % 2, 0);
        assert!(!wait(admitted.tickets).await);
    }

    #[tokio::test]
    async fn generation_is_odd_while_any_change_is_in_flight_and_lock_waits_for_it() {
        let state = state(&["example.com"], &[], &[], &["10.8.0.0/24"], false);
        assert_eq!(state.generation(), 0);
        let first = state.begin();
        assert_eq!(state.generation(), 1);
        let second = state.begin();
        assert_eq!(state.generation(), 1);
        drop(first);
        assert_eq!(state.generation(), 1);
        drop(second);
        assert_eq!(state.generation(), 2);
        state.settled().await;

        let change = state.begin();
        assert_eq!(state.generation(), 3);
        // The forwarder's own lock does not wait for changes in flight.
        drop(state.lock_unsettled().await);
        let locker = tokio::spawn({
            let state = state.clone();
            async move { state.lock().await.len() }
        });
        let waiter = tokio::spawn({
            let state = state.clone();
            async move { state.settled().await }
        });
        settle().await;
        assert!(!locker.is_finished() && !waiter.is_finished());
        drop(change);
        assert_eq!(state.generation(), 4);
        assert_eq!(locker.await.unwrap(), 0);
        waiter.await.unwrap();
    }

    #[tokio::test]
    async fn expiry_forgets_only_direct_addresses_and_a_new_answer_cancels_it() {
        let state = state(
            &["intranet.test"],
            &["video.test"],
            &[],
            &["0.0.0.0/0", "::/0"],
            true,
        );
        let installs = Arc::new(Installs::default());
        let start = std::time::Instant::now();
        let (tunnel, held, old, fresh) = (
            ip("203.0.113.5"),
            ip("2001:db8::5"),
            ip("198.51.100.7"),
            ip("198.51.100.8"),
        );
        {
            let mut learned = state.lock_unsettled().await;
            learned.record(Placement::Tunnel, tunnel);
            learned.record(Placement::Held, held);
            learned.record(Placement::Direct, old);
            learned.record(Placement::Direct, fresh);
            for address in [tunnel, held, old] {
                learned.seen(address, start + Duration::from_secs(1));
            }
            learned.seen(fresh, start + Duration::from_secs(3600));
        }
        let generation = state.generation();
        sweep(&state, &installs, start + Duration::from_secs(10)).await;
        {
            let learned = state.lock_unsettled().await;
            assert_eq!(learned.placement_of(old), None);
            for address in [tunnel, held, fresh] {
                assert!(learned.placement_of(address).is_some(), "{address}");
            }
        }
        assert_eq!(state.generation(), generation + 1);
        assert!(installs.busy(old));
        // Nothing more to expire, and in-flight work is never expired twice.
        sweep(&state, &installs, start + Duration::from_secs(10)).await;
        assert_eq!(installs.pending().open.as_ref().unwrap().work.expire, [old]);

        let gate = Gated::new(1);
        let task = installer(&installs, &gate);
        gate.started.notified().await;
        state.settled().await;
        assert_eq!(
            gate.applied(),
            [Work {
                expire: vec![old],
                ..Default::default()
            }]
        );
        assert_eq!(state.generation(), generation + 2);
        task.abort();

        // Forgotten, then named again before the installer ran: the removal
        // is cancelled and the answer relays at once.
        let installs = Installs::default();
        sweep(&state, &installs, start + Duration::from_secs(7200)).await;
        assert!(installs.busy(fresh));
        let answer = found(&[("198.51.100.8", 0)]);
        let admitted = admit(
            &state,
            &installs,
            &[],
            DomainExit::Direct.into(),
            &answer,
            soon,
        )
        .await
        .unwrap();
        assert!(admitted.tickets.is_empty());
        assert!(!installs.busy(fresh));
        assert_eq!(
            installs.pending().open.as_ref().unwrap().work,
            Work::default()
        );
        assert_eq!(
            state.lock_unsettled().await.placement_of(fresh),
            Some(Placement::Direct)
        );
    }

    #[test]
    fn a_full_session_evicts_the_least_recent_direct_address_before_failing() {
        let state = state(
            &["example.com"],
            &["video.test"],
            &["10.8.0.0/24"],
            &["10.8.0.0/24"],
            false,
        );
        let start = std::time::Instant::now();
        let mut learned = Learned::default();
        for index in 0..MAX_LEARNED as u32 {
            let address = numbered(index);
            learned.record(Placement::Direct, address);
            learned.seen(address, start + Duration::from_secs(u64::from(index)));
        }
        let answer = found(&[("203.0.113.5", 0)]);
        let oldest = ip("2001:db8:1::");
        let decision = decide(
            &state,
            &learned,
            DomainExit::Tunnel.into(),
            &answer,
            &[],
            |_| false,
        );
        assert!(!decision.fail);
        assert_eq!(decision.new, [(ip("203.0.113.5"), Placement::Tunnel)]);
        assert_eq!(decision.evict, [oldest]);
        // Work in flight is never evicted.
        let decision = decide(
            &state,
            &learned,
            DomainExit::Tunnel.into(),
            &answer,
            &[],
            |address| address == oldest,
        );
        assert_eq!(decision.evict, [ip("2001:db8:1::1")]);
    }

    #[tokio::test(start_paused = true)]
    async fn hedged_relay_takes_the_first_reply_and_skips_a_dead_server() {
        let asked = std::sync::Mutex::new(Vec::new());
        let begun = Instant::now();
        let ask = |position: usize| {
            asked.lock().unwrap().push((position, begun.elapsed()));
            async move {
                match position {
                    // A dead primary never answers.
                    0 => tokio::time::sleep(Duration::from_secs(3600)).await,
                    1 => tokio::time::sleep(Duration::from_millis(50)).await,
                    _ => {}
                }
                Ok(vec![position as u8])
            }
        };
        assert_eq!(hedged(3, 0, ask, |_, _| {}).await, Some((1, vec![1])));
        let elapsed = begun.elapsed();
        let fast = HEDGE_DELAY + Duration::from_millis(50);
        assert!(
            elapsed >= fast && elapsed < fast + Duration::from_millis(10),
            "{elapsed:?}"
        );
        {
            let asked = asked.lock().unwrap();
            assert_eq!(asked.len(), 2);
            assert_eq!(asked[1].0, 1);
            assert!(
                asked[1].1 >= HEDGE_DELAY && asked[1].1 < HEDGE_DELAY + Duration::from_millis(5)
            );
        }

        // Starting with the server that answered last costs no hedge delay.
        let begun = Instant::now();
        let reply = hedged(
            3,
            1,
            |position: usize| async move {
                if position == 1 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Ok(vec![position as u8])
            },
            |_, _| {},
        )
        .await;
        assert_eq!(reply, Some((1, vec![1])));
        assert!(begun.elapsed() < Duration::from_millis(60));

        // A server that fails at once hands over at once.
        let begun = Instant::now();
        let reply = hedged(
            2,
            0,
            |position: usize| async move {
                if position == 0 {
                    Err(io::ErrorKind::ConnectionRefused.into())
                } else {
                    Ok(vec![1])
                }
            },
            |_, _| {},
        )
        .await;
        assert_eq!(reply, Some((1, vec![1])));
        assert!(begun.elapsed() < Duration::from_millis(5));

        // Nobody answers: each server keeps its own bound, overlapping.
        let begun = Instant::now();
        let reply = hedged(
            3,
            0,
            |_| async {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                Ok(Vec::new())
            },
            |_, _| {},
        )
        .await;
        assert_eq!(reply, None);
        let bound = 2 * HEDGE_DELAY + UPSTREAM_TIMEOUT;
        let elapsed = begun.elapsed();
        assert!(
            elapsed >= bound && elapsed < bound + Duration::from_millis(10),
            "{elapsed:?}"
        );
        assert_eq!(hedged(0, 0, ask, |_, _| {}).await, None);
    }

    fn split_state(destinations: &[&str], split: bool) -> Arc<DomainState> {
        let rules =
            DomainRules::compile(&["example.com".into()], &["video.test".into()], &[]).unwrap();
        let routes = RoutePlan::from_destinations(
            &destinations
                .iter()
                .map(|prefix| prefix.parse().unwrap())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let state = DomainState::with_lookup(
            rules,
            routes,
            None,
            LookupPolicy {
                split,
                ..Default::default()
            },
        );
        state.set_vpn_names(vec!["corp.example".into()]);
        state
    }

    /// The exit whose DNS servers a name that follows its traffic uses.
    async fn followed(state: &DomainState, name: Option<&str>) -> DomainExit {
        let lookup = state.lookup_for(name).await;
        assert_eq!(lookup.chosen, Chosen::Traffic);
        match lookup.target {
            LookupTarget::Tunnel => DomainExit::Tunnel,
            LookupTarget::Network => DomainExit::Direct,
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn each_lookup_goes_to_its_exits_dns_servers() {
        // Without split DNS every lookup uses the tunnel.
        let off = split_state(&["10.8.0.0/24"], false);
        for name in ["video.test", "other.org", "1.1.168.192.in-addr.arpa"] {
            assert_eq!(followed(&off, Some(name)).await, DomainExit::Tunnel);
        }
        assert!(!off.set_network_names(vec!["lan".into()]));

        // Everything else direct.
        let split = split_state(&["10.8.0.0/24"], true);
        for (name, exit) in [
            ("www.example.com", DomainExit::Tunnel),
            ("api.video.test", DomainExit::Direct),
            ("other.org", DomainExit::Direct),
            ("intranet.corp.example", DomainExit::Tunnel),
            ("5.0.8.10.in-addr.arpa", DomainExit::Tunnel),
            ("8.10.in-addr.arpa", DomainExit::Tunnel),
            ("1.1.168.192.in-addr.arpa", DomainExit::Direct),
        ] {
            assert_eq!(followed(&split, Some(name)).await, exit, "{name}");
        }
        assert_eq!(followed(&split, None).await, DomainExit::Direct);
        // A placed tunnel address makes its reverse name use the tunnel too.
        assert!(split.remember(
            DomainExit::Tunnel.into(),
            &["cdn.other.org".into()],
            later()
        ));
        assert_eq!(
            followed(&split, Some("cdn.other.org")).await,
            DomainExit::Tunnel
        );

        // Everything else tunneled: this computer's search domains go direct,
        // and the VPN's win a tie with them.
        let full = split_state(&["0.0.0.0/0", "::/0"], true);
        assert!(full.set_network_names(vec!["lan".into(), "corp.example".into()]));
        assert!(!full.set_network_names(vec!["lan".into(), "corp.example".into()]));
        for (name, exit) in [
            ("other.org", DomainExit::Tunnel),
            ("printer.lan", DomainExit::Direct),
            ("intranet.corp.example", DomainExit::Tunnel),
            ("api.video.test", DomainExit::Direct),
        ] {
            assert_eq!(followed(&full, Some(name)).await, exit, "{name}");
        }
        // Automatic network names choose a path only; they place nothing.
        assert_eq!(full.ruling("printer.lan").map(|ruling| ruling.exit), None);
        assert_eq!(
            full.ruling("intranet.corp.example")
                .map(|ruling| ruling.exit),
            Some(DomainExit::Tunnel)
        );
    }

    /// Which of the network's search domains may complete a single word on the
    /// tunnel's link.
    async fn completing(state: &DomainState, domains: &[&str]) -> Vec<String> {
        state.set_network_names(domains.iter().map(|name| (*name).to_owned()).collect());
        state.link_domains().await.completing
    }

    #[tokio::test]
    async fn a_search_domain_completes_words_only_when_its_network_answers_them() {
        for destinations in [&["10.8.0.0/24"][..], &["0.0.0.0/0", "::/0"]] {
            let split = split_state(destinations, true);
            assert_eq!(
                completing(&split, &["home.example.net", "lan"]).await,
                ["home.example.net", "lan"]
            );
            for (refused, why) in [
                ("com", "a top-level domain"),
                ("co.uk", "a registry's"),
                ("corp.example", "the VPN's"),
                ("example.com", "ruled into the tunnel"),
                ("sub.example.com", "within a tunnel rule"),
            ] {
                assert!(completing(&split, &[refused]).await.is_empty(), "{why}");
            }
            // The VPN's domain, and the rule's, lie within these.
            split.set_vpn_names(vec!["corp.office.example.net".into()]);
            assert!(completing(&split, &["office.example.net"]).await.is_empty());
            let ruled = DomainState::with_lookup(
                DomainRules::compile(&["bank.home.test".into()], &[], &[]).unwrap(),
                split.routes().clone(),
                None,
                split.lookup().clone(),
            );
            assert!(completing(&ruled, &["home.test"]).await.is_empty());
            assert_eq!(completing(&ruled, &["myhome.test"]).await, ["myhome.test"]);

            // Without split DNS the VPN's resolver would be asked.
            let off = split_state(destinations, false);
            assert!(completing(&off, &["home.example.net"]).await.is_empty());
        }
    }

    #[tokio::test]
    async fn a_search_domain_holding_a_wired_or_another_vpns_name_completes_nothing() {
        let shared = wired(None, &["198.51.100.0/24"]).await;
        assert!(
            completing(&shared.context.state, &["blocked.example"])
                .await
                .is_empty()
        );

        // A direct name below it is asked elsewhere when it is wired so.
        for (resolver, completes) in [("blocked", false), ("home", false), ("network", true)] {
            use mastervpn_core::model::{DnsAssignment, DnsChoice, DnsResolver};
            let lookup = LookupPolicy::from_choice(&DnsChoice {
                split: true,
                resolvers: vec![DnsResolver {
                    id: "home".into(),
                    addresses: vec![HOME_DNS.into()],
                    exit: DomainExit::Direct,
                }],
                assignments: vec![DnsAssignment {
                    resolver: resolver.into(),
                    patterns: vec!["nas.home.test".into()],
                }],
                ..Default::default()
            })
            .unwrap();
            let split = split_state(&["10.8.0.0/24"], true);
            let state = DomainState::with_lookup(
                DomainRules::compile(&[], &["nas.home.test".into()], &[]).unwrap(),
                split.routes().clone(),
                None,
                lookup,
            );
            assert_eq!(
                !completing(&state, &["home.test"]).await.is_empty(),
                completes,
                "{resolver}"
            );
            assert_eq!(completing(&state, &["work.test"]).await, ["work.test"]);
        }

        let state = split_state(&["10.8.0.0/24"], true);
        let others = crate::other_vpns::OtherVpns::new(vec!["wg0".into()]).unwrap();
        others.pin(vec![crate::other_vpns::OtherVpn {
            index: 7,
            luid: 0,
            guid: String::new(),
            untrusted: false,
            generation: None,
            interface: "wg0".into(),
            program: mastervpn_core::other_vpn::OtherVpnProgram::Unknown,
            reachable: None,
            domains: vec!["DB.office.test".into()],
        }]);
        state.set_other_vpns(others);
        for refused in ["office.test", "db.office.test", "eu.db.office.test"] {
            assert!(completing(&state, &[refused]).await.is_empty(), "{refused}");
        }
        assert_eq!(completing(&state, &["home.test"]).await, ["home.test"]);
    }

    #[test]
    fn link_local_servers_keep_their_link() {
        assert_eq!(
            direct_target("fe80::1".parse().unwrap(), 3),
            SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 3))
        );
        assert_eq!(
            direct_target("192.168.1.1".parse().unwrap(), 3),
            "192.168.1.1:53".parse().unwrap()
        );
    }

    #[test]
    fn status_counts_each_servers_answers_and_failures() {
        let state = split_state(&["10.8.0.0/24"], true);
        state.set_tunnel_servers(&["10.8.0.1".parse().unwrap()]);
        state.set_direct_servers(vec![DirectServer {
            address: "192.168.1.1".parse().unwrap(),
            index: 2,
            interface: "eth0".into(),
        }]);
        let direct: IpAddr = "192.168.1.1".parse().unwrap();
        state.count(LookupTarget::Network, direct, true);
        state.count(LookupTarget::Network, direct, true);
        state.count(LookupTarget::Network, direct, false);
        state.count(LookupTarget::Tunnel, "10.8.0.1".parse().unwrap(), true);
        let summary = state.dns_summary();
        assert!(summary.split);
        assert_eq!(summary.tunnel[0].answered, 1);
        assert_eq!(
            (
                summary.direct[0].interface.as_deref(),
                summary.direct[0].answered,
                summary.direct[0].failed
            ),
            (Some("eth0"), 2, 1)
        );
        assert_eq!(summary.vpn_names, ["corp.example"]);
    }

    fn wire_name(text: &str) -> Vec<u8> {
        let mut output = Vec::new();
        for label in text.split('.') {
            output.push(label.len() as u8);
            output.extend_from_slice(label.as_bytes());
        }
        output.push(0);
        output
    }

    /// A query for `name`'s A record and a reply carrying `records`
    /// (owner, type, rdata).
    fn exchange(name: &str, records: &[(&str, u16, Vec<u8>)]) -> (Vec<u8>, Vec<u8>) {
        exchange_of(TYPE_A, name, records)
    }

    /// The same for its records of type `qtype`.
    fn exchange_of(qtype: u16, name: &str, records: &[(&str, u16, Vec<u8>)]) -> (Vec<u8>, Vec<u8>) {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend(wire_name(name));
        query.extend_from_slice(&qtype.to_be_bytes());
        query.extend_from_slice(&[0, 1]);
        let mut reply = query.clone();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = records.len() as u8;
        for (owner, kind, rdata) in records {
            reply.extend(wire_name(owner));
            reply.extend_from_slice(&kind.to_be_bytes());
            reply.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
            reply.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            reply.extend_from_slice(rdata);
        }
        (query, reply)
    }

    #[test]
    fn a_direct_answer_leading_into_the_tunnel_is_asked_again_through_it() {
        let state = state(
            &["example.com"],
            &[],
            &["10.20.0.0/16"],
            &["10.20.0.0/16"],
            false,
        );
        let a = |address: [u8; 4]| address.to_vec();
        let crosses = |records: &[(&str, u16, Vec<u8>)]| {
            let (query, reply) = exchange("www.other.org", records);
            let query = parse_query(&query).unwrap();
            leads_into_tunnel(&state, &query, &reply, DomainExit::Direct).is_some()
        };
        // A CNAME chain into a tunnel-ruled name.
        assert!(crosses(&[
            ("www.other.org", 5, wire_name("edge.example.com")),
            ("edge.example.com", 1, a([198, 51, 100, 7])),
        ]));
        // An address in a network wired to the tunnel by hand.
        assert!(crosses(&[("www.other.org", 1, a([10, 20, 0, 5]))]));
        // Anything else stays with the direct answer.
        assert!(!crosses(&[("www.other.org", 1, a([198, 51, 100, 9]))]));
        assert!(!crosses(&[
            ("www.other.org", 5, wire_name("edge.cdn.test")),
            ("edge.cdn.test", 1, a([198, 51, 100, 9])),
        ]));
    }

    #[test]
    fn only_the_tunnels_dns_servers_may_tie_a_cname_target_to_direct() {
        use DomainExit::{Direct, Tunnel};
        for (exit, answered_by, alias) in [
            (Tunnel, Tunnel, Some(Tunnel)),
            (Tunnel, Direct, Some(Tunnel)),
            (Direct, Tunnel, Some(Direct)),
            (Direct, Direct, None),
        ] {
            assert_eq!(
                alias_exit(exit, answered_by),
                alias,
                "{exit:?} {answered_by:?}"
            );
        }
    }

    #[test]
    fn one_answer_learns_a_bounded_number_of_new_addresses() {
        let split = state(&["example.com"], &[], &[], &["10.8.0.0/24"], false);
        let full = state(&[], &["video.test"], &[], &["0.0.0.0/0"], false);
        let answer: Vec<AnswerAddress> = (0..100u32)
            .map(|index| AnswerAddress {
                address: IpAddr::V4((0xcb00_7100 + index).into()),
                record: index as usize,
            })
            .collect();
        let tunnel = decide(
            &split,
            &Learned::default(),
            DomainExit::Tunnel.into(),
            &answer,
            &[],
            |_| false,
        );
        assert_eq!(tunnel.new.len(), MAX_NEW_PER_ANSWER);
        assert_eq!(
            tunnel.withheld,
            (MAX_NEW_PER_ANSWER..100).collect::<BTreeSet<_>>()
        );
        assert!(!tunnel.fail);

        // Direct-ruled addresses past the cap stay tunneled, never withheld.
        let direct = decide(
            &full,
            &Learned::default(),
            DomainExit::Direct.into(),
            &answer,
            &[],
            |_| false,
        );
        assert_eq!(direct.new.len(), MAX_NEW_PER_ANSWER);
        assert!(direct.withheld.is_empty() && !direct.fail);

        // Nor does one fill the claims. An address named twice counts once,
        // and what is not claimed is withheld.
        let full = state(&["example.com"], &[], &[], &["0.0.0.0/0"], false);
        let twice: Vec<AnswerAddress> = answer.iter().chain(&answer).copied().collect();
        let claimed = decide(
            &full,
            &Learned::default(),
            DomainExit::Tunnel.into(),
            &twice,
            &[],
            |_| false,
        );
        let first = answer[..MAX_NEW_PER_ANSWER].iter();
        assert_eq!(claimed.claim, first.map(|found| found.address).collect());
        assert_eq!(claimed.withheld, tunnel.withheld);
        assert!(claimed.new.is_empty() && !claimed.fail);
    }

    #[tokio::test]
    async fn pushed_domains_place_only_local_addresses() {
        let state = split_state(&["10.8.0.0/24"], true);
        state.set_carriable(Carriable::new(&["10.8.0.2/32".parse().unwrap()], None));
        let pushed = state.ruling("wiki.corp.example").unwrap();
        assert_eq!(
            pushed,
            Ruling {
                exit: DomainExit::Tunnel,
                local_only: true
            }
        );
        // Pushed names still choose the tunnel's DNS servers.
        assert_eq!(
            followed(&state, Some("wiki.corp.example")).await,
            DomainExit::Tunnel
        );
        let answer = found(&[("192.168.5.5", 0), ("198.51.100.5", 1)]);
        let decision = decide(&state, &Learned::default(), pushed, &answer, &[], |_| false);
        assert_eq!(decision.new, [(ip("192.168.5.5"), Placement::Tunnel)]);
        assert!(decision.withheld.is_empty());

        // The profile's own domains place every address.
        state.set_profile_names(vec!["corp.example".into()]);
        let profile = state.ruling("wiki.corp.example").unwrap();
        assert_eq!(profile, DomainExit::Tunnel.into());
        let decision = decide(&state, &Learned::default(), profile, &answer, &[], |_| {
            false
        });
        assert_eq!(
            decision.new,
            [
                (ip("192.168.5.5"), Placement::Tunnel),
                (ip("198.51.100.5"), Placement::Tunnel)
            ]
        );
    }

    #[test]
    fn a_pushed_domains_cname_targets_stay_local_only() {
        let state = split_state(&["10.8.0.0/24"], true);
        let local_only = Ruling {
            exit: DomainExit::Tunnel,
            local_only: true,
        };
        let target = "lb.cloud.example".to_string();
        assert!(state.remember(local_only, std::slice::from_ref(&target), later()));
        assert_eq!(state.ruling(&target), Some(local_only));
        // A direct tie does not take it out of the tunnel; a ruled one widens it.
        assert!(state.remember(
            DomainExit::Direct.into(),
            std::slice::from_ref(&target),
            later()
        ));
        assert_eq!(state.ruling(&target), Some(local_only));
        assert!(state.remember(
            DomainExit::Tunnel.into(),
            std::slice::from_ref(&target),
            later()
        ));
        assert_eq!(state.ruling(&target), Some(DomainExit::Tunnel.into()));

        // A direct answer leading into a pushed domain keeps its narrow ruling.
        let a = |address: [u8; 4]| address.to_vec();
        let crossing = |alias: &str| {
            let (query, reply) = exchange(
                "www.other.org",
                &[
                    ("www.other.org", 5, wire_name(alias)),
                    (alias, 1, a([198, 51, 100, 7])),
                ],
            );
            let query = parse_query(&query).unwrap();
            leads_into_tunnel(&state, &query, &reply, DomainExit::Direct)
        };
        assert_eq!(crossing("edge.corp.example"), Some(local_only));
        assert_eq!(
            crossing("edge.example.com"),
            Some(DomainExit::Tunnel.into())
        );
        assert_eq!(crossing("edge.cdn.test"), None);
    }

    /// Records every server asked, and answers for those that are up.
    #[derive(Default)]
    struct Servers {
        asked: std::sync::Mutex<Vec<Upstream>>,
        replies: std::sync::Mutex<HashMap<IpAddr, Vec<u8>>>,
        /// Servers that say nothing at all.
        silent: std::sync::Mutex<Vec<IpAddr>>,
        applied: std::sync::Mutex<Vec<Work>>,
    }

    impl Servers {
        /// The servers asked since the last call: (address, around the tunnel).
        fn asked(&self) -> Vec<(IpAddr, bool)> {
            self.asked
                .lock()
                .unwrap()
                .drain(..)
                .map(|upstream| (upstream.target.ip(), upstream.direct))
                .collect()
        }
    }

    impl Apply for Servers {
        async fn apply(&self, work: &Work) -> bool {
            self.applied.lock().unwrap().push(work.clone());
            true
        }
    }

    impl Host for Servers {
        fn prepare_upstream(&self, _: RawSock, _: &Upstream) -> io::Result<()> {
            unreachable!("no real sockets")
        }

        async fn exchange(&self, upstream: Upstream, _: &[u8], _: bool) -> io::Result<Vec<u8>> {
            self.asked.lock().unwrap().push(upstream);
            if self.silent.lock().unwrap().contains(&upstream.target.ip()) {
                return std::future::pending().await;
            }
            self.replies
                .lock()
                .unwrap()
                .get(&upstream.target.ip())
                .cloned()
                .ok_or_else(|| io::ErrorKind::ConnectionRefused.into())
        }
    }

    const VPN_DNS: &str = "10.8.0.1";
    const NETWORK_DNS: &str = "192.0.2.1";
    const OFFICE_DNS: &str = "10.8.0.53";
    const HOME_DNS: &str = "192.0.2.53";

    /// Names wired to each kind of resolver, against their traffic: `office`
    /// is asked through the tunnel, `home` around it. Everything else is
    /// direct. The installer runs until the test ends.
    async fn wired(fallback: Option<&str>, destinations: &[&str]) -> Arc<Shared<Servers>> {
        session(
            LookupPolicy::from_choice(&choice(
                true,
                &[
                    ("home", "tunneled.example"),
                    ("office", "direct.example"),
                    ("blocked", "blocked.example"),
                    ("network", "printer.example"),
                ],
                fallback,
            ))
            .unwrap(),
            &["tunneled.example", "blocked.example"],
            &["direct.example", "follows.example"],
            destinations,
            &["10.8.0.2/32"],
        )
    }

    fn choice(
        split: bool,
        wires: &[(&str, &str)],
        fallback: Option<&str>,
    ) -> mastervpn_core::model::DnsChoice {
        use mastervpn_core::model::{DnsAssignment, DnsChoice, DnsResolver};
        let resolver = |id: &str, address: &str, exit| DnsResolver {
            id: id.into(),
            addresses: vec![address.into()],
            exit,
        };
        let mut assignments: Vec<DnsAssignment> = Vec::new();
        for (resolver, name) in wires {
            match assignments
                .iter_mut()
                .find(|wire| wire.resolver == *resolver)
            {
                Some(wire) => wire.patterns.push(name.to_string()),
                None => assignments.push(DnsAssignment {
                    resolver: resolver.to_string(),
                    patterns: vec![name.to_string()],
                }),
            }
        }
        DnsChoice {
            split,
            resolvers: vec![
                resolver("office", OFFICE_DNS, DomainExit::Tunnel),
                resolver("home", HOME_DNS, DomainExit::Direct),
            ],
            assignments,
            fallback: fallback.map(Into::into),
            ..Default::default()
        }
    }

    /// A session with a running installer. `own`: the tunnel's addresses.
    fn session(
        lookup: LookupPolicy,
        tunnel: &[&str],
        direct: &[&str],
        destinations: &[&str],
        own: &[&str],
    ) -> Arc<Shared<Servers>> {
        let strings = |values: &[&str]| -> Vec<String> {
            values.iter().map(|value| value.to_string()).collect()
        };
        let networks = |values: &[&str]| -> Vec<ipnet::IpNet> {
            values.iter().map(|value| value.parse().unwrap()).collect()
        };
        let rules = DomainRules::compile(&strings(tunnel), &strings(direct), &[]).unwrap();
        let routes = lookup
            .routes
            .route(
                RoutePlan::from_destinations(&networks(destinations)).unwrap(),
                &[],
                &[],
                &[],
                |_| true,
            )
            .unwrap();
        let carriable = Carriable::new(&networks(own), None);
        let state = DomainState::with_lookup(rules, routes, Some(carriable), lookup);
        state.set_direct_servers(vec![DirectServer {
            address: ip(NETWORK_DNS),
            index: 2,
            interface: "eth0".into(),
        }]);
        state.set_added_direct(vec![(ip(HOME_DNS), 2)]);
        let shared = Arc::new(Shared {
            context: Context {
                state,
                upstream: vec![ip(VPN_DNS)],
                listen: ip("127.77.0.1"),
                index: 9,
                host: Servers::default(),
            },
            preferred: AtomicUsize::new(0),
            direct_preferred: AtomicUsize::new(0),
            added_preferred: Default::default(),
            installs: Installs::default(),
        });
        let installer = shared.clone();
        tokio::spawn(async move { installer.installs.run(&installer.context.host).await });
        shared
    }

    /// Asks for `name` while exactly `up` answers with `records`.
    async fn ask_with(
        shared: &Shared<Servers>,
        name: &str,
        up: &[&str],
        records: &[(&str, u16, Vec<u8>)],
    ) -> Vec<u8> {
        let (query, reply) = exchange(name, records);
        *shared.context.host.replies.lock().unwrap() = up
            .iter()
            .map(|address| (ip(address), reply.clone()))
            .collect();
        answer(shared, &query, false).await.unwrap()
    }

    /// What an answer's chain leads to, in the tests of every resolver.
    const DIRECT: &str = "direct.example";
    const TUNNELED: &str = "tunneled.example";
    const UNRULED: &str = "cdn.example.net";
    const DNAME: u16 = 39;

    /// Runs `check` for each resolver that can answer, each address family,
    /// and everything else through the tunnel or direct. Names under `vpn` are
    /// asked at the VPN's resolver, those under `network` at this network's
    /// where they go direct, and those under `office`, `home` and `blocked` at
    /// the resolver wired to them. Returns the cells where it does not hold.
    async fn cells(check: impl AsyncFn(&Cell) -> bool) -> Vec<String> {
        let mut wrong = Vec::new();
        for (resolver, split) in [
            ("vpn", false),
            ("network", true),
            ("office", true),
            ("home", true),
        ] {
            for qtype in [TYPE_A, TYPE_AAAA] {
                for destinations in [&["0.0.0.0/0", "::/0"][..], &["10.8.0.0/24"]] {
                    let names = [DIRECT, TUNNELED, UNRULED].map(|zone| {
                        let own = |wire: &str| format!("{wire}.{zone}");
                        [own("office"), own("home"), own("blocked")]
                    });
                    let wires: Vec<(&str, &str)> = names
                        .iter()
                        .flat_map(|[office, home, blocked]| {
                            [
                                ("office", office.as_str()),
                                ("home", home.as_str()),
                                ("blocked", blocked.as_str()),
                            ]
                        })
                        .collect();
                    let cell = Cell {
                        shared: session(
                            LookupPolicy::from_choice(&choice(split, &wires, None)).unwrap(),
                            &[TUNNELED],
                            &[DIRECT],
                            destinations,
                            &["10.8.0.2/32", "fd00::2/128"],
                        ),
                        resolver,
                        qtype,
                        full: destinations.len() == 2,
                    };
                    if !check(&cell).await {
                        let family = if qtype == TYPE_A { "A" } else { "AAAA" };
                        let rest = if cell.full { "tunnel" } else { "direct" };
                        wrong.push(format!("{resolver}, {family}, everything else {rest}"));
                    }
                }
            }
        }
        wrong
    }

    struct Cell {
        shared: Arc<Shared<Servers>>,
        resolver: &'static str,
        qtype: u16,
        full: bool,
    }

    impl Cell {
        /// A name in `zone` that this cell's resolver answers.
        fn name(&self, zone: &str) -> String {
            format!("{}.{zone}", self.resolver)
        }

        fn address(&self) -> IpAddr {
            ip(if self.qtype == TYPE_A {
                "203.0.113.5"
            } else {
                "2001:db8::5"
            })
        }

        /// The record that gives `owner` the address.
        fn at<'a>(&self, owner: &'a str) -> (&'a str, u16, Vec<u8>) {
            let data = match self.address() {
                IpAddr::V4(address) => address.octets().to_vec(),
                IpAddr::V6(address) => address.octets().to_vec(),
            };
            (owner, self.qtype, data)
        }

        /// The relayed answer for `name` when every resolver gives `records`.
        async fn ask(&self, name: &str, records: &[(&str, u16, Vec<u8>)]) -> (Vec<u8>, Answer) {
            let (query, reply) = exchange_of(self.qtype, name, records);
            *self.shared.context.host.replies.lock().unwrap() =
                [VPN_DNS, NETWORK_DNS, OFFICE_DNS, HOME_DNS]
                    .map(|server| (ip(server), reply.clone()))
                    .into();
            let relayed = answer(&self.shared, &query, false).await.unwrap();
            let read = inspect_answer(&parse_query(&query).unwrap(), &relayed).unwrap();
            (relayed, read)
        }

        async fn placement(&self) -> Option<Placement> {
            let learned = self.shared.context.state.lock().await;
            learned.placement_of(self.address())
        }

        /// Whether the address is the tunnel's, and stays so when a direct
        /// name resolves to it.
        async fn stays_in_the_tunnel(&self) -> bool {
            let routed = (!self.full).then_some(Placement::Tunnel);
            let name = self.name(DIRECT);
            self.placement().await == routed && {
                self.ask(&name, &[self.at(&name)]).await;
                self.placement().await == routed
            }
        }
    }

    /// Whether `relayed` gives its one address.
    fn gives_one(relayed: &Answer) -> bool {
        relayed.rcode == 0 && relayed.addresses.len() == 1
    }

    fn holds(message: &[u8], name: &str) -> bool {
        let name = wire_name(name);
        message.windows(name.len()).any(|part| part == name)
    }

    #[tokio::test]
    async fn a_direct_names_chain_through_a_tunneled_name_stays_in_the_tunnel() {
        let wrong = cells(async |cell| {
            let (name, target) = (cell.name(DIRECT), cell.name(TUNNELED));
            let chain = [(&*name, 5, wire_name(&target)), cell.at(&target)];
            gives_one(&cell.ask(&name, &chain).await.1) && cell.stays_in_the_tunnel().await
        })
        .await;
        assert!(wrong.is_empty(), "{wrong:#?}");
        // Passing it in the middle, between names no rule holds.
        let wrong = cells(async |cell| {
            let (name, target) = (cell.name(DIRECT), cell.name(TUNNELED));
            let chain = [
                (&*name, 5, wire_name("a.cdn.example.net")),
                ("a.cdn.example.net", 5, wire_name(&target)),
                (&*target, 5, wire_name("b.cdn.example.net")),
                cell.at("b.cdn.example.net"),
            ];
            gives_one(&cell.ask(&name, &chain).await.1) && cell.stays_in_the_tunnel().await
        })
        .await;
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[tokio::test]
    async fn an_address_already_direct_is_taken_back_by_such_a_chain() {
        let wrong = cells(async |cell| {
            let (name, target) = (cell.name(DIRECT), cell.name(TUNNELED));
            cell.ask(&name, &[cell.at(&name)]).await;
            let direct = cell.full.then_some(Placement::Direct);
            let before = cell.placement().await == direct;
            let chain = [(&*name, 5, wire_name(&target)), cell.at(&target)];
            cell.ask(&name, &chain).await;
            before && cell.placement().await == Some(Placement::Tunnel)
        })
        .await;
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[tokio::test]
    async fn a_tunneled_names_chain_through_a_direct_name_stays_in_the_tunnel() {
        let wrong = cells(async |cell| {
            let (name, target) = (cell.name(TUNNELED), cell.name(DIRECT));
            let chain = [(&*name, 5, wire_name(&target)), cell.at(&target)];
            gives_one(&cell.ask(&name, &chain).await.1) && cell.stays_in_the_tunnel().await
        })
        .await;
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[tokio::test]
    async fn a_tunneled_names_chain_through_a_direct_name_is_not_relayed() {
        // A cache that knew it would ask for the direct name next time.
        let wrong = cells(async |cell| {
            let (name, target) = (cell.name(TUNNELED), cell.name(DIRECT));
            let chain = [(&*name, 5, wire_name(&target)), cell.at(&target)];
            let (relayed, read) = cell.ask(&name, &chain).await;
            // Without an address the chain alone would do the same.
            let (bare, empty) = cell.ask(&name, &chain[..1]).await;
            read.aliases.is_empty()
                && !holds(&relayed, &target)
                && !holds(&bare, &target)
                && empty.rcode == 0
        })
        .await;
        assert!(wrong.is_empty(), "{wrong:#?}");
        // The same for a name that goes direct only as a CNAME target.
        let shared = wired(None, &["0.0.0.0/0"]).await;
        let target = "lb.cloud.example";
        let ask = async |name: &str, server| {
            let records = [
                (name, 5, wire_name(target)),
                (target, 1, vec![203, 0, 113, 5]),
            ];
            ask_with(&shared, name, &[server], &records).await
        };
        assert!(holds(&ask("direct.example", OFFICE_DNS).await, target));
        assert!(!holds(&ask("tunneled.example", HOME_DNS).await, target));
        let learned = shared.context.state.lock().await;
        assert!(learned.tunnel().contains(&ip("203.0.113.5")));
    }

    #[tokio::test]
    async fn an_answer_that_gives_both_names_the_address_keeps_it_in_the_tunnel() {
        for asked in [DIRECT, TUNNELED] {
            let wrong = cells(async |cell| {
                let (direct, tunneled) = (cell.name(DIRECT), cell.name(TUNNELED));
                let name = cell.name(asked);
                let records = [cell.at(&direct), cell.at(&tunneled)];
                gives_one(&cell.ask(&name, &records).await.1) && cell.stays_in_the_tunnel().await
            })
            .await;
            assert!(wrong.is_empty(), "{asked}: {wrong:#?}");
        }
    }

    #[tokio::test]
    async fn what_an_answer_says_of_another_tunneled_name_is_not_relayed() {
        let wrong = cells(async |cell| {
            let (name, tunneled) = (cell.name(DIRECT), cell.name(TUNNELED));
            let other = match cell.address() {
                IpAddr::V4(_) => vec![203, 0, 113, 6],
                IpAddr::V6(_) => ip_octets("2001:db8::6"),
            };
            let records = [cell.at(&name), (&*tunneled, cell.qtype, other)];
            let (relayed, read) = cell.ask(&name, &records).await;
            // Its address is another, so the asked name's still goes direct.
            let direct = cell.full.then_some(Placement::Direct);
            gives_one(&read) && !holds(&relayed, &tunneled) && cell.placement().await == direct
        })
        .await;
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    fn ip_octets(text: &str) -> Vec<u8> {
        match ip(text) {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        }
    }

    #[tokio::test]
    async fn a_dname_into_or_out_of_the_tunnel_keeps_the_address_there() {
        for (from, to) in [(DIRECT, TUNNELED), (TUNNELED, DIRECT)] {
            let wrong = cells(async |cell| {
                let (from, to) = (cell.name(from), cell.name(to));
                let (name, target) = (format!("www.{from}"), format!("www.{to}"));
                let records = [
                    (&*from, DNAME, wire_name(&to)),
                    (&*name, 5, wire_name(&target)),
                    cell.at(&target),
                ];
                let (relayed, read) = cell.ask(&name, &records).await;
                gives_one(&read)
                    && !inspect_answer(
                        &parse_query(&exchange_of(cell.qtype, &name, &[]).0).unwrap(),
                        &relayed,
                    )
                    .unwrap()
                    .renames
                    && cell.stays_in_the_tunnel().await
            })
            .await;
            assert!(wrong.is_empty(), "{from}: {wrong:#?}");
        }
    }

    #[tokio::test]
    async fn a_chain_through_a_name_without_a_rule_keeps_the_exit_of_the_ruled_one() {
        // Direct stays direct: nothing in the answer is the tunnel's.
        let wrong = cells(async |cell| {
            let name = cell.name(DIRECT);
            let chain = [(&*name, 5, wire_name(UNRULED)), cell.at(UNRULED)];
            let relayed = cell.ask(&name, &chain).await.1;
            let direct = cell.full.then_some(Placement::Direct);
            relayed.aliases == [UNRULED] && cell.placement().await == direct
        })
        .await;
        assert!(wrong.is_empty(), "{wrong:#?}");
        let wrong = cells(async |cell| {
            let name = cell.name(TUNNELED);
            let chain = [(&*name, 5, wire_name(UNRULED)), cell.at(UNRULED)];
            let relayed = cell.ask(&name, &chain).await.1;
            relayed.aliases == [UNRULED] && cell.stays_in_the_tunnel().await
        })
        .await;
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[tokio::test]
    async fn a_ruled_names_service_target_keeps_its_exit() {
        let shared = wired(None, &["10.8.0.0/24"]).await;
        let mut service = vec![0, 1];
        service.extend(wire_name(UNRULED));
        let (query, mut reply) = exchange_of(
            TYPE_HTTPS,
            TUNNELED,
            &[
                (TUNNELED, TYPE_HTTPS, service),
                (UNRULED, TYPE_A, vec![198, 51, 100, 7]),
            ],
        );
        // The target's address is an additional record.
        (reply[7], reply[11]) = (1, 1);
        *shared.context.host.replies.lock().unwrap() =
            [(ip(VPN_DNS), reply.clone()), (ip(HOME_DNS), reply)].into();
        let state = &shared.context.state;
        assert_eq!(state.ruling(UNRULED), None);
        let relayed = answer(&shared, &query, false).await.unwrap();
        let read = inspect_answer(&parse_query(&query).unwrap(), &relayed).unwrap();
        assert_eq!(read.aliases, [UNRULED]);
        assert!(read.stray_addresses.is_empty());
        assert_eq!(state.ruling(UNRULED), Some(DomainExit::Tunnel.into()));
    }

    #[tokio::test]
    async fn a_name_of_the_vpns_stays_its_own_when_the_network_lists_a_longer_one() {
        let shared = wired(None, &["10.8.0.0/24"]).await;
        let state = &shared.context.state;
        state.set_vpn_names(vec!["corp.example".into()]);
        state.set_network_names(vec!["intranet.corp.example".into(), "lan".into()]);
        for name in ["intranet.corp.example", "wiki.intranet.corp.example"] {
            let lookup = state.lookup_for(Some(name)).await;
            assert_eq!(lookup.target, LookupTarget::Tunnel, "{name}");
            assert!(state.ruling(name).is_some_and(|ruling| tunneled(&ruling)));
        }
        // The tunnel's link claims the name too, and completes no word with it.
        let domains = state.link_domains().await;
        assert!(domains.names.contains(&"intranet.corp.example".to_owned()));
        assert_eq!(domains.completing, ["lan"]);
    }

    #[tokio::test]
    async fn an_unruled_names_chain_into_the_tunnel_is_placed_there() {
        let wrong = cells(async |cell| {
            let (name, target) = (cell.name(UNRULED), cell.name(TUNNELED));
            let chain = [(&*name, 5, wire_name(&target)), cell.at(&target)];
            gives_one(&cell.ask(&name, &chain).await.1) && cell.stays_in_the_tunnel().await
        })
        .await;
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[tokio::test]
    async fn a_blocked_name_teaches_no_address_whatever_its_chain() {
        let wrong = cells(async |cell| {
            let blocked = |zone: &str| format!("blocked.{zone}");
            for (from, to) in [(DIRECT, TUNNELED), (TUNNELED, DIRECT)] {
                let (name, target) = (blocked(from), blocked(to));
                let chain = [(&*name, 5, wire_name(&target)), cell.at(&target)];
                let relayed = cell.ask(&name, &chain).await.1;
                if relayed.rcode != RCODE_NXDOMAIN || cell.placement().await.is_some() {
                    return false;
                }
            }
            cell.shared.context.host.asked().is_empty()
        })
        .await;
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[tokio::test]
    async fn another_vpns_answer_leading_into_the_tunnel_is_placed_there() {
        use crate::other_vpns::{OtherVpn, OtherVpns, Reachable};
        let shared = wired(None, &["10.8.0.0/24"]).await;
        let others = OtherVpns::new(vec!["wg0".into()]).unwrap();
        let server = "198.51.100.53";
        others.pin(vec![OtherVpn {
            index: 7,
            luid: 0,
            guid: String::new(),
            untrusted: false,
            generation: None,
            interface: "wg0".into(),
            program: mastervpn_core::other_vpn::OtherVpnProgram::Unknown,
            reachable: Some(Reachable {
                networks: vec!["198.51.100.0/24".parse().unwrap()],
                resolvers: vec![ip(server)],
            }),
            domains: vec!["office.example".into()],
        }]);
        shared.context.state.set_other_vpns(others);
        let name = "www.office.example";
        let records = [
            (name, 5, wire_name("tunneled.example")),
            ("tunneled.example", 1, vec![203, 0, 113, 5]),
        ];
        ask_with(&shared, name, &[server, VPN_DNS], &records).await;
        let host = &shared.context.host;
        assert_eq!(host.asked(), [(ip(server), true)]);
        assert_eq!(
            host.applied.lock().unwrap()[0].add,
            [(ip("203.0.113.5"), Placement::Tunnel)]
        );
    }

    #[test]
    fn the_strictest_ruling_decides() {
        let (tunnel, direct): (Ruling, Ruling) =
            (DomainExit::Tunnel.into(), DomainExit::Direct.into());
        let pushed = Ruling {
            local_only: true,
            ..tunnel
        };
        for (one, other, expected) in [
            (Some(tunnel), Some(pushed), Some(tunnel)),
            (Some(direct), Some(pushed), Some(pushed)),
            (Some(direct), Some(tunnel), Some(tunnel)),
            (Some(direct), None, Some(direct)),
            (None, None, None),
        ] {
            assert_eq!(strictest([one, other]), expected);
            assert_eq!(strictest([other, one]), expected);
        }
    }

    #[tokio::test]
    async fn an_answer_that_cannot_be_read_is_relayed_only_without_records() {
        let shared = wired(None, &["198.51.100.0/24"]).await;
        let name = "www.other.org";
        let short = [(name, 1, vec![203, 0, 113])];
        let reply = ask_with(&shared, name, &[NETWORK_DNS], &short).await;
        assert_eq!(rcode(&reply), RCODE_SERVFAIL);
        // A server that knows no EDNS refuses with the header alone.
        let refusal = vec![0x12, 0x34, 0x81, 0x81, 0, 0, 0, 0, 0, 0, 0, 0];
        let host = &shared.context.host;
        host.replies
            .lock()
            .unwrap()
            .insert(ip(NETWORK_DNS), refusal.clone());
        let query = exchange(name, &[]).0;
        assert_eq!(answer(&shared, &query, false).await.unwrap(), refusal);
    }

    fn rcode(reply: &[u8]) -> u8 {
        reply[3] & 0xf
    }

    #[tokio::test]
    async fn a_wired_name_is_asked_only_at_its_resolver_and_placed_by_its_traffic() {
        let everyone = [VPN_DNS, NETWORK_DNS, OFFICE_DNS, HOME_DNS];
        let shared = wired(None, &["198.51.100.0/24"]).await;
        let host = &shared.context.host;
        let a = |name| [(name, 1, vec![203, 0, 113, 5])];

        // Tunnel traffic, asked around the tunnel: still routed into it, and
        // before the answer is returned.
        let name = "www.tunneled.example";
        let reply = ask_with(&shared, name, &everyone, &a(name)).await;
        assert_eq!(rcode(&reply), 0);
        assert_eq!(host.asked(), [(ip(HOME_DNS), true)]);
        assert_eq!(
            host.applied.lock().unwrap().drain(..).collect::<Vec<_>>(),
            [Work {
                add: vec![(ip("203.0.113.5"), Placement::Tunnel)],
                ..Default::default()
            }]
        );
        // Labels no hostname has still belong to the wired name.
        let name = "_ldap._tcp.tunneled.example";
        ask_with(&shared, name, &everyone, &[]).await;
        assert_eq!(host.asked(), [(ip(HOME_DNS), true)]);

        // Direct traffic, asked through the tunnel.
        let name = "direct.example";
        ask_with(&shared, name, &everyone, &a(name)).await;
        assert_eq!(host.asked(), [(ip(OFFICE_DNS), false)]);
        // Follows its traffic.
        let name = "follows.example";
        ask_with(&shared, name, &everyone, &a(name)).await;
        assert_eq!(host.asked(), [(ip(NETWORK_DNS), true)]);

        let summary = shared.context.state.dns_summary();
        let added: Vec<_> = summary
            .added
            .iter()
            .map(|resolver| (resolver.id.as_str(), resolver.answered, resolver.failed))
            .collect();
        assert_eq!(added, [("office", 1, 0), ("home", 2, 0)]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_server_failed_unless_another_answered_before_its_time_was_up() {
        let shared = wired(None, &["198.51.100.0/24"]).await;
        let slow = "192.0.2.2";
        shared.context.state.set_direct_servers(
            [NETWORK_DNS, slow]
                .map(|address| DirectServer {
                    address: ip(address),
                    index: 2,
                    interface: "eth0".into(),
                })
                .into(),
        );
        let silence = |servers: &[&str]| {
            *shared.context.host.silent.lock().unwrap() =
                servers.iter().map(|server| ip(server)).collect();
        };
        silence(&[VPN_DNS, HOME_DNS, NETWORK_DNS, slow]);
        for name in ["tunneled.example", "follows.example"] {
            for _ in 0..2 {
                let reply = ask_with(&shared, name, &[], &[]).await;
                assert_eq!(rcode(&reply), RCODE_SERVFAIL, "{name}");
            }
        }
        let summary = || shared.context.state.dns_summary();
        let counts =
            |servers: &[mastervpn_core::connection::model::ResolverActivity]| -> Vec<(u32, u32)> {
                servers
                    .iter()
                    .map(|server| (server.answered, server.failed))
                    .collect()
            };
        assert_eq!(summary().added[1].failed, 2);
        assert_eq!(counts(&summary().direct), [(0, 2), (0, 2)]);

        // Asked first and overtaken, the slower server is in neither count.
        silence(&[NETWORK_DNS]);
        let name = "follows.example";
        ask_with(&shared, name, &[slow], &[(name, 1, vec![203, 0, 113, 5])]).await;
        assert_eq!(counts(&summary().direct), [(0, 2), (1, 2)]);

        // Without servers of this network the tunnel's is asked.
        shared.context.state.set_direct_servers(Vec::new());
        shared.context.state.set_tunnel_servers(&[ip(VPN_DNS)]);
        silence(&[VPN_DNS]);
        ask_with(&shared, name, &[], &[]).await;
        assert_eq!(counts(&summary().tunnel), [(0, 1)]);
    }

    #[tokio::test]
    async fn a_direct_traffic_name_leaves_the_tunnel_whoever_answers_it() {
        let shared = wired(None, &["0.0.0.0/0"]).await;
        let name = "direct.example";
        let records = [
            (name, 1, vec![203, 0, 113, 5]),
            // Local: no answer takes it out of the tunnel.
            (name, 1, vec![192, 168, 7, 7]),
            // The resolver itself stays in the tunnel.
            (name, 1, vec![10, 8, 0, 53]),
        ];
        ask_with(&shared, name, &[OFFICE_DNS], &records).await;
        let host = &shared.context.host;
        assert_eq!(host.asked(), [(ip(OFFICE_DNS), false)]);
        assert_eq!(
            host.applied.lock().unwrap()[0].add,
            [(ip("203.0.113.5"), Placement::Direct)]
        );
    }

    #[tokio::test]
    async fn an_address_both_exits_resolve_to_uses_the_tunnel() {
        let shared = wired(None, &["0.0.0.0/0"]).await;
        let host = &shared.context.host;
        let ask = async |name: &'static str, server: &str, last: u8| {
            let records = [(name, 1, vec![203, 0, 113, last])];
            let reply = ask_with(&shared, name, &[server], &records).await;
            assert_eq!(rcode(&reply), 0, "{name}");
            host.applied.lock().unwrap().drain(..).collect::<Vec<_>>()
        };
        let address = ip("203.0.113.5");
        let direct = ask("follows.example", NETWORK_DNS, 5).await;
        assert_eq!(direct[0].add, [(address, Placement::Direct)]);
        // Taken back before the tunnel-ruled name's answer is relayed.
        assert_eq!(
            ask("tunneled.example", HOME_DNS, 5).await,
            [Work {
                add: vec![(address, Placement::Tunnel)],
                expire: vec![address],
                ..Default::default()
            }]
        );
        assert!(ask("follows.example", NETWORK_DNS, 5).await.is_empty());
        let activity = shared.context.state.activity();
        assert_eq!(
            (activity.tunnel_addresses, activity.direct_addresses),
            (1, 0)
        );
        // The tunnel-ruled name first: it needs no route and stays.
        assert!(ask("tunneled.example", HOME_DNS, 6).await.is_empty());
        assert!(ask("follows.example", NETWORK_DNS, 6).await.is_empty());
        assert_eq!(shared.context.state.activity().direct_addresses, 0);
    }

    #[tokio::test]
    async fn an_address_taken_back_before_its_install_never_goes_direct() {
        let state = state(
            &["example.com"],
            &["video.test"],
            &[],
            &["0.0.0.0/0"],
            false,
        );
        let installs = Installs::default();
        let answer = found(&[("203.0.113.5", 0)]);
        for exit in [DomainExit::Direct, DomainExit::Tunnel] {
            let admitted = admit(&state, &installs, &[], exit.into(), &answer, soon).await;
            assert_eq!(admitted.unwrap().tickets.len(), 1);
        }
        assert_eq!(
            installs.pending().open.as_ref().unwrap().work,
            Work {
                add: vec![(ip("203.0.113.5"), Placement::Tunnel)],
                ..Default::default()
            }
        );
    }

    #[tokio::test]
    async fn a_tunnel_names_address_is_placed_though_the_network_names_it_as_its_resolver() {
        let shared = wired(None, &["198.51.100.0/24"]).await;
        let name = "tunneled.example";
        let records = [
            (name, 1, vec![192, 0, 2, 1]),
            // The VPN's own resolver is the tunnel's already.
            (name, 1, vec![10, 8, 0, 1]),
        ];
        ask_with(&shared, name, &[HOME_DNS], &records).await;
        assert_eq!(
            shared.context.host.applied.lock().unwrap()[0].add,
            [(ip(NETWORK_DNS), Placement::Tunnel)]
        );
    }

    #[tokio::test]
    async fn without_room_for_cname_targets_a_tunnel_names_addresses_come_without_them() {
        let shared = wired(None, &["198.51.100.0/24"]).await;
        let state = &shared.context.state;
        let many: Vec<String> = (0..MAX_ALIASES)
            .map(|index| format!("host{index}.example.net"))
            .collect();
        assert!(state.remember(DomainExit::Tunnel.into(), &many, later()));
        let name = "tunneled.example";
        let records = [
            (name, 5, wire_name("lb.cloud.example")),
            ("lb.cloud.example", 1, vec![203, 0, 113, 5]),
        ];
        let reply = ask_with(&shared, name, &[HOME_DNS], &records).await;
        let query = parse_query(&exchange(name, &[]).0).unwrap();
        let relayed = inspect_answer(&query, &reply).unwrap();
        assert!(relayed.rcode == 0 && relayed.aliases.is_empty());
        assert_eq!(relayed.addresses[0].address, ip("203.0.113.5"));
        assert_eq!(relayed.ttl(0), Some(PLAIN_TTL));
        assert_eq!(
            shared.context.host.applied.lock().unwrap()[0].add,
            [(ip("203.0.113.5"), Placement::Tunnel)]
        );
        // A truncated answer stays one; other queries have no such form.
        let mut answer = inspect_answer(&query, &exchange(name, &records).1).unwrap();
        answer.truncated = true;
        let plain = without_aliases(&query, &[], &answer).unwrap();
        assert!(inspect_answer(&query, &plain).unwrap().truncated);
        let mut service = query.clone();
        service.qtype = 16;
        assert!(without_aliases(&service, &[], &answer).is_none());
    }

    #[tokio::test]
    async fn a_blocked_name_has_no_answer_and_nobody_is_asked() {
        let shared = wired(Some("blocked"), &["198.51.100.0/24"]).await;
        for name in ["blocked.example", "ads.blocked.example", "other.org"] {
            let reply = ask_with(&shared, name, &[VPN_DNS, NETWORK_DNS], &[]).await;
            assert_eq!(rcode(&reply), RCODE_NXDOMAIN, "{name}");
        }
        assert!(shared.context.host.asked().is_empty());
        assert_eq!(shared.context.state.dns_summary().blocked, 3);
        // Priming does not ask for them either.
        let state = &shared.context.state;
        assert!(!primed_names(state.rules(), &state.lookup().routes).contains(&"blocked.example"));
    }

    #[tokio::test]
    async fn a_failing_resolver_fails_the_lookup_and_nobody_else_is_asked() {
        let shared = wired(Some("home"), &["198.51.100.0/24"]).await;
        let others = [VPN_DNS, NETWORK_DNS];
        for (name, server, direct) in [
            ("tunneled.example", HOME_DNS, true),
            ("direct.example", OFFICE_DNS, false),
            ("other.org", HOME_DNS, true),
        ] {
            let reply = ask_with(&shared, name, &others, &[]).await;
            assert_eq!(rcode(&reply), RCODE_SERVFAIL, "{name}");
            assert_eq!(
                shared.context.host.asked(),
                [(ip(server), direct)],
                "{name}"
            );
        }
        // Nor does the tunnel stand in for a wired resolver without servers.
        let state = &shared.context.state;
        state.set_direct_servers(Vec::new());
        state.set_added_direct(Vec::new());
        for name in ["printer.example", "tunneled.example", "other.org"] {
            let reply = ask_with(&shared, name, &others, &[]).await;
            assert_eq!(rcode(&reply), RCODE_SERVFAIL, "{name}");
        }
        assert!(shared.context.host.asked().is_empty());
        // A name that only follows its traffic still uses the tunnel then.
        ask_with(&shared, "follows.example", &others, &[]).await;
        assert_eq!(shared.context.host.asked(), [(ip(VPN_DNS), false)]);
    }

    #[tokio::test]
    async fn a_direct_resolver_that_is_the_vpns_own_server_is_never_asked() {
        let mut shared = wired(None, &["198.51.100.0/24"]).await;
        // The server assigned the address the user added as a direct one.
        loop {
            match Arc::get_mut(&mut shared) {
                Some(shared) => break shared.context.upstream = vec![ip(HOME_DNS)],
                // The installer's task holds the other reference.
                None => shared = detached(&shared),
            }
        }
        let reply = ask_with(&shared, "tunneled.example", &[HOME_DNS], &[]).await;
        assert_eq!(rcode(&reply), RCODE_SERVFAIL);
        assert!(shared.context.host.asked().is_empty());
    }

    /// The same session without an installer.
    fn detached(shared: &Shared<Servers>) -> Arc<Shared<Servers>> {
        Arc::new(Shared {
            context: Context {
                state: shared.context.state.clone(),
                upstream: shared.context.upstream.clone(),
                listen: shared.context.listen,
                index: shared.context.index,
                host: Servers::default(),
            },
            preferred: AtomicUsize::new(0),
            direct_preferred: AtomicUsize::new(0),
            added_preferred: Default::default(),
            installs: Installs::default(),
        })
    }

    #[tokio::test]
    async fn cname_targets_keep_the_resolver_only_when_it_is_inside_the_tunnel() {
        let shared = wired(None, &["0.0.0.0/0"]).await;
        let state = &shared.context.state;
        let chain = |name: &'static str, target: &'static str| {
            [
                (name, 5, wire_name(target)),
                (target, 1, vec![203, 0, 113, 9]),
            ]
        };
        // The office's resolver answers for its target too, which also keeps
        // the direct exit: the answer came through the tunnel.
        ask_with(
            &shared,
            "direct.example",
            &[OFFICE_DNS],
            &chain("direct.example", "lb.cloud.example"),
        )
        .await;
        assert_eq!(
            state.lookup_for(Some("lb.cloud.example")).await,
            Lookup {
                target: LookupTarget::Custom(0),
                chosen: Chosen::Wire
            }
        );
        assert_eq!(
            state.ruling("lb.cloud.example").map(|ruling| ruling.exit),
            Some(DomainExit::Direct)
        );
        // One outside the tunnel claims nothing: neither lookups nor traffic
        // out of the tunnel.
        ask_with(
            &shared,
            "tunneled.example",
            &[HOME_DNS],
            &chain("tunneled.example", "bank.example"),
        )
        .await;
        assert_eq!(
            state.lookup_for(Some("bank.example")).await.target,
            LookupTarget::Tunnel
        );
        assert_eq!(
            state.ruling("bank.example").map(|ruling| ruling.exit),
            Some(DomainExit::Tunnel)
        );
        // Names on the map keep their own wires.
        assert!(state.tie(
            LookupTarget::Custom(0),
            &["blocked.example".into()],
            later()
        ));
        assert_eq!(
            state.lookup_for(Some("blocked.example")).await.target,
            LookupTarget::Blocked
        );
    }

    #[tokio::test]
    async fn an_answer_leading_into_the_tunnel_is_placed_there_without_asking_again() {
        let shared = wired(Some("home"), &["198.51.100.0/24"]).await;
        let name = "www.other.org";
        let records = [
            (name, 5, wire_name("tunneled.example")),
            ("tunneled.example", 1, vec![203, 0, 113, 5]),
        ];
        ask_with(&shared, name, &[HOME_DNS, VPN_DNS], &records).await;
        let host = &shared.context.host;
        // The map chose who learns this name.
        assert_eq!(host.asked(), [(ip(HOME_DNS), true)]);
        assert_eq!(
            host.applied.lock().unwrap()[0].add,
            [(ip("203.0.113.5"), Placement::Tunnel)]
        );
    }

    #[tokio::test]
    async fn everything_elses_wire_leaves_automatic_and_tunneled_reverse_names_alone() {
        let shared = wired(Some("home"), &["198.51.100.0/24"]).await;
        let state = &shared.context.state;
        state.set_vpn_names(vec!["corp.example".into()]);
        state.set_network_names(vec!["lan".into()]);
        for (name, target) in [
            (Some("other.org"), LookupTarget::Custom(1)),
            (None, LookupTarget::Custom(1)),
            (Some("7.113.0.203.in-addr.arpa"), LookupTarget::Custom(1)),
            (Some("7.100.51.198.in-addr.arpa"), LookupTarget::Tunnel),
            (Some("wiki.corp.example"), LookupTarget::Tunnel),
            (Some("nas.lan"), LookupTarget::Network),
        ] {
            assert_eq!(state.lookup_for(name).await.target, target, "{name:?}");
        }
    }

    #[test]
    fn a_shared_server_leaves_the_guard_only_with_its_last_user() {
        let state = split_state(&["10.8.0.0/24"], true);
        let network = |address: &str| {
            vec![DirectServer {
                address: ip(address),
                index: 2,
                interface: "eth0".into(),
            }]
        };
        let added = vec![(ip("192.0.2.1"), 2)];
        assert_eq!(
            state.direct_change(&network("192.0.2.1"), &added).add,
            [ip("192.0.2.1")]
        );
        state.set_direct_servers(network("192.0.2.1"));
        state.set_added_direct(added.clone());
        assert_eq!(
            state.direct_change(&network("192.0.2.2"), &added),
            crate::names::state::DirectChange {
                add: vec![ip("192.0.2.2")],
                remove: Vec::new()
            }
        );
        assert_eq!(state.direct_change(&[], &[]).remove, [ip("192.0.2.1")]);
    }

    /// A session full of tunnel addresses whose answers expired at `deadline`.
    async fn fill(state: &DomainState, deadline: std::time::Instant) {
        let mut learned = state.lock_unsettled().await;
        for index in 0..MAX_LEARNED as u32 {
            let address = numbered(index);
            learned.record(Placement::Tunnel, address);
            learned.seen(address, deadline + Duration::from_millis(u64::from(index)));
        }
    }

    #[tokio::test]
    async fn a_full_session_retires_expired_tunnel_addresses_and_keeps_them_blocked() {
        let state = state(&["example.com"], &[], &[], &["10.8.0.0/24"], false);
        let now = std::time::Instant::now();
        // Still within their TTL and grace: nothing gives way.
        fill(&state, now + Duration::from_secs(60)).await;
        let answer = found(&[("203.0.113.5", 0)]);
        let refused = {
            let learned = state.lock_unsettled().await;
            decide(
                &state,
                &learned,
                DomainExit::Tunnel.into(),
                &answer,
                &[],
                |_| false,
            )
        };
        assert!(refused.fail && refused.retire.is_empty());

        let state = {
            let fresh = self::state(&["example.com"], &[], &[], &["10.8.0.0/24"], false);
            fill(&fresh, now - Duration::from_secs(60)).await;
            fresh
        };
        // Expiry alone changes nothing: without its route such an address
        // would leave directly.
        let installs = Installs::default();
        sweep(&state, &installs, now).await;
        assert!(installs.pending().open.is_none());

        let oldest = ip("2001:db8:1::");
        let ruling: Ruling = DomainExit::Tunnel.into();
        let admitted = admit(&state, &installs, &[], ruling, &answer, soon)
            .await
            .unwrap();
        assert_eq!(admitted.tickets.len(), 1);
        assert_eq!(
            installs.pending().open.as_ref().unwrap().work,
            Work {
                add: vec![(ip("203.0.113.5"), Placement::Tunnel)],
                retire: vec![oldest],
                ..Default::default()
            }
        );
        {
            let learned = state.lock_unsettled().await;
            assert_eq!(learned.len(), MAX_LEARNED);
            assert!(!learned.tunnel().contains(&oldest));
            assert!(guard_sets(&learned, &state).tunnel.contains(&oldest));
        }
        assert!(state.has_retired());

        // Named again, by any rule, it is routed again; here its removal had
        // not run yet, so that is cancelled instead.
        let again = found(&[("2001:db8:1::", 0)]);
        admit(&state, &installs, &[], ruling, &again, soon)
            .await
            .unwrap();
        let learned = state.lock_unsettled().await;
        assert!(learned.tunnel().contains(&oldest));
        assert_eq!(
            installs.pending().open.as_ref().unwrap().work.retire,
            [ip("2001:db8:1::1")]
        );
    }

    #[tokio::test]
    async fn an_unruled_answer_naming_a_retired_address_routes_it_again() {
        let shared = wired(None, &["198.51.100.0/24"]).await;
        let (retired, other) = ("203.0.113.5", vec![203, 0, 113, 6]);
        {
            let mut learned = shared.context.state.lock_unsettled().await;
            learned.record(Placement::Tunnel, ip(retired));
            learned.retire(ip(retired));
            shared.context.state.publish(&learned);
        }
        let name = "www.other.org";
        let records = [(name, 1, vec![203, 0, 113, 5]), (name, 1, other)];
        let reply = ask_with(&shared, name, &[NETWORK_DNS], &records).await;
        assert_eq!(rcode(&reply), 0);
        // Only that one: the rest of the answer follows no rule.
        assert_eq!(
            shared.context.host.applied.lock().unwrap()[0].add,
            [(ip(retired), Placement::Tunnel)]
        );
        assert!(!shared.context.state.has_retired());
    }
}

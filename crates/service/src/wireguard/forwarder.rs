//! The domain-rule DNS forwarder (PLAN.md, "Domain rules").
//!
//! systemd-resolved's only server for the tunnel link is this forwarder, on
//! the tunnel's own address. It relays every query to the profile's DNS
//! servers through the tunnel. When the queried name matches a rule, it places
//! the answer's addresses (host routes and guard sets) *before* relaying the
//! answer, so an application's first packet already takes the ruled exit.
//!
//! The tunnel address is reachable by the VPN server and its other clients, so
//! queries are served only when they come from this computer: UDP must arrive
//! on the loopback device and both UDP and TCP must come from the listen
//! address itself. The kernel drops packets from outside that claim a local
//! source address.
use super::{
    EngineError,
    domains::{DomainState, LearnedRoutes},
    firewall::{DomainElements, Firewall, GuardPolicy},
    routing::LinuxRoutes,
};
use mastervpn_core::domain::{
    Admission, DomainExit, FIREFOX_CANARY, Placement,
    message::{
        AnswerAddress, MAX_MESSAGE, Query, RCODE_NXDOMAIN, RCODE_SERVFAIL, inspect_answer,
        parse_query, reply_with, without_records,
    },
};
use std::{
    collections::BTreeSet,
    io,
    mem::{size_of, zeroed},
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::{Semaphore, watch},
    task::JoinHandle,
};
use uuid::Uuid;

const PORT: u16 = 53;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
const TCP_IDLE: Duration = Duration::from_secs(10);
const MAX_IN_FLIGHT: usize = 64;
const MAX_TCP_CONNECTIONS: usize = 16;
const MAX_UDP: usize = 4096;

pub(super) struct Context {
    pub state: Arc<DomainState>,
    /// The profile's DNS servers, reached through the tunnel.
    pub upstream: Vec<IpAddr>,
    pub listen: IpAddr,
    pub index: u32,
    pub table: u32,
    pub guard: Uuid,
    pub policy: GuardPolicy,
    pub handle: rtnetlink::Handle,
}

/// Owns the listener tasks; dropping it stops serving.
pub(super) struct Forwarder {
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Forwarder {
    pub async fn start(context: Context) -> Result<Self, EngineError> {
        if context.upstream.is_empty() || context.index == 0 {
            return Err(EngineError::InvalidConfiguration);
        }
        let address = SocketAddr::new(context.listen, PORT);
        let udp = UdpSocket::bind(address)
            .await
            .map_err(|_| EngineError::DnsUnavailable)?;
        enable_packet_info(&udp, context.listen).map_err(|_| EngineError::DnsUnavailable)?;
        let tcp = if context.listen.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }
        .and_then(|socket| {
            socket.set_reuseaddr(true)?;
            socket.bind(address)?;
            socket.listen(32)
        })
        .map_err(|_| EngineError::DnsUnavailable)?;
        let context = Arc::new(context);
        let loopback = loopback_index().map_err(|_| EngineError::DnsUnavailable)?;
        Ok(Self {
            tasks: vec![
                tokio::spawn(serve_udp(Arc::new(udp), context.clone(), loopback)),
                tokio::spawn(serve_tcp(tcp, context)),
            ],
        })
    }
}

async fn serve_udp(socket: Arc<UdpSocket>, context: Arc<Context>, loopback: u32) {
    let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
    let mut buffer = vec![0u8; MAX_UDP];
    loop {
        let Ok((length, source, arrived)) = receive(&socket, &mut buffer, context.listen).await
        else {
            continue;
        };
        // Only this computer: resolved's queries come from loopback, and the
        // kernel drops 127.0.0.0/8 sources arriving from any other device.
        if !matches!(arrived, Some(index) if index == loopback || index == context.index)
            || !source.ip().is_loopback()
        {
            continue;
        }
        // Over capacity: drop, and let the resolver retry.
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let message = buffer[..length].to_vec();
        let (socket, context) = (socket.clone(), context.clone());
        tokio::spawn(async move {
            if let Some(reply) = answer(&context, &message, false).await {
                let _ = socket.send_to(&reply, source).await;
            }
            drop(permit);
        });
    }
}

async fn serve_tcp(listener: TcpListener, context: Arc<Context>) {
    let permits = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let context = context.clone();
        tokio::spawn(async move {
            let _ = serve_stream(stream, &context).await;
            drop(permit);
        });
    }
}

async fn serve_stream(mut stream: TcpStream, context: &Context) -> io::Result<()> {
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
        let Some(reply) = answer(context, &message, true).await else {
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
async fn answer(context: &Context, message: &[u8], tcp: bool) -> Option<Vec<u8>> {
    let query = parse_query(message).ok()?;
    let name = query.name();
    if name.as_deref() == Some(FIREFOX_CANARY) {
        return Some(reply_with(&query, message, RCODE_NXDOMAIN));
    }
    let Some(reply) = relay(context, message, tcp).await else {
        return Some(reply_with(&query, message, RCODE_SERVFAIL));
    };
    let Some(exit) = name
        .as_deref()
        .and_then(|name| context.state.exit_for(name))
    else {
        return Some(reply);
    };
    Some(place(context, &query, &reply, exit).await)
}

/// What one ruled answer requires, decided under the domain lock.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Decision {
    /// Addresses to install before relaying, with their placement.
    pub new: Vec<(IpAddr, Placement)>,
    /// Answer records to remove from the relayed answer.
    pub withheld: BTreeSet<usize>,
    /// Fail the query: a tunnel-ruled address could not be placed.
    pub fail: bool,
}

pub(super) fn decide(
    state: &DomainState,
    learned: &mastervpn_core::domain::Learned,
    exit: DomainExit,
    addresses: &[AnswerAddress],
    upstream: &[IpAddr],
) -> Decision {
    let carriable = state.carriable();
    let mut decision = Decision::default();
    for found in addresses {
        // The forwarder's own upstream must keep using the tunnel.
        if upstream.contains(&found.address) {
            continue;
        }
        let placement = learned.placement_of(found.address).unwrap_or_else(|| {
            state
                .rules()
                .place(exit, found.address, state.routes(), &carriable)
        });
        match learned.admit(placement, found.address) {
            Admission::New => {
                if !decision.new.contains(&(found.address, placement)) {
                    decision.new.push((found.address, placement));
                }
            }
            Admission::Known => {}
            // Never let a tunnel-ruled address fall back to direct.
            Admission::Full if placement != Placement::Direct => decision.fail = true,
            // A direct-ruled address that cannot be learned stays tunneled.
            Admission::Full => {}
        }
        if matches!(placement, Placement::Held | Placement::Blocked) {
            decision.withheld.insert(found.record);
        }
    }
    decision
}

/// Places a ruled answer's addresses, then returns what may be relayed.
async fn place(context: &Context, query: &Query, reply: &[u8], exit: DomainExit) -> Vec<u8> {
    let servfail = || reply_with(query, reply, RCODE_SERVFAIL);
    let Ok(answer) = inspect_answer(query, reply) else {
        return servfail();
    };
    let state = &context.state;
    // A resolver that still caches this name's CNAME asks for the target by
    // name next time. A tunnel-ruled target that cannot be remembered would
    // then go direct, so fail instead.
    if !state.remember(exit, &answer.aliases) && exit == DomainExit::Tunnel {
        return servfail();
    }
    let mut learned = state.lock().await;
    let decision = decide(state, &learned, exit, &answer.addresses, &context.upstream);
    if decision.fail {
        return servfail();
    }
    // Learned is the intended state: record before installing, so a partial
    // failure shows up in verification instead of being hidden.
    for (address, placement) in &decision.new {
        learned.record(*placement, *address);
    }
    for _ in &decision.withheld {
        learned.note_refused();
    }
    let installed = if decision.new.is_empty() {
        Ok(())
    } else {
        install(context, &decision.new).await
    };
    state.publish(&learned);
    drop(learned);
    if installed.is_err() {
        return servfail();
    }
    if decision.withheld.is_empty() {
        return reply.to_vec();
    }
    without_records(query, reply, &answer, &decision.withheld).unwrap_or_else(|_| servfail())
}

async fn install(context: &Context, new: &[(IpAddr, Placement)]) -> Result<(), EngineError> {
    let pick = |wanted: &[Placement]| {
        new.iter()
            .filter(|(_, placement)| wanted.contains(placement))
            .map(|(address, _)| *address)
            .collect::<Vec<_>>()
    };
    // Guard first: a tunnel-ruled address is protected before it is routed,
    // and a direct one is allowed before its route leaves the tunnel.
    let (_sender, never) = watch::channel(false);
    Firewall::new(never.clone())
        .add_elements(
            context.guard,
            &context.policy,
            &DomainElements {
                tunnel: pick(&[Placement::Tunnel, Placement::Held]),
                direct: pick(&[Placement::Direct]),
            },
        )
        .await?;
    LinuxRoutes::new(context.handle.clone(), never)
        .add_learned(
            context.index,
            context.table,
            &LearnedRoutes {
                tunnel: pick(&[Placement::Tunnel]),
                direct: pick(&[Placement::Direct]),
            },
            false,
        )
        .await
}

/// Sends the query to each profile server in turn through the tunnel.
async fn relay(context: &Context, message: &[u8], tcp: bool) -> Option<Vec<u8>> {
    for server in &context.upstream {
        let target = SocketAddr::new(*server, PORT);
        let result = tokio::time::timeout(UPSTREAM_TIMEOUT, async {
            if tcp {
                relay_tcp(context, target, message).await
            } else {
                relay_udp(context, target, message).await
            }
        })
        .await;
        if let Ok(Ok(reply)) = result {
            return Some(reply);
        }
    }
    None
}

async fn relay_udp(context: &Context, target: SocketAddr, message: &[u8]) -> io::Result<Vec<u8>> {
    let socket = UdpSocket::bind(SocketAddr::new(unspecified(target.ip()), 0)).await?;
    bind_to_index(socket.as_raw_fd(), context.index)?;
    socket.connect(target).await?;
    socket.send(message).await?;
    let mut buffer = vec![0u8; MAX_UDP];
    let length = socket.recv(&mut buffer).await?;
    buffer.truncate(length);
    Ok(buffer)
}

async fn relay_tcp(context: &Context, target: SocketAddr, message: &[u8]) -> io::Result<Vec<u8>> {
    let socket = if target.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    bind_to_index(socket.as_raw_fd(), context.index)?;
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

pub(super) fn unspecified(address: IpAddr) -> IpAddr {
    if address.is_ipv4() {
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    }
}

/// Upstream sockets leave through the tunnel even if routes change.
pub(super) fn bind_to_index(fd: i32, index: u32) -> io::Result<()> {
    let value = index as libc::c_int;
    // SAFETY: a valid descriptor and a live c_int of the given size.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTOIFINDEX,
            (&value as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn loopback_index() -> io::Result<u32> {
    // SAFETY: a NUL-terminated static name.
    let index = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    if index == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(index)
    }
}

fn enable_packet_info(socket: &UdpSocket, listen: IpAddr) -> io::Result<()> {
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
async fn receive(
    socket: &UdpSocket,
    buffer: &mut [u8],
    listen: IpAddr,
) -> io::Result<(usize, SocketAddr, Option<u32>)> {
    socket
        .async_io(tokio::io::Interest::READABLE, || {
            receive_now(socket.as_raw_fd(), buffer, listen)
        })
        .await
}

fn receive_now(
    fd: i32,
    buffer: &mut [u8],
    listen: IpAddr,
) -> io::Result<(usize, SocketAddr, Option<u32>)> {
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
        header.msg_controllen = control.len();
        let length = libc::recvmsg(fd, &mut header, libc::MSG_DONTWAIT);
        if length < 0 {
            return Err(io::Error::last_os_error());
        }
        if header.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut arrived = None;
        let mut message = libc::CMSG_FIRSTHDR(&header);
        while !message.is_null() {
            let item = &*message;
            if item.cmsg_level == libc::IPPROTO_IP && item.cmsg_type == libc::IP_PKTINFO {
                let info: libc::in_pktinfo =
                    std::ptr::read_unaligned(libc::CMSG_DATA(message).cast());
                arrived = Some(info.ipi_ifindex as u32);
            } else if item.cmsg_level == libc::IPPROTO_IPV6 && item.cmsg_type == libc::IPV6_PKTINFO
            {
                let info: libc::in6_pktinfo =
                    std::ptr::read_unaligned(libc::CMSG_DATA(message).cast());
                arrived = Some(info.ipi6_ifindex);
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

/// Clears the system resolver's cache and looks up each exact ruled name, so
/// answers cached before the session are replaced by ruled ones.
pub(super) fn prime(state: Arc<DomainState>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(resolver) = super::dns::Resolved::connect().await else {
            return;
        };
        if resolver.flush_caches().await.is_err() {
            return;
        }
        for name in state.rules().exact_names() {
            let _ =
                tokio::time::timeout(Duration::from_secs(3), resolver.resolve_hostname(name)).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::domain::{Carriable, DomainRules, Learned, MAX_LEARNED};
    use mastervpn_core::policy::RoutePlan;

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
        let decision = decide(&state, &learned, DomainExit::Tunnel, &answer, &upstream);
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
        let decision = decide(&state, &learned, DomainExit::Direct, &answer, &[]);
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
        // Known addresses keep their first placement, even for a tunnel rule.
        let again = decide(&state, &learned, DomainExit::Tunnel, &answer, &[]);
        assert!(again.new.is_empty() && again.withheld.is_empty() && !again.fail);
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
            learned.record(Placement::Tunnel, IpAddr::V4((0x0b00_0000 + index).into()));
        }
        let answer = found(&[("203.0.113.5", 0)]);
        assert!(decide(&state, &learned, DomainExit::Tunnel, &answer, &[]).fail);
        // Direct-ruled addresses outside the tunnel are already direct.
        let direct = decide(&state, &learned, DomainExit::Direct, &answer, &[]);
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
        assert_eq!(state.exit_for("api.video.test"), Some(DomainExit::Direct));
        assert_eq!(state.exit_for(&target), None);
        // The resolver later asks for the target itself, not `api.video.test`.
        assert!(state.remember(DomainExit::Direct, std::slice::from_ref(&target)));
        assert_eq!(state.exit_for(&target), Some(DomainExit::Direct));
        // A pattern still decides its own names.
        assert!(state.remember(DomainExit::Direct, &["www.intranet.test".to_string()]));
        assert_eq!(
            state.exit_for("www.intranet.test"),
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
            DomainExit::Tunnel,
            &answer,
            &[],
        );
        assert_eq!(
            decision.new,
            [("203.0.113.5".parse().unwrap(), Placement::Held)]
        );
        state.set_carriable(Carriable::new(&["10.8.0.2/32".parse().unwrap()], None));
        let decision = decide(
            &state,
            &Learned::default(),
            DomainExit::Tunnel,
            &answer,
            &[],
        );
        assert_eq!(
            decision.new,
            [("203.0.113.5".parse().unwrap(), Placement::Tunnel)]
        );
    }
}

//! Routes and policy rules from rtnetlink, DNS from systemd-resolved over the
//! system bus. Dumps need no privilege.
use super::{interface_text, network_text, owner, resolver, vpns::listed, without_repeats};
use crate::system_bus::{self, network_manager};
use gio::{glib::Variant, prelude::*};
use mastervpn_core::{
    model::{
        HostMark, HostNetwork, HostOwner, HostResolver, HostRoute, HostRouteKind, HostRouteOrigin,
        HostRule, HostRuleAction, HostVpn,
    },
    other_vpn::{self, Conflict, Link, LinkRoute, PolicyRule, RuleSet},
};
use rtnetlink::{
    packet_core::{
        NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload, Nla,
    },
    packet_route::{
        AddressFamily, RouteNetlinkMessage,
        link::{InfoKind, LinkAttribute, LinkInfo, LinkLayerType, LinkMessage},
        route::{
            RouteAddress, RouteAttribute, RouteFlags, RouteMessage, RouteNextHopFlags, RouteType,
            RouteVia,
        },
        rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage},
    },
    sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE},
};
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

/// Messages read from one dump; a full Internet table is cut here.
const MAX_MESSAGES: usize = 20_000;
/// The kernel fills at most 32 KiB per datagram.
const DATAGRAM: usize = 64 * 1024;
const HEADER: usize = 16;
/// How often a dump that changed while it was read is started again.
const ATTEMPTS: u32 = 3;
/// Spent at most on asking systemd-resolved about single links.
const LINKS_TIME: Duration = Duration::from_secs(1);

pub(super) fn read() -> Option<HostNetwork> {
    let socket = open()?;
    let mut interfaces = Interfaces::default();
    let mut host = HostNetwork::default();
    let mut answered = false;
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        let Some((routes, whole)) = family_routes(&socket, family, &mut interfaces) else {
            host.incomplete = true;
            continue;
        };
        answered = true;
        host.incomplete |= !whole;
        host.routes.extend(routes);
        let mut request = RuleMessage::default();
        request.header.family = family;
        // Without its rules a table's routes cannot be told apart from
        // unused ones, so nothing is better than a wrong answer.
        let (messages, whole) = dump(&socket, RouteNetlinkMessage::GetRule(request))?;
        host.incomplete |= !whole;
        // SAFETY: getuid has no preconditions and cannot fail.
        let user = unsafe { libc::getuid() };
        for message in &messages {
            if let RouteNetlinkMessage::NewRule(message) = message {
                host.rules.push(rule(message, user));
            }
        }
    }
    if !answered {
        return None;
    }
    host.routes = without_repeats(host.routes);
    let mut lan = Vec::new();
    if let Some((messages, whole)) = dump(
        &socket,
        RouteNetlinkMessage::GetLink(LinkMessage::default()),
    ) {
        let links: Vec<_> = messages.iter().filter_map(link).collect();
        let (vpns, all) = vpns(&links, &host.routes, &host.rules);
        host.vpns = vpns;
        host.incomplete |= !whole || !all;
        lan = messages.iter().filter_map(lan_name).collect();
    } else {
        host.incomplete = true;
    }
    let bus = system_bus::connect();
    if let Some(bus) = &bus {
        name_managed_routes(&mut host.routes, |interface| managed(bus, interface));
    }
    if let Some((resolvers, whole)) = bus.and_then(|bus| resolved(&bus, &mut interfaces)) {
        host.conflict = answers_all(&resolvers, &lan).map(Into::into);
        host.resolvers = resolvers;
        host.incomplete |= !whole;
    } else if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        host.resolvers = resolv_conf(&text).unwrap_or_default();
    }
    Some(host)
}

fn family_routes(
    socket: &Socket,
    family: AddressFamily,
    interfaces: &mut Interfaces,
) -> Option<(Vec<HostRoute>, bool)> {
    let mut request = RouteMessage::default();
    request.header.address_family = family;
    let (messages, whole) = dump(socket, RouteNetlinkMessage::GetRoute(request))?;
    let found = messages
        .iter()
        .filter_map(|message| match message {
            RouteNetlinkMessage::NewRoute(message) => Some(message),
            _ => None,
        })
        .flat_map(|message| routes(message, &mut |index| interfaces.name(index)))
        .collect();
    Some((found, whole))
}

/// Every route of both families; `None` unless all of them could be read.
pub(crate) fn all_routes() -> Option<Vec<HostRoute>> {
    let socket = open()?;
    let mut interfaces = Interfaces::default();
    let mut found = Vec::new();
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        let (routes, whole) = family_routes(&socket, family, &mut interfaces)?;
        if !whole {
            return None;
        }
        found.extend(routes);
    }
    Some(found)
}

/// As the controller's `link_view` (crates/service/src/wireguard/routing.rs).
fn link(message: &RouteNetlinkMessage) -> Option<Link> {
    let RouteNetlinkMessage::NewLink(message) = message else {
        return None;
    };
    // A TUN device carries bare packets; a TAP one has Ethernet's type.
    let bare = message.header.link_layer_type == LinkLayerType::None;
    let mut found = Link {
        index: message.header.index,
        name: String::new(),
        tunnel: false,
    };
    for attribute in &message.attributes {
        match attribute {
            LinkAttribute::IfName(name) => found.name = name.clone(),
            LinkAttribute::LinkInfo(info) => {
                found.tunnel = info.iter().any(|value| match value {
                    LinkInfo::Kind(InfoKind::Wireguard) => true,
                    LinkInfo::Kind(InfoKind::Tun) => bare,
                    _ => false,
                });
            }
            _ => {}
        }
    }
    Some(found)
}

/// The interface's name if it leads to a local network. As the controller's
/// `is_lan` (crates/service/src/wireguard/routing.rs).
fn lan_name(message: &RouteNetlinkMessage) -> Option<String> {
    let RouteNetlinkMessage::NewLink(message) = message else {
        return None;
    };
    let ethernet = message.header.link_layer_type == LinkLayerType::Ether;
    let (mut name, mut kind) = (None, None);
    for attribute in &message.attributes {
        match attribute {
            LinkAttribute::IfName(value) => name = interface_text(value),
            LinkAttribute::LinkInfo(info) => {
                kind = info.iter().find_map(|value| match value {
                    LinkInfo::Kind(kind) => Some(kind.to_string()),
                    _ => None,
                });
            }
            _ => {}
        }
    }
    name.filter(|_| other_vpn::lan_link(ethernet, kind.as_deref()))
}

/// Other software whose DNS server answers every name, as the controller's
/// `check_context` (crates/service/src/wireguard/dns.rs) refuses it.
fn answers_all(resolvers: &[HostResolver], lan: &[String]) -> Option<Conflict> {
    resolvers
        .iter()
        .filter(|resolver| {
            resolver.owner != HostOwner::MasterVpn
                && resolver.domains.iter().any(|domain| domain.name == ".")
        })
        .filter_map(|resolver| resolver.interface.as_ref())
        .find(|interface| !lan.contains(interface))
        .map(|interface| other_vpn::answers_all(interface))
}

/// The other VPNs, and whether that is all of them with all their networks.
fn vpns(links: &[Link], routes: &[HostRoute], rules: &[HostRule]) -> (Vec<HostVpn>, bool) {
    let routes: Vec<_> = routes
        .iter()
        .filter(|route| route.kind == HostRouteKind::Unicast)
        .filter_map(|route| {
            let interface = route.interface.as_ref()?;
            Some(LinkRoute {
                table: route.table,
                index: links.iter().find(|link| link.name == *interface)?.index,
                destination: route.destination.parse().ok()?,
            })
        })
        .collect();
    let rules: Vec<_> = rules
        .iter()
        .filter(|rule| {
            !rule.ipv6
                && !rule.inverted
                && !rule.limited
                && rule.destination.is_none()
                && rule.suppress_prefix_length.is_none()
        })
        .filter_map(|rule| {
            Some(PolicyRule {
                priority: rule.priority,
                mark: rule.mark.map(|mark| (mark.value, mark.mask)),
                action: match rule.action {
                    HostRuleAction::Lookup => other_vpn::RuleAction::Lookup(rule.table?),
                    HostRuleAction::Unreachable => other_vpn::RuleAction::Unreachable,
                    _ => return None,
                },
            })
        })
        .collect();
    let tailscale = other_vpn::holds_all(&rules, RuleSet::Tailscale);
    let found = other_vpn::detect(links, &routes, tailscale);
    listed(found)
}

#[derive(Default)]
struct Interfaces(HashMap<u32, Option<String>>);

impl Interfaces {
    fn name(&mut self, index: u32) -> Option<String> {
        self.0
            .entry(index)
            .or_insert_with(|| {
                let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
                // SAFETY: the buffer holds IF_NAMESIZE bytes, as
                // if_indextoname requires; on success it is NUL-terminated.
                let name = unsafe {
                    if libc::if_indextoname(index, name.as_mut_ptr()).is_null() {
                        return None;
                    }
                    std::ffi::CStr::from_ptr(name.as_ptr()).to_string_lossy()
                };
                interface_text(&name)
            })
            .clone()
    }
}

fn open() -> Option<Socket> {
    let socket = Socket::new(NETLINK_ROUTE).ok()?;
    let limit = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    // SAFETY: a live descriptor and a timeval of the given length.
    let limited = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const limit).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    (limited == 0).then_some(())?;
    socket.connect(&SocketAddr::new(0, 0)).ok()?;
    Some(socket)
}

/// What a dump holds, and whether that is all of it. `None` when the kernel
/// does not answer.
fn dump(socket: &Socket, request: RouteNetlinkMessage) -> Option<(Vec<RouteNetlinkMessage>, bool)> {
    let mut last = None;
    for _ in 0..ATTEMPTS {
        let read = dump_once(socket, request.clone())?;
        if read.1 {
            return Some(read);
        }
        last = Some(read);
    }
    last
}

fn dump_once(
    socket: &Socket,
    request: RouteNetlinkMessage,
) -> Option<(Vec<RouteNetlinkMessage>, bool)> {
    let mut request = NetlinkMessage::from(request);
    request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    socket.send(&bytes, 0).ok()?;
    let mut dump = Dump::default();
    let mut datagram = Vec::with_capacity(DATAGRAM);
    // Read to the end even past the limit, so the next dump starts clean.
    while !dump.done {
        datagram.clear();
        socket.recv(&mut datagram, 0).ok()?;
        if datagram.is_empty() {
            return None;
        }
        dump.take(&datagram);
    }
    (!dump.failed).then_some((dump.messages, dump.whole))
}

struct Dump {
    messages: Vec<RouteNetlinkMessage>,
    whole: bool,
    done: bool,
    failed: bool,
}

impl Default for Dump {
    fn default() -> Self {
        Self {
            messages: Vec::new(),
            whole: true,
            done: false,
            failed: false,
        }
    }
}

impl Dump {
    /// Takes the messages of one datagram. One that does not parse is left
    /// out; a damaged length ends the dump.
    fn take(&mut self, mut datagram: &[u8]) {
        while !self.done && !datagram.is_empty() {
            let length = datagram
                .get(..4)
                .and_then(|bytes| bytes.try_into().ok())
                .map(|bytes| u32::from_ne_bytes(bytes) as usize)
                .filter(|length| (HEADER..=datagram.len()).contains(length));
            let Some(length) = length else {
                self.whole = false;
                self.done = true;
                return;
            };
            match NetlinkMessage::<RouteNetlinkMessage>::deserialize(&datagram[..length]) {
                Ok(message) => {
                    self.whole &= message.header.flags & NLM_F_DUMP_INTR == 0;
                    match message.payload {
                        NetlinkPayload::InnerMessage(_) if self.messages.len() == MAX_MESSAGES => {
                            self.whole = false;
                        }
                        NetlinkPayload::InnerMessage(message) => self.messages.push(message),
                        NetlinkPayload::Done(_) => self.done = true,
                        NetlinkPayload::Error(_) => {
                            self.done = true;
                            self.failed = true;
                        }
                        _ => {}
                    }
                }
                Err(_) => self.whole = false,
            }
            datagram = datagram
                .get(length.next_multiple_of(4)..)
                .unwrap_or_default();
        }
    }
}

/// One entry per next hop; none for broadcast and multicast delivery, cached
/// entries, routes that need a source address, and dead links.
fn routes(
    message: &RouteMessage,
    interface: &mut dyn FnMut(u32) -> Option<String>,
) -> Vec<HostRoute> {
    let header = &message.header;
    let kind = match header.kind {
        RouteType::Unicast => HostRouteKind::Unicast,
        RouteType::Local => HostRouteKind::Local,
        RouteType::BlackHole => HostRouteKind::Blackhole,
        RouteType::Unreachable => HostRouteKind::Unreachable,
        RouteType::Prohibit => HostRouteKind::Prohibit,
        RouteType::Throw => HostRouteKind::Throw,
        _ => return Vec::new(),
    };
    let unused = RouteFlags::Dead | RouteFlags::Cloned;
    let unspecified = match header.address_family {
        AddressFamily::Inet => IpAddr::from(Ipv4Addr::UNSPECIFIED),
        AddressFamily::Inet6 => IpAddr::from(Ipv6Addr::UNSPECIFIED),
        _ => return Vec::new(),
    };
    if header.flags.intersects(unused) || header.source_prefix_length != 0 {
        return Vec::new();
    }
    let (mut destination, mut table, mut metric) = (unspecified, u32::from(header.table), 0);
    let mut hops = Vec::new();
    for attribute in &message.attributes {
        match attribute {
            RouteAttribute::Destination(RouteAddress::Inet(address)) => {
                destination = (*address).into()
            }
            RouteAttribute::Destination(RouteAddress::Inet6(address)) => {
                destination = (*address).into()
            }
            RouteAttribute::Table(value) => table = *value,
            RouteAttribute::Priority(value) => metric = *value,
            RouteAttribute::MultiPath(several) => hops.extend(
                several
                    .iter()
                    .filter(|hop| !hop.flags.contains(RouteNextHopFlags::Dead))
                    .map(|hop| (gateway(&hop.attributes), Some(hop.interface_index))),
            ),
            _ => {}
        }
    }
    let bits = if destination.is_ipv4() { 32 } else { 128 };
    let addressed = header.destination_prefix_length == 0 || destination != unspecified;
    // The kernel's own entry for "no IPv6 default route".
    let placeholder = kind == HostRouteKind::Unreachable
        && header.destination_prefix_length == 0
        && metric == u32::MAX;
    if header.destination_prefix_length > bits || !addressed || placeholder {
        return Vec::new();
    }
    if hops.is_empty() {
        let output = message
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                RouteAttribute::Oif(index) => Some(*index),
                _ => None,
            });
        hops.push((gateway(&message.attributes), output));
    }
    let protocol = u8::from(header.protocol);
    hops.into_iter()
        .map(|(gateway, index)| {
            let interface = index.and_then(&mut *interface);
            HostRoute {
                destination: network_text(destination, header.destination_prefix_length),
                kind,
                gateway: gateway.map(|gateway| gateway.to_string()),
                owner: owner::linux::route(interface.as_deref(), table, protocol),
                interface,
                table,
                metric,
                origin: owner::linux::origin(protocol),
            }
        })
        .collect()
}

fn gateway(attributes: &[RouteAttribute]) -> Option<IpAddr> {
    attributes.iter().find_map(|attribute| match attribute {
        RouteAttribute::Gateway(RouteAddress::Inet(address))
        | RouteAttribute::Via(RouteVia::Inet(address)) => Some((*address).into()),
        RouteAttribute::Gateway(RouteAddress::Inet6(address))
        | RouteAttribute::Via(RouteVia::Inet6(address)) => Some((*address).into()),
        _ => None,
    })
}

/// `user`: whose traffic the window is about, for rules that name users.
fn rule(message: &RuleMessage, user: u32) -> HostRule {
    // fib_rules.h; netlink-packet-route has no names for these conditions.
    const FRA_DSCP: u16 = 25;
    const FRA_FLOWLABEL: u16 = 26;
    let header = &message.header;
    let (mut table, mut priority, mut goto, mut protocol) = (u32::from(header.table), 0, None, 0);
    let (mut mark, mut mask) = (None, None);
    let mut destination = None;
    let mut suppress_prefix_length = None;
    let mut limited = header.src_len != 0 || header.tos != 0;
    for attribute in &message.attributes {
        match attribute {
            RuleAttribute::Table(value) => table = *value,
            RuleAttribute::Priority(value) => priority = *value,
            RuleAttribute::Goto(value) => goto = Some(*value),
            RuleAttribute::Protocol(value) => protocol = u8::from(*value),
            RuleAttribute::FwMark(value) => mark = Some(*value),
            RuleAttribute::FwMask(value) => mask = Some(*value),
            RuleAttribute::Destination(address) => {
                destination = Some(network_text(*address, header.dst_len))
            }
            // -1 stands for "not set".
            RuleAttribute::SuppressPrefixLen(value) => {
                suppress_prefix_length = Some(*value).filter(|value| *value != u32::MAX)
            }
            // An application's own traffic counts as arriving on loopback.
            RuleAttribute::Iifname(name) => limited |= name != "lo",
            RuleAttribute::UidRange(range) => limited |= !(range.start..=range.end).contains(&user),
            RuleAttribute::L3MDev(value) => limited |= *value,
            RuleAttribute::Oifname(_)
            | RuleAttribute::TunId(_)
            | RuleAttribute::IpProtocol(_)
            | RuleAttribute::SourcePortRange(_)
            | RuleAttribute::DestinationPortRange(_) => limited = true,
            RuleAttribute::Other(other) => {
                limited |= (FRA_DSCP..=FRA_FLOWLABEL).contains(&other.kind())
            }
            _ => {}
        }
    }
    let action = match header.action {
        RuleAction::ToTable => HostRuleAction::Lookup,
        RuleAction::Goto => HostRuleAction::Goto,
        RuleAction::Blackhole => HostRuleAction::Blackhole,
        RuleAction::Unreachable => HostRuleAction::Unreachable,
        RuleAction::Prohibit => HostRuleAction::Prohibit,
        _ => HostRuleAction::Nop,
    };
    let table = (action == HostRuleAction::Lookup).then_some(table);
    let mark = (mark.is_some() || mask.is_some()).then(|| HostMark {
        value: mark.unwrap_or(0),
        mask: mask.unwrap_or(u32::MAX),
    });
    HostRule {
        priority,
        ipv6: header.family == AddressFamily::Inet6,
        action,
        table,
        goto,
        inverted: header.flags.contains(RuleFlags::Invert),
        mark,
        destination,
        limited,
        suppress_prefix_length,
        owner: owner::linux::rule(table, mark, protocol),
    }
}

/// NetworkManager installs its manual routes with the protocol `static`,
/// like other software, so only the interface's connection tells them apart.
fn name_managed_routes(routes: &mut [HostRoute], managed: impl Fn(&str) -> bool) {
    let mut asked = BTreeMap::new();
    for route in routes {
        let Some(interface) = &route.interface else {
            continue;
        };
        if route.origin == HostRouteOrigin::Static
            && route.owner == HostOwner::Static
            && *asked
                .entry(interface.clone())
                .or_insert_with(|| managed(interface))
        {
            route.owner = HostOwner::NetworkManager;
        }
    }
}

/// Whether the interface's connection is NetworkManager's own, not one it
/// only observes.
fn managed(bus: &gio::DBusConnection, interface: &str) -> bool {
    const EXTERNAL: u32 = 0x80; // NM_ACTIVATION_STATE_FLAG_EXTERNAL
    network_manager::active_connection(bus, interface)
        .and_then(|active| network_manager::connection_property(bus, &active, "StateFlags"))
        .and_then(|flags| flags.get::<u32>())
        .is_some_and(|flags| flags & EXTERNAL == 0)
}

/// The resolvers, and whether that is all of them. `None` when
/// systemd-resolved is not running.
fn resolved(
    bus: &gio::DBusConnection,
    interfaces: &mut Interfaces,
) -> Option<(Vec<HostResolver>, bool)> {
    const SERVICE: &str = "org.freedesktop.resolve1";
    const MANAGER: &str = "org.freedesktop.resolve1.Manager";
    const PATH: &str = "/org/freedesktop/resolve1";
    let read = |name| system_bus::property(bus, SERVICE, PATH, MANAGER, name);
    let (servers, domains) = (read("DNS")?, read("Domains")?);
    let fallback = read("FallbackDNS");
    let started = Instant::now();
    let mut late = false;
    // Newest first: a session's link is younger than most.
    let own = link_indexes()
        .into_iter()
        .rev()
        .take_while(|_| {
            late = started.elapsed() > LINKS_TIME;
            !late
        })
        .filter_map(|link| {
            let arguments = (link,).to_variant();
            let path = system_bus::call(bus, SERVICE, PATH, MANAGER, "GetLink", &arguments)?;
            let interface = "org.freedesktop.resolve1.Link";
            let path = path.child_value(0);
            let own = system_bus::property(bus, SERVICE, path.str()?, interface, "DNS")?;
            Some((link, own))
        });
    let found = links(&servers, fallback.as_ref(), &domains, own, &mut |index| {
        interfaces.name(index)
    });
    Some((found, !late))
}

fn link_indexes() -> Vec<i32> {
    let mut indexes = Vec::new();
    // SAFETY: the list if_nameindex returns ends with an entry of index 0
    // and is freed once, after its last use.
    unsafe {
        let list = libc::if_nameindex();
        if list.is_null() {
            return indexes;
        }
        let mut entry = list;
        while (*entry).if_index != 0 {
            indexes.extend(i32::try_from((*entry).if_index));
            entry = entry.add(1);
        }
        libc::if_freenameindex(list);
    }
    indexes
}

fn address(bytes: &[u8]) -> Option<IpAddr> {
    <[u8; 4]>::try_from(bytes)
        .map(IpAddr::from)
        .or_else(|_| <[u8; 16]>::try_from(bytes).map(IpAddr::from))
        .ok()
}

/// The manager's `DNS` and `FallbackDNS`, a(iiay), and `Domains`, a(isb), by
/// link; link 0 is the whole computer.
///
/// The manager lists every server with a loopback address under `lo`,
/// whether a link or the whole computer uses it. `own`, each link's `DNS`,
/// a(iay), tells; it is read only as far as such servers need it.
fn links(
    servers: &Variant,
    fallback: Option<&Variant>,
    domains: &Variant,
    own: impl Iterator<Item = (i32, Variant)>,
    interface: &mut dyn FnMut(u32) -> Option<String>,
) -> Vec<HostResolver> {
    type Link = (Vec<IpAddr>, Vec<(String, bool)>);
    let listed = |servers: &Variant| -> Vec<(i32, IpAddr)> {
        servers
            .get::<Vec<(i32, i32, Vec<u8>)>>()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(link, _, bytes)| Some((link, address(&bytes)?)))
            .collect()
    };
    let (mut loopback, linked): (Vec<_>, Vec<_>) = listed(servers)
        .into_iter()
        .partition(|(_, server)| server.is_loopback());
    let mut links: BTreeMap<i32, Link> = BTreeMap::new();
    for (link, server) in linked {
        links.entry(link).or_default().0.push(server);
    }
    let mut own = own;
    while !loopback.is_empty() {
        let Some((link, own)) = own.next() else {
            break;
        };
        let own: Vec<_> = own
            .get::<Vec<(i32, Vec<u8>)>>()
            .unwrap_or_default()
            .iter()
            .filter_map(|(_, bytes)| address(bytes))
            .collect();
        let before = loopback.len();
        for server in &own {
            if let Some(at) = loopback.iter().position(|(_, other)| other == server) {
                loopback.swap_remove(at);
            }
        }
        if loopback.len() < before {
            links.entry(link).or_default().0 = own;
        }
    }
    let global = loopback.into_iter().map(|(_, server)| server);
    links.entry(0).or_default().0.extend(global);
    // Used only while no other server is known.
    if links.values().all(|(servers, _)| servers.is_empty()) {
        let fallback = fallback.map(listed).unwrap_or_default();
        links.entry(0).or_default().0 = fallback.into_iter().map(|(_, server)| server).collect();
    }
    for (link, name, route_only) in domains
        .get::<Vec<(i32, String, bool)>>()
        .unwrap_or_default()
    {
        links.entry(link).or_default().1.push((name, route_only));
    }
    links
        .into_iter()
        .filter_map(|(link, (servers, domains))| {
            let name = match u32::try_from(link).ok()? {
                0 => None,
                // The link went away since.
                index => Some(interface(index)?),
            };
            let owner = name.as_deref().and_then(owner::linux::interface);
            resolver(name, servers, domains, owner.unwrap_or(HostOwner::Unknown))
        })
        .collect()
}

/// A host without systemd-resolved has one set of servers for everything.
fn resolv_conf(text: &str) -> Option<Vec<HostResolver>> {
    let mut servers = Vec::new();
    let mut domains = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        match words.next() {
            Some("nameserver") => servers.extend(words.next().and_then(|address| {
                let (address, _scope) = address.split_once('%').unwrap_or((address, ""));
                address.parse::<IpAddr>().ok()
            })),
            // The last of these lines counts.
            Some("search" | "domain") => {
                domains = words.map(|name| (name.to_owned(), false)).collect()
            }
            _ => {}
        }
    }
    resolver(None, servers, domains, HostOwner::Unknown).map(|found| vec![found])
}

#[cfg(test)]
#[path = "linux/tests.rs"]
mod tests;

//! Addresses and routes through `ifconfig` and `route`, DNS through the
//! dynamic store. UNVERIFIED on a real Mac: see the module root.
use super::{
    commands::{self, IFCONFIG, NETSTAT, ROUTE, is_link, run},
    dynamic_store::{self, Value},
    guard,
    laid_routes::{LaidRoutes, still_laid},
};
use crate::names::{
    host_routes::{Listed, Step, already_gone, listed, plan},
    state::DomainState,
};
use crate::other_vpns::Tunnel;
use crate::routes_macos::{Expected, follow_addresses, foreign_routes, has_foreign_address};
use ipnet::IpNet;
use mastervpn_core::{
    connection::model::FailureCode,
    other_vpn::macos::{self, Uplinks, is_tunnel},
};
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString},
    io,
    net::{IpAddr, Ipv4Addr, UdpSocket},
    os::fd::AsRawFd,
    path::Path,
};

/// The service ID under which DNS is published. A fixed name means a restart
/// or "restore networking" removes exactly our entry and no one else's.
pub(super) const DNS_SERVICE: &str = "com.mastervpn.tunnel";

/// Our entry's place among those for the same domain: the lowest is asked
/// first, and other programs' entries come at 100000 or later.
const MATCH_ORDER: i64 = 1;

/// Names the session's links in our entry, for the desktop: macOS ignores the
/// key, and a utun does not tell whose it is.
const LINKS_KEY: &str = "MasterVPNInterfaces";

/// Only a utun, or an L2TP service's ppp link, is ever configured or routed.
fn require_link(interface: &str) -> io::Result<()> {
    if is_link(interface) {
        Ok(())
    } else {
        Err(io::Error::other("not a tunnel interface"))
    }
}

async fn check(program: &'static str, args: &[&str]) -> io::Result<()> {
    let output = run(program, args).await?;
    if output.success {
        Ok(())
    } else {
        Err(commands::failed(program, &output))
    }
}

/// `route` exits 0 even when the kernel refuses a change ("File exists",
/// "not in table"); the refusal is printed on stderr, success on stdout.
async fn check_route(args: &[&str]) -> io::Result<()> {
    let output = run(ROUTE, args).await?;
    if output.success && output.stderr.trim().is_empty() {
        Ok(())
    } else {
        Err(commands::failed(ROUTE, &output))
    }
}

pub(super) async fn configure_interface(
    interface: &str,
    addresses: &[IpNet],
    mtu: u16,
) -> io::Result<()> {
    require_link(interface)?;
    check(IFCONFIG, &[interface, "mtu", &mtu.to_string()]).await?;
    for address in addresses {
        let text = address.to_string();
        match address {
            // A point-to-point link needs a peer address; as with wg-quick, the
            // peer is the address itself.
            IpNet::V4(v4) => {
                check(
                    IFCONFIG,
                    &[interface, "inet", &text, &v4.addr().to_string(), "alias"],
                )
                .await?
            }
            IpNet::V6(_) => check(IFCONFIG, &[interface, "inet6", &text, "alias"]).await?,
        }
    }
    check(IFCONFIG, &[interface, "up"]).await
}

fn family_flag(network: &IpNet) -> &'static str {
    if network.addr().is_ipv4() {
        "-inet"
    } else {
        "-inet6"
    }
}

/// The kernel prefixes one destination is installed as. A default route
/// (`/0`) would collide with the existing one, so it is carried by its two
/// halves, which are more specific and win without touching it.
pub(super) fn kernel_routes(destination: IpNet) -> Vec<IpNet> {
    if destination.prefix_len() == 0 {
        destination
            .subnets(1)
            .map(|halves| halves.collect())
            .unwrap_or_else(|_| vec![destination])
    } else {
        vec![destination]
    }
}

pub(super) async fn add_route(interface: &str, destination: IpNet) -> io::Result<()> {
    require_link(interface)?;
    for route in kernel_routes(destination) {
        check_route(&[
            "-n",
            "add",
            family_flag(&route),
            "-net",
            &route.to_string(),
            "-interface",
            interface,
        ])
        .await?;
    }
    Ok(())
}

/// What is to be done so that `host` leaves by `via`, given the host route
/// there is. It is the session's own if it leads one of the ways it was `laid`
/// to lead, or `in_tunnel` knows its interface.
pub(super) async fn plan_host_route(
    host: IpAddr,
    via: &DefaultRoute,
    laid: &[DefaultRoute],
    in_tunnel: impl Fn(&str) -> bool,
) -> io::Result<Step> {
    let output = run(
        ROUTE,
        &["-n", "get", host_flag(host), "-host", &host.to_string()],
    )
    .await?;
    let listed = listed(&output.stdout);
    let existing: Vec<DefaultRoute> = if listed == Listed::None {
        Vec::new()
    } else {
        parse_default(&output.stdout).into_iter().collect()
    };
    plan(via, &existing, |route| {
        listed == Listed::Redirect
            || still_laid(&output.stdout, laid)
            || in_tunnel(&route.interface)
    })
}

/// Carries out a plan for a host route.
pub(super) async fn place_host_route(
    host: IpAddr,
    via: &DefaultRoute,
    step: Step,
) -> io::Result<()> {
    let verb = match step {
        Step::Create => "add",
        Step::Replace => "change",
        Step::Present => return Ok(()),
    };
    let gateway = via
        .gateway
        .map(|gateway| gateway_argument(gateway, &via.interface));
    let target: &[&str] = match &gateway {
        Some(gateway) => &[gateway],
        None => &["-interface", &via.interface],
    };
    let host_text = host.to_string();
    let args = [&["-n", verb, host_flag(host), "-host", &host_text], target].concat();
    check_route(&args).await
}

/// Whether another program's route was there first, so none of ours was made.
pub(super) fn already_there(error: &io::Error) -> bool {
    error.to_string().contains("File exists")
}

fn host_flag(host: IpAddr) -> &'static str {
    if host.is_ipv4() { "-inet" } else { "-inet6" }
}

/// A host route into the tunnel, for a tunnel-ruled address the tunnel's
/// routes do not carry. `laid`: the ways a host route of the session's own there
/// may lead.
pub(super) async fn add_tunnel_host(
    interface: &str,
    host: IpAddr,
    laid: &[DefaultRoute],
) -> io::Result<()> {
    require_link(interface)?;
    let via = DefaultRoute {
        gateway: None,
        interface: interface.to_owned(),
    };
    let step = plan_host_route(host, &via, laid, |link| link == interface).await?;
    place_host_route(host, &via, step).await
}

/// Whether the endpoint needs a route around the tunnel. Loopback never uses
/// the default route, and its own host route must not be touched.
pub(super) fn needs_endpoint_route(endpoint: IpAddr) -> bool {
    !endpoint.is_loopback()
}

/// Keeps the tunnel's own packets off the tunnel: the endpoint is reached
/// through whatever carried the default route before we added ours. Recorded
/// before it exists, so a controller killed in between still removes it, and
/// only when it is ours: another program's that fits is used and left alone.
pub(super) async fn add_endpoint_route(
    directory: &Path,
    endpoint: IpAddr,
    via: &DefaultRoute,
) -> io::Result<()> {
    let mut laid = LaidRoutes::read(directory, ENDPOINT_ROUTES)?;
    let ways = laid.ways(endpoint);
    let step = plan_host_route(endpoint, via, &ways, |_| false).await?;
    if step == Step::Present {
        return Ok(());
    }
    laid.add(endpoint, via.clone());
    laid.write(directory, ENDPOINT_ROUTES)?;
    let placed = place_host_route(endpoint, via, step).await;
    if placed.is_ok() && !ways.is_empty() {
        laid.settle(endpoint, via.clone());
        laid.write(directory, ENDPOINT_ROUTES)?;
    }
    if placed.as_ref().is_err_and(already_there) {
        laid.forget(endpoint);
        laid.write(directory, ENDPOINT_ROUTES)?;
    }
    placed
}

/// A link-local IPv6 gateway is only meaningful on its interface, so `route`
/// needs it scoped (`fe80::1%en0`); `route get` prints it that way too.
fn gateway_argument(gateway: IpAddr, interface: &str) -> String {
    match gateway {
        IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80 => format!("{v6}%{interface}"),
        _ => gateway.to_string(),
    }
}

/// Deletes the route to `host` if it still leads one of the `ways` it was laid
/// to lead; another's in its place stays. What is already gone is success.
pub(super) async fn delete_laid_route(host: IpAddr, ways: &[DefaultRoute]) -> io::Result<()> {
    let host_text = host.to_string();
    let shown = run(ROUTE, &["-n", "get", host_flag(host), "-host", &host_text]).await?;
    if !still_laid(&shown.stdout, ways) {
        let refused = shown.stderr.trim();
        // Without a listing or the kernel's word that there is no route,
        // nothing is known.
        return if field(&shown.stdout, "interface").is_some() || already_gone(refused) {
            Ok(())
        } else {
            Err(commands::failed(ROUTE, &shown))
        };
    }
    let output = run(
        ROUTE,
        &["-n", "delete", host_flag(host), "-host", &host_text],
    )
    .await?;
    let refused = output.stderr.trim();
    if output.success && refused.is_empty() || already_gone(refused) || already_gone(&output.stdout)
    {
        Ok(())
    } else {
        Err(commands::failed(ROUTE, &output))
    }
}

/// Where endpoint host routes are recorded.
const ENDPOINT_ROUTES: &str = "endpoint-routes";

/// Removes every recorded endpoint route.
pub(super) async fn delete_recorded_endpoint_routes(directory: &Path) -> io::Result<()> {
    delete_recorded_routes(directory, ENDPOINT_ROUTES).await
}

/// Removes every route that `file` in `directory` records. One that could not
/// be removed stays recorded, for the next attempt.
pub(super) async fn delete_recorded_routes(directory: &Path, file: &str) -> io::Result<()> {
    let laid = LaidRoutes::read(directory, file)?;
    let mut left = laid.clone();
    let mut result = Ok(());
    for (host, ways) in laid.iter() {
        match delete_laid_route(host, ways).await {
            Ok(()) => _ = left.forget(host),
            Err(error) => result = Err(error),
        }
    }
    left.write(directory, file)?;
    result
}

/// The kernel's index for an interface name, for `IP_BOUND_IF`.
pub(super) fn interface_index(name: &str) -> io::Result<std::num::NonZeroU32> {
    let text = CString::new(name).map_err(|_| io::Error::other("bad interface name"))?;
    // SAFETY: NUL-terminated name; the call only reads it.
    let index = unsafe { libc::if_nametoindex(text.as_ptr()) };
    std::num::NonZeroU32::new(index).ok_or_else(io::Error::last_os_error)
}

/// `SIOCGIFGENERATIONID` of `bsd/sys/sockio_private.h`, since macOS 14:
/// `_IOWR('i', 217, struct ifreq)`.
const GENERATION: libc::c_ulong = 0xc000_0000
    | (size_of::<libc::ifreq>() as libc::c_ulong) << 16
    | (b'i' as libc::c_ulong) << 8
    | 217;

/// Every tunnel interface there is. The kernel gives a new one the name, and
/// often also the index, of one that is gone, but never its generation.
pub(super) fn tunnels() -> io::Result<Vec<Tunnel>> {
    // Any socket will do.
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let mut found = Vec::new();
    for (interface, index) in interfaces()? {
        if !is_tunnel(&interface) {
            continue;
        }
        let generation = match generation(&socket, &interface) {
            Ok(generation) => Some(generation),
            // It went meanwhile.
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => continue,
            Err(_) => None,
        };
        found.push(Tunnel {
            interface,
            index,
            generation,
        });
    }
    Ok(found)
}

fn interfaces() -> io::Result<Vec<(String, u32)>> {
    // SAFETY: no arguments; the list is checked, and freed below.
    let list = unsafe { libc::if_nameindex() };
    if list.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut found = Vec::new();
    let mut entry = list;
    // SAFETY: an entry with index 0 and no name ends the list, and every
    // other name is NUL-terminated.
    unsafe {
        while (*entry).if_index != 0 && !(*entry).if_name.is_null() {
            let name = CStr::from_ptr((*entry).if_name);
            found.push((name.to_string_lossy().into_owned(), (*entry).if_index));
            entry = entry.add(1);
        }
        libc::if_freenameindex(list);
    }
    Ok(found)
}

fn generation(socket: &UdpSocket, interface: &str) -> io::Result<u64> {
    // SAFETY: a zeroed plain C struct.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    if interface.len() >= request.ifr_name.len() {
        return Err(io::Error::other("bad interface name"));
    }
    for (slot, byte) in request.ifr_name.iter_mut().zip(interface.bytes()) {
        *slot = byte as libc::c_char;
    }
    // SAFETY: a live socket and the record this request reads and fills in.
    if unsafe { libc::ioctl(socket.as_raw_fd(), GENERATION, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel wrote a 64-bit count at the start of the union, which
    // is longer; it need not be aligned for one.
    Ok(unsafe { (&raw const request.ifr_ifru).cast::<u64>().read_unaligned() })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DefaultRoute {
    pub gateway: Option<IpAddr>,
    pub interface: String,
}

/// `key: value` lines of `route get`.
pub(super) fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name.trim() == key).then(|| value.trim())
    })
}

pub(super) fn parse_default(text: &str) -> Option<DefaultRoute> {
    let interface = field(text, "interface")?.to_owned();
    let gateway = field(text, "gateway").and_then(|g| g.split('%').next()?.parse().ok());
    Some(DefaultRoute { gateway, interface })
}

/// The route the system would use to reach the Internet, not counting ours.
pub(super) async fn default_route(ipv6: bool) -> io::Result<Option<DefaultRoute>> {
    let flag = if ipv6 { "-inet6" } else { "-inet" };
    let output = run(ROUTE, &["-n", "get", flag, "default"]).await?;
    Ok(output
        .success
        .then(|| parse_default(&output.stdout))
        .flatten())
}

/// [`default_route`], if a physical network or a line this Mac dials has it.
pub(super) async fn physical_default(ipv6: bool) -> io::Result<Option<DefaultRoute>> {
    Ok(default_route(ipv6)
        .await?
        .filter(|route| !carried_by_tunnel(&route.interface)))
}

pub(super) fn carried_by_tunnel(interface: &str) -> bool {
    is_tunnel(interface) && uplinks().is_tunnel(interface)
}

/// The PPPoE and modem lines. None when System Configuration cannot be read,
/// so that every `ppp` link counts as a tunnel.
pub(super) fn uplinks() -> Uplinks {
    let services = services().unwrap_or_else(|error| {
        crate::log_warn!("routing", "Network services could not be read: {error}");
        Vec::new()
    });
    Uplinks::of(&services)
}

fn services() -> io::Result<Vec<macos::Service>> {
    let text = |key: &str, field: &str| -> io::Result<Option<String>> {
        Ok(
            match dynamic_store::get(key)?
                .as_ref()
                .and_then(|entry| entry.get(field))
            {
                Some(Value::Text(text)) => Some(text.clone()),
                _ => None,
            },
        )
    };
    let mut found: BTreeMap<String, macos::Service> = BTreeMap::new();
    for key in dynamic_store::keys("State:/Network/Service/[^/]+/(IPv4|IPv6|PPP)")? {
        let Some(link) = text(&key, "InterfaceName")?.filter(|link| link.starts_with("ppp")) else {
            continue;
        };
        let id = key.split('/').nth(3).unwrap_or_default().to_owned();
        found.entry(id).or_default().links.push(link);
    }
    for (id, service) in &mut found {
        let interface = format!("Setup:/Network/Service/{id}/Interface");
        service.kind = text(&interface, "Type")?;
        service.subtype = text(&interface, "SubType")?;
    }
    Ok(found.into_values().collect())
}

/// The route the kernel uses for one host: the endpoint route, or whatever
/// carries the endpoint once that route is gone.
pub(super) async fn route_to(host: IpAddr) -> io::Result<Option<DefaultRoute>> {
    let output = run(
        ROUTE,
        &["-n", "get", host_flag(host), "-host", &host.to_string()],
    )
    .await?;
    Ok(output
        .success
        .then(|| parse_default(&output.stdout))
        .flatten())
}

/// The interface of the route for exactly this prefix. A bare network address
/// would be looked up as a classful network (`128.0.0.0` as 128.0.0.0/8, `::`
/// as the default route), so the prefix length is always given, as wg-quick does.
pub(super) async fn interface_for_route(route: IpNet) -> io::Result<Option<String>> {
    interface_for_target(&route.to_string(), route.addr().is_ipv4()).await
}

async fn interface_for_target(target: &str, ipv4: bool) -> io::Result<Option<String>> {
    let flag = if ipv4 { "-inet" } else { "-inet6" };
    let output = run(ROUTE, &["-n", "get", flag, target]).await?;
    Ok(output
        .success
        .then(|| field(&output.stdout, "interface").map(str::to_owned))
        .flatten())
}

/// Whether every destination is carried by `interface`, by asking the kernel
/// for the route of each installed prefix.
pub(super) async fn routes_on(interface: &str, destinations: &[IpNet]) -> io::Result<bool> {
    for destination in destinations {
        for route in kernel_routes(*destination) {
            if interface_for_route(route).await?.as_deref() != Some(interface) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// What to do with a route on the session's link that nobody made for it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ForeignRoutes {
    Fail,
    Remove,
}

/// Fails if `link` has an address the session did not set, or a route that is
/// none of `routes`, no part of what charon `negotiated`, and leads to no address
/// that `names` learned: a server or another program would steer this Mac with
/// it.
pub(super) async fn check_link(
    link: &guard::Tunnel,
    routes: &[IpNet],
    negotiated: &[IpNet],
    names: Option<&DomainState>,
    on_foreign: ForeignRoutes,
) -> Result<(), FailureCode> {
    let made: Vec<IpNet> = routes.iter().copied().flat_map(kernel_routes).collect();
    let checked = match names {
        Some(state) => {
            let made = &made;
            state
                .read_consistent(|learned| async move {
                    let mut made = made.clone();
                    made.extend(learned.tunnel().iter().copied().map(IpNet::from));
                    only_ours(link, &made, negotiated, on_foreign).await
                })
                .await
        }
        None => only_ours(link, &made, negotiated, on_foreign).await,
    };
    checked.map_err(|error| {
        crate::log_error!("tunnel", "Checking {} failed: {error}", link.interface);
        FailureCode::PolicyVerificationFailed
    })
}

async fn only_ours(
    link: &guard::Tunnel,
    made: &[IpNet],
    negotiated: &[IpNet],
    on_foreign: ForeignRoutes,
) -> io::Result<()> {
    let shown = run(IFCONFIG, &[&link.interface]).await?;
    if !shown.success {
        return Err(commands::failed(IFCONFIG, &shown));
    }
    if has_foreign_address(&shown.stdout, &link.addresses) {
        return Err(io::Error::other(
            "it has an address the session did not set",
        ));
    }
    let expected = Expected {
        addresses: &link.addresses,
        routes: made,
        negotiated,
    };
    let follow = follow_addresses(&shown.stdout);
    for (ipv4, family) in [(true, "inet"), (false, "inet6")] {
        let foreign = async || {
            let listed = run(NETSTAT, &["-rn", "-f", family]).await?;
            if !listed.success {
                return Err(commands::failed(NETSTAT, &listed));
            }
            foreign_routes(&listed.stdout, ipv4, &link.interface, expected, &follow)
                .map_err(io::Error::other)
        };
        let mut found = foreign().await?;
        if on_foreign == ForeignRoutes::Remove && !found.is_empty() {
            for route in found {
                delete_link_route(&link.interface, route).await?;
            }
            found = foreign().await?;
        }
        if !found.is_empty() {
            return Err(io::Error::other("it has a route the session did not make"));
        }
    }
    Ok(())
}

/// Removes a route that was just listed on `interface`, unless it has moved.
async fn delete_link_route(interface: &str, route: IpNet) -> io::Result<()> {
    if interface_for_route(route).await?.as_deref() != Some(interface) {
        return Ok(());
    }
    let (kind, target) = if route.prefix_len() == route.max_prefix_len() {
        ("-host", route.addr().to_string())
    } else {
        ("-net", route.to_string())
    };
    check_route(&["-n", "delete", family_flag(&route), kind, &target]).await
}

/// `ifconfig -a`, for finding the utun that holds a virtual address.
pub(super) async fn all_interfaces() -> io::Result<String> {
    let output = run(IFCONFIG, &["-a"]).await?;
    if output.success {
        Ok(output.stdout)
    } else {
        Err(commands::failed(IFCONFIG, &output))
    }
}

/// Addresses on this computer's own networks (`ifconfig -a`), for "allow local
/// network access". Loopback and tunnel interfaces carry no local network, nor
/// does a PPPoE or modem line: the other end is the provider.
pub(super) fn local_addresses() -> Vec<(IpAddr, u8)> {
    match commands::run_blocking(IFCONFIG, &["-a"]) {
        Ok(output) if output.success => parse_addresses(&output.stdout),
        _ => Vec::new(),
    }
}

pub(super) fn parse_addresses(text: &str) -> Vec<(IpAddr, u8)> {
    let mut found = Vec::new();
    let mut skip = false;
    for line in text.lines() {
        if !line.starts_with([' ', '\t']) {
            // "en0: flags=8863<UP,...> mtu 1500"
            let name = line.split(':').next().unwrap_or("");
            skip = name == "lo0" || is_tunnel(name);
            continue;
        }
        if skip {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["inet", address, "netmask", mask, ..] => {
                let mask = mask
                    .strip_prefix("0x")
                    .and_then(|m| u32::from_str_radix(m, 16).ok());
                if let (Ok(address), Some(mask)) = (address.parse(), mask) {
                    found.push((IpAddr::V4(address), mask.count_ones() as u8));
                }
            }
            ["inet6", address, "prefixlen", prefix, ..] => {
                let address = address.split('%').next().unwrap_or("");
                if let (Ok(address), Ok(prefix)) = (address.parse(), prefix.parse()) {
                    found.push((IpAddr::V6(address), prefix));
                }
            }
            _ => {}
        }
    }
    found
}

/// Every address in `ifconfig -a`'s `text` but those on `tunnels`: also those
/// of loopback and of point-to-point links ("inet 10.8.0.2 --> 10.8.0.1").
pub(super) fn addresses_beside(text: &str, tunnels: &[guard::Tunnel]) -> Vec<IpAddr> {
    let mut found = Vec::new();
    let mut own = false;
    for line in text.lines() {
        if !line.starts_with([' ', '\t']) {
            let name = line.split(':').next().unwrap_or("");
            own = tunnels.iter().any(|tunnel| tunnel.interface == name);
            continue;
        }
        let mut words = line.split_whitespace();
        if own || !matches!(words.next(), Some("inet" | "inet6")) {
            continue;
        }
        let address = words.next().and_then(|word| word.split('%').next());
        found.extend(address.and_then(|address| address.parse::<IpAddr>().ok()));
    }
    found
}

fn dns_key() -> String {
    format!("State:/Network/Service/{DNS_SERVICE}/DNS")
}

fn texts(items: impl IntoIterator<Item = String>) -> Value {
    Value::List(items.into_iter().map(Value::Text).collect())
}

/// The DNS entry for the tunnel's resolvers. The empty supplemental match
/// domain makes them answer every name. A longer domain of another program's
/// entry would win over it, so the domains other VPNs claim are named too.
pub(super) fn dns_entry(
    servers: &[IpAddr],
    search: &[String],
    claims: &[String],
) -> BTreeMap<String, Value> {
    let claims: Vec<String> = claims
        .iter()
        .filter(|name| plain_name(name))
        .cloned()
        .collect();
    let mut entry = BTreeMap::from([
        (
            "ServerAddresses".to_owned(),
            texts(servers.iter().map(IpAddr::to_string)),
        ),
        (
            "SupplementalMatchDomains".to_owned(),
            texts([String::new()].into_iter().chain(claims.iter().cloned())),
        ),
    ]);
    if !claims.is_empty() {
        entry.insert(
            "SupplementalMatchOrders".to_owned(),
            Value::List(vec![Value::Number(MATCH_ORDER); claims.len() + 1]),
        );
    }
    let names: Vec<String> = search
        .iter()
        .filter(|name| plain_name(name))
        .cloned()
        .collect();
    if !names.is_empty() {
        entry.insert("SearchDomains".to_owned(), texts(names));
    }
    entry
}

/// Publishes the tunnel's resolvers under our fixed key.
pub(super) fn set_dns(
    servers: &[IpAddr],
    search: &[String],
    claims: &[String],
    links: &[String],
) -> io::Result<()> {
    if servers.is_empty() {
        return Ok(());
    }
    let mut entry = dns_entry(servers, search, claims);
    entry.insert(LINKS_KEY.to_owned(), texts(links.iter().cloned()));
    dynamic_store::set(&dns_key(), &entry)
}

/// The DNS entry of a web sign-in: `server` is asked for `domains` and what
/// is under them, and for no other name. They are no search domains.
fn sign_in_entry(server: IpAddr, domains: &[String]) -> io::Result<BTreeMap<String, Value>> {
    let domains: Vec<String> = domains
        .iter()
        .filter(|name| plain_name(name))
        .cloned()
        .collect();
    if domains.is_empty() {
        return Err(io::Error::other("no site to look up"));
    }
    Ok(BTreeMap::from([
        ("ServerAddresses".to_owned(), texts([server.to_string()])),
        (
            "SupplementalMatchOrders".to_owned(),
            Value::List(vec![Value::Number(MATCH_ORDER); domains.len()]),
        ),
        ("SupplementalMatchDomains".to_owned(), texts(domains)),
        (
            "SupplementalMatchDomainsNoSearch".to_owned(),
            Value::Number(1),
        ),
    ]))
}

/// Publishes a web sign-in's entry under the tunnel's key, so whatever removes
/// the one removes the other.
pub(super) fn set_sign_in_dns(server: IpAddr, domains: &[String]) -> io::Result<()> {
    dynamic_store::set(&dns_key(), &sign_in_entry(server, domains)?)
}

/// Whether our key holds exactly this sign-in's entry.
pub(super) fn sign_in_dns_published(server: IpAddr, domains: &[String]) -> io::Result<bool> {
    let wanted = Value::Map(sign_in_entry(server, domains)?);
    Ok(dynamic_store::get(&dns_key())? == Some(wanted))
}

/// Search names come from a profile; only plain DNS labels are published.
fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Removing what is already gone is success.
pub(super) fn remove_dns() -> io::Result<()> {
    dynamic_store::remove(&dns_key())
}

/// Whether our key holds exactly these servers and claimed domains.
pub(super) fn dns_published(servers: &[IpAddr], claims: &[String]) -> io::Result<bool> {
    let present = dynamic_store::get(&dns_key())?;
    Ok(same_dns(present.as_ref(), servers, claims))
}

fn same_dns(present: Option<&Value>, servers: &[IpAddr], claims: &[String]) -> bool {
    let wanted = dns_entry(servers, &[], claims);
    present.is_some_and(|present| {
        [
            "ServerAddresses",
            "SupplementalMatchDomains",
            "SupplementalMatchOrders",
        ]
        .iter()
        .all(|key| present.get(key) == wanted.get(*key))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_endpoints_never_get_a_route() {
        assert!(!needs_endpoint_route("127.0.0.1".parse().unwrap()));
        assert!(!needs_endpoint_route("::1".parse().unwrap()));
        assert!(needs_endpoint_route("192.0.2.2".parse().unwrap()));
    }

    #[test]
    fn a_tunnel_is_never_this_macs_own_network() {
        for tunnel in ["utun4096", "ipsec4096", "ppp4096"] {
            assert!(carried_by_tunnel(tunnel), "{tunnel}");
        }
        for physical in ["en0", "bridge0", "lo0"] {
            assert!(!carried_by_tunnel(physical), "{physical}");
        }
    }

    #[test]
    fn a_default_route_becomes_two_halves_and_others_stay_whole() {
        let halves = kernel_routes("0.0.0.0/0".parse().unwrap());
        assert_eq!(
            halves,
            ["0.0.0.0/1".parse().unwrap(), "128.0.0.0/1".parse().unwrap()]
        );
        let halves = kernel_routes("::/0".parse().unwrap());
        assert_eq!(
            halves,
            ["::/1".parse().unwrap(), "8000::/1".parse().unwrap()]
        );
        let net: IpNet = "10.8.0.0/24".parse().unwrap();
        assert_eq!(kernel_routes(net), [net]);
    }

    #[test]
    fn route_get_output_is_read_by_key() {
        let text = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.0.2.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n";
        let route = parse_default(text).unwrap();
        assert_eq!(route.interface, "en0");
        assert_eq!(route.gateway, Some("192.0.2.1".parse().unwrap()));
        // A link-local gateway carries its scope; a missing gateway is allowed.
        let text = "    gateway: fe80::1%en0\n  interface: en0\n";
        assert_eq!(
            parse_default(text).unwrap().gateway,
            Some("fe80::1".parse().unwrap())
        );
        assert_eq!(parse_default("  interface: utun3\n").unwrap().gateway, None);
        assert!(parse_default("nothing useful").is_none());
    }

    #[test]
    fn link_local_gateways_keep_their_interface() {
        assert_eq!(
            gateway_argument("fe80::1".parse().unwrap(), "en0"),
            "fe80::1%en0"
        );
        assert_eq!(
            gateway_argument("2001:db8::1".parse().unwrap(), "en0"),
            "2001:db8::1"
        );
        assert_eq!(
            gateway_argument("192.0.2.1".parse().unwrap(), "en0"),
            "192.0.2.1"
        );
    }

    #[test]
    fn the_dns_entry_answers_every_name_and_reads_back() {
        let servers: [IpAddr; 2] = [
            "192.0.2.53".parse().unwrap(),
            "2001:db8::53".parse().unwrap(),
        ];
        let entry = dns_entry(
            &servers,
            &["corp.example.com".into(), "bad name".into()],
            &[],
        );
        assert!(same_dns(Some(&Value::Map(entry.clone())), &servers, &[]));
        assert!(!same_dns(
            Some(&Value::Map(entry.clone())),
            &servers[..1],
            &[]
        ));
        assert!(!same_dns(None, &servers, &[]));
        assert!(!entry.contains_key("SupplementalMatchOrders"));
        assert_eq!(entry["SupplementalMatchDomains"], texts([String::new()]));
        assert_eq!(
            entry["SearchDomains"],
            texts(["corp.example.com".to_owned()])
        );
        assert!(!dns_entry(&servers, &[], &[]).contains_key("SearchDomains"));
    }

    #[test]
    fn other_vpns_domains_are_claimed_first() {
        let servers: [IpAddr; 1] = ["192.0.2.53".parse().unwrap()];
        let claims = ["corp.example.com".to_owned(), "bad name".to_owned()];
        let entry = Value::Map(dns_entry(&servers, &[], &claims));
        assert_eq!(
            entry.get("SupplementalMatchDomains"),
            Some(&texts([String::new(), "corp.example.com".into()]))
        );
        assert_eq!(
            entry
                .get("SupplementalMatchOrders")
                .map(|o| o.items().len()),
            Some(2)
        );
        assert!(same_dns(Some(&entry), &servers, &claims));
        assert!(!same_dns(Some(&entry), &servers, &[]));
    }

    #[test]
    fn a_sign_ins_entry_takes_its_sites_and_never_every_name() {
        let server = "127.77.77.53".parse().unwrap();
        let entry = sign_in_entry(
            server,
            &[
                "login.example.com".into(),
                String::new(),
                "bad name".into(),
                "idp.example".into(),
            ],
        )
        .unwrap();
        assert_eq!(
            entry["SupplementalMatchDomains"],
            texts(["login.example.com".to_owned(), "idp.example".to_owned()])
        );
        assert_eq!(entry["SupplementalMatchOrders"].items().len(), 2);
        assert_eq!(entry["ServerAddresses"], texts(["127.77.77.53".to_owned()]));
        assert!(!entry.contains_key("SearchDomains"));
        assert!(sign_in_entry(server, &[String::new()]).is_err());
    }

    #[test]
    fn ifconfig_addresses_skip_loopback_and_tunnels() {
        let text = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nen0: flags=8863<UP,BROADCAST> mtu 1500\n\tether 00:00:5e:00:53:01\n\tinet6 fe80::1%en0 prefixlen 64 scopeid 0x4\n\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255\nutun4: flags=8051<UP> mtu 1420\n\tinet 198.51.100.1 --> 198.51.100.1 netmask 0xffffffff\nppp0: flags=8051<UP> mtu 1280\n\tinet 203.0.113.9 --> 203.0.113.1 netmask 0xffffff00\n";
        assert_eq!(
            parse_addresses(text),
            [
                ("fe80::1".parse().unwrap(), 64),
                ("192.0.2.10".parse().unwrap(), 24)
            ]
        );
        // Every interface counts for who else has a tunnel's address.
        let tunnel = guard::Tunnel {
            interface: "utun4".into(),
            addresses: vec!["198.51.100.1".parse().unwrap()],
        };
        let beside = |tunnels: &[guard::Tunnel]| {
            addresses_beside(text, tunnels)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        let others = ["127.0.0.1", "fe80::1", "192.0.2.10", "203.0.113.9"];
        assert_eq!(beside(&[tunnel]), others);
        assert!(beside(&[]).contains(&"198.51.100.1".to_owned()));
    }

    #[test]
    fn only_plain_dns_names_are_published() {
        assert!(plain_name("corp.example.com") && plain_name("a-b.c"));
        for name in ["", "a b", "x\nquit", "a;b", "é.com"] {
            assert!(!plain_name(name), "{name:?}");
        }
    }
}

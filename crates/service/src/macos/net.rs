//! Addresses and routes through `ifconfig` and `route`, DNS through the
//! dynamic store. UNVERIFIED on a real Mac: see the module root.
use super::{
    commands::{self, IFCONFIG, ROUTE, is_link, run},
    dynamic_store::{self, Value},
    store::write_private,
};
use ipnet::IpNet;
use std::{collections::BTreeMap, io, net::IpAddr, path::Path};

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

/// A host route into the tunnel, for a tunnel-ruled address the tunnel's
/// routes do not carry. A route left by a crashed run is changed, not kept.
pub(super) async fn add_tunnel_host(interface: &str, host: IpAddr) -> io::Result<()> {
    require_link(interface)?;
    let flag = if host.is_ipv4() { "-inet" } else { "-inet6" };
    let host = host.to_string();
    let mut failure = None;
    for verb in ["add", "change"] {
        match check_route(&["-n", verb, flag, "-host", &host, "-interface", interface]).await {
            Ok(()) => return Ok(()),
            Err(error) => failure = Some(error),
        }
    }
    Err(failure.unwrap_or_else(|| io::Error::other("route failed")))
}

/// Whether the endpoint needs a route around the tunnel. Loopback never uses
/// the default route, and its own host route must not be touched.
pub(super) fn needs_endpoint_route(endpoint: IpAddr) -> bool {
    !endpoint.is_loopback()
}

/// Keeps the tunnel's own packets off the tunnel: the endpoint is reached
/// through whatever carried the default route before we added ours. A route
/// that already exists (left by a crashed run) is changed, not deleted.
pub(super) async fn add_endpoint_route(endpoint: IpAddr, via: &DefaultRoute) -> io::Result<()> {
    let flag = if endpoint.is_ipv4() {
        "-inet"
    } else {
        "-inet6"
    };
    let host = endpoint.to_string();
    let gateway = via
        .gateway
        .map(|gateway| gateway_argument(gateway, &via.interface));
    let target: Vec<&str> = match &gateway {
        Some(gateway) => vec![gateway],
        None => vec!["-interface", &via.interface],
    };
    let mut failure = None;
    for verb in ["add", "change"] {
        let mut args = vec!["-n", verb, flag, "-host", &host];
        args.extend(&target);
        match check_route(&args).await {
            Ok(()) => return Ok(()),
            Err(error) => failure = Some(error),
        }
    }
    Err(failure.unwrap_or_else(|| io::Error::other("route failed")))
}

/// A link-local IPv6 gateway is only meaningful on its interface, so `route`
/// needs it scoped (`fe80::1%en0`); `route get` prints it that way too.
fn gateway_argument(gateway: IpAddr, interface: &str) -> String {
    match gateway {
        IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80 => format!("{v6}%{interface}"),
        _ => gateway.to_string(),
    }
}

/// Removing what is already gone is success.
pub(super) async fn delete_endpoint_route(endpoint: IpAddr) -> io::Result<()> {
    if !needs_endpoint_route(endpoint) {
        return Ok(());
    }
    let flag = if endpoint.is_ipv4() {
        "-inet"
    } else {
        "-inet6"
    };
    let _ = run(
        ROUTE,
        &["-n", "delete", flag, "-host", &endpoint.to_string()],
    )
    .await?;
    Ok(())
}

/// Endpoint host routes are recorded beside the journal, so a restarted
/// controller or "restore networking" can remove those a killed one left.
const ENDPOINT_ROUTES: &str = "endpoint-routes";

pub(super) fn recorded_endpoint_routes(directory: &Path) -> Vec<IpAddr> {
    std::fs::read_to_string(directory.join(ENDPOINT_ROUTES))
        .map(|text| {
            text.lines()
                .filter_map(|line| line.trim().parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn record_endpoint_routes(directory: &Path, routes: &[IpAddr]) -> io::Result<()> {
    let path = directory.join(ENDPOINT_ROUTES);
    if routes.is_empty() {
        return match std::fs::remove_file(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        };
    }
    let text: String = routes.iter().map(|route| format!("{route}\n")).collect();
    write_private(&path, &text)
}

/// Removes every recorded endpoint route, then the record.
pub(super) async fn delete_recorded_endpoint_routes(directory: &Path) -> io::Result<()> {
    for endpoint in recorded_endpoint_routes(directory) {
        delete_endpoint_route(endpoint).await?;
    }
    record_endpoint_routes(directory, &[])
}

/// The kernel's index for an interface name, for `IP_BOUND_IF`.
pub(super) fn interface_index(name: &str) -> io::Result<std::num::NonZeroU32> {
    let text = std::ffi::CString::new(name).map_err(|_| io::Error::other("bad interface name"))?;
    // SAFETY: NUL-terminated name; the call only reads it.
    let index = unsafe { libc::if_nametoindex(text.as_ptr()) };
    std::num::NonZeroU32::new(index).ok_or_else(io::Error::last_os_error)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DefaultRoute {
    pub gateway: Option<IpAddr>,
    pub interface: String,
}

/// `key: value` lines of `route get`.
fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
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

/// The route the kernel uses for one host: the endpoint route, or whatever
/// carries the endpoint once that route is gone.
pub(super) async fn route_to(host: IpAddr) -> io::Result<Option<DefaultRoute>> {
    let flag = if host.is_ipv4() { "-inet" } else { "-inet6" };
    let output = run(ROUTE, &["-n", "get", flag, "-host", &host.to_string()]).await?;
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
/// network access". Loopback and tunnel interfaces carry no local network.
pub(super) fn local_addresses() -> Vec<(IpAddr, u8)> {
    let output = std::process::Command::new(IFCONFIG)
        .arg("-a")
        .env_clear()
        .env("LANG", "C")
        .stdin(std::process::Stdio::null())
        .output();
    match output {
        Ok(output) if output.status.success() => {
            parse_addresses(&String::from_utf8_lossy(&output.stdout))
        }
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
            skip = name == "lo0" || name.starts_with("utun") || name.starts_with("ppp");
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
    fn endpoint_routes_are_recorded_and_forgotten() {
        let directory =
            std::env::temp_dir().join(format!("mastervpn-routes-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let routes: [IpAddr; 2] = ["192.0.2.2".parse().unwrap(), "2001:db8::2".parse().unwrap()];
        record_endpoint_routes(&directory, &routes).unwrap();
        assert_eq!(recorded_endpoint_routes(&directory), routes);
        record_endpoint_routes(&directory, &[]).unwrap();
        assert!(recorded_endpoint_routes(&directory).is_empty());
        record_endpoint_routes(&directory, &[]).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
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
    }

    #[test]
    fn only_plain_dns_names_are_published() {
        assert!(plain_name("corp.example.com") && plain_name("a-b.c"));
        for name in ["", "a b", "x\nquit", "a;b", "é.com"] {
            assert!(!plain_name(name), "{name:?}");
        }
    }
}

//! Addresses, routes and DNS through the system tools. UNVERIFIED on a real
//! Mac: see the module root.
use super::commands::{self, IFCONFIG, ROUTE, SCUTIL, is_utun, run, run_with_input};
use ipnet::IpNet;
use std::{io, net::IpAddr};

/// The service ID under which DNS is published. A fixed name means a restart
/// or "restore networking" removes exactly our entry and no one else's.
const DNS_SERVICE: &str = "com.mastervpn.tunnel";

fn require_utun(interface: &str) -> io::Result<()> {
    if is_utun(interface) {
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
    require_utun(interface)?;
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
    require_utun(interface)?;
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
    let gateway = via.gateway.map(|g| g.to_string());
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
            skip = name == "lo0" || name.starts_with("utun");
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

/// Publishes the tunnel's resolvers. The empty supplemental match domain
/// makes them answer every name.
pub(super) async fn set_dns(servers: &[IpAddr], search: &[String]) -> io::Result<()> {
    if servers.is_empty() {
        return Ok(());
    }
    let mut script = String::from("d.init\n");
    script.push_str("d.add ServerAddresses *");
    for server in servers {
        script.push_str(&format!(" {server}"));
    }
    script.push('\n');
    script.push_str("d.add SupplementalMatchDomains * \"\"\n");
    // Search names come from a profile; only plain DNS labels may reach the script.
    let names: Vec<&String> = search.iter().filter(|name| plain_name(name)).collect();
    if !names.is_empty() {
        script.push_str("d.add SearchDomains *");
        for name in names {
            script.push_str(&format!(" {name}"));
        }
        script.push('\n');
    }
    script.push_str(&format!("set {}\nquit\n", dns_key()));
    let output = run_with_input(SCUTIL, &[], Some(&script)).await?;
    if output.success {
        Ok(())
    } else {
        Err(commands::failed("scutil", &output))
    }
}

fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Removing what is already gone is success.
pub(super) async fn remove_dns() -> io::Result<()> {
    let script = format!("remove {}\nquit\n", dns_key());
    let output = run_with_input(SCUTIL, &[], Some(&script)).await?;
    if output.success {
        Ok(())
    } else {
        Err(commands::failed("scutil", &output))
    }
}

/// The nameservers published under our key; empty when there is none.
pub(super) async fn published_dns() -> io::Result<Vec<IpAddr>> {
    let script = format!("show {}\nquit\n", dns_key());
    let output = run_with_input(SCUTIL, &[], Some(&script)).await?;
    Ok(parse_servers(&output.stdout))
}

/// Reads the `ServerAddresses : <array> { 0 : a  1 : b }` block of `scutil show`.
pub(super) fn parse_servers(text: &str) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("ServerAddresses") {
            inside = true;
            continue;
        }
        if inside {
            if line.starts_with('}') {
                break;
            }
            if let Some((_, value)) = line.split_once(" : ")
                && let Ok(address) = value.trim().parse()
            {
                servers.push(address);
            }
        }
    }
    servers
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
    fn scutil_dns_output_yields_the_server_addresses() {
        let text = "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 192.0.2.53\n    1 : 2001:db8::53\n  }\n  SupplementalMatchDomains : <array> {\n    0 :\n  }\n}\n";
        assert_eq!(
            parse_servers(text),
            [
                "192.0.2.53".parse::<IpAddr>().unwrap(),
                "2001:db8::53".parse().unwrap()
            ]
        );
        assert!(parse_servers("No such key\n").is_empty());
    }

    #[test]
    fn ifconfig_addresses_skip_loopback_and_tunnels() {
        let text = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nen0: flags=8863<UP,BROADCAST> mtu 1500\n\tether 00:00:5e:00:53:01\n\tinet6 fe80::1%en0 prefixlen 64 scopeid 0x4\n\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255\nutun4: flags=8051<UP> mtu 1420\n\tinet 198.51.100.1 --> 198.51.100.1 netmask 0xffffffff\n";
        assert_eq!(
            parse_addresses(text),
            [
                ("fe80::1".parse().unwrap(), 64),
                ("192.0.2.10".parse().unwrap(), 24)
            ]
        );
    }

    #[test]
    fn only_plain_dns_names_reach_the_scutil_script() {
        assert!(plain_name("corp.example.com") && plain_name("a-b.c"));
        for name in ["", "a b", "x\nquit", "a;b", "é.com"] {
            assert!(!plain_name(name), "{name:?}");
        }
    }
}

//! This computer's own routes, policy rules and DNS servers, for the Routing
//! page. Read as the ordinary user from local system state; nothing is
//! changed or sent. The result goes to the window only, never into logs or
//! the diagnostics report.
use crate::text::printable;
use mastervpn_core::model::{HostDomain, HostNetwork, HostOwner, HostResolver, HostRoute};
use std::net::IpAddr;

#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod macos;
mod owner;
#[cfg(target_os = "linux")]
#[path = "host_network/linux.rs"]
mod platform;
mod vpns;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
#[path = "host_network/windows.rs"]
mod platform;
/// Nothing is read on a phone: its system shows an app little of its networks.
#[cfg(mobile)]
mod platform {
    pub(super) fn read() -> Option<super::HostNetwork> {
        None
    }
}

#[cfg(any(target_os = "macos", test))]
pub(crate) use macos::unscoped_route;
#[cfg(target_os = "linux")]
pub(crate) use platform::all_routes;
#[cfg(windows)]
pub(crate) use platform::{forward_table, ip};

/// Whether an adapter belongs to MasterVPN or VPN software it recognises.
#[cfg(windows)]
pub(crate) fn is_vpn(name: &str, description: &str) -> bool {
    owner::windows::interface(name, description).is_some()
}

const MAX_ROUTES: usize = 2048;
const MAX_RULES: usize = 256;
const MAX_RESOLVERS: usize = 128;
/// As many as a session records (crates/service/src/other_vpns.rs).
const MAX_VPNS: usize = 32;
const MAX_SERVERS: usize = 16;
const MAX_DOMAINS: usize = 64;
/// Longer than any system allows; Windows names are the longest.
const MAX_INTERFACE: usize = 64;
const MAX_DOMAIN: usize = 253;

/// `None` when the routes cannot be read at all.
#[tauri::command]
pub(super) async fn host_network() -> Option<HostNetwork> {
    tauri::async_runtime::spawn_blocking(read).await.ok()?
}

fn read() -> Option<HostNetwork> {
    platform::read().map(bounded)
}

/// Holds counts to their limits, reporting what that left out. Long prefixes
/// go first, so what remains still answers for the rest.
fn bounded(mut host: HostNetwork) -> HostNetwork {
    host.routes.sort_by_key(|route| {
        route
            .destination
            .rsplit_once('/')
            .and_then(|(_, length)| length.parse::<u8>().ok())
    });
    let lists = [
        (host.routes.len(), MAX_ROUTES),
        (host.rules.len(), MAX_RULES),
        (host.resolvers.len(), MAX_RESOLVERS),
    ];
    host.incomplete |= lists.iter().any(|(length, limit)| length > limit);
    host.routes.truncate(MAX_ROUTES);
    host.rules.truncate(MAX_RULES);
    host.resolvers.truncate(MAX_RESOLVERS);
    host
}

/// Interface names reach the window as text only. Linux allows almost any
/// byte in them.
fn interface_text(name: &str) -> Option<String> {
    Some(printable(name, MAX_INTERFACE)).filter(|name| !name.is_empty())
}

fn network_text(address: IpAddr, length: u8) -> String {
    format!("{address}/{length}")
}

/// `None` when neither a server nor a domain is left.
fn resolver(
    interface: Option<String>,
    servers: impl IntoIterator<Item = IpAddr>,
    domains: impl IntoIterator<Item = (String, bool)>,
    owner: HostOwner,
) -> Option<HostResolver> {
    let mut resolver = HostResolver {
        interface,
        servers: Vec::new(),
        domains: Vec::new(),
        owner,
    };
    for server in servers.into_iter().take(MAX_SERVERS) {
        if owner::is_forwarder(server) {
            resolver.owner = HostOwner::MasterVpn;
        }
        let server = server.to_string();
        if !resolver.servers.contains(&server) {
            resolver.servers.push(server);
        }
    }
    for (name, route_only) in domains.into_iter().take(MAX_DOMAINS) {
        let name = printable(&name, MAX_DOMAIN);
        if !name.is_empty() {
            resolver.domains.push(HostDomain { name, route_only });
        }
    }
    (!resolver.servers.is_empty() || !resolver.domains.is_empty()).then_some(resolver)
}

/// Several systems list a route once per address or per table notification.
fn without_repeats(routes: Vec<HostRoute>) -> Vec<HostRoute> {
    let mut seen = std::collections::HashSet::new();
    routes
        .into_iter()
        .filter(|route| {
            seen.insert((
                route.destination.clone(),
                route.gateway.clone(),
                route.interface.clone(),
                route.table,
                route.metric,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::model::{HostRouteKind, HostRouteOrigin};

    pub(super) fn route(destination: &str) -> HostRoute {
        HostRoute {
            destination: destination.into(),
            kind: HostRouteKind::Unicast,
            gateway: None,
            interface: Some("eth0".into()),
            table: 254,
            metric: 0,
            origin: HostRouteOrigin::Kernel,
            owner: HostOwner::Kernel,
        }
    }

    #[test]
    fn a_table_over_the_limit_keeps_its_broadest_routes_and_says_so() {
        let mut routes: Vec<_> = (0..MAX_ROUTES)
            .map(|index| route(&format!("10.{}.{}.0/24", index / 256, index % 256)))
            .collect();
        routes.push(route("0.0.0.0/0"));
        routes.push(route("::/0"));
        let host = bounded(HostNetwork {
            routes,
            ..Default::default()
        });
        assert!(host.incomplete);
        assert_eq!(host.routes.len(), MAX_ROUTES);
        assert_eq!(host.routes[0].destination, "0.0.0.0/0");
        assert_eq!(host.routes[1].destination, "::/0");
        // Equal prefixes keep the system's order.
        assert_eq!(host.routes[2].destination, "10.0.0.0/24");

        let small = bounded(HostNetwork {
            routes: vec![route("192.0.2.0/24")],
            ..Default::default()
        });
        assert!(!small.incomplete);
    }

    #[test]
    fn names_are_printable_and_lists_are_bounded() {
        assert_eq!(interface_text("e\u{202e}th\n0").as_deref(), Some("eth0"));
        assert_eq!(interface_text("\u{7}\u{200f}"), None);
        assert_eq!(interface_text(&"x".repeat(500)).unwrap().len(), 64);

        let servers = (0..200).map(|last| IpAddr::from([192, 0, 2, last]));
        let domains = (0..200).map(|index| (format!("\u{2066}d{index}.example.com"), false));
        let resolver = resolver(None, servers, domains, HostOwner::Unknown).unwrap();
        assert_eq!(resolver.servers.len(), MAX_SERVERS);
        assert_eq!(resolver.domains.len(), MAX_DOMAINS);
        assert_eq!(resolver.domains[0].name, "d0.example.com");
    }

    #[test]
    fn a_resolver_needs_content_and_the_forwarder_is_recognised() {
        let none: [(String, bool); 0] = [];
        assert_eq!(resolver(None, [], none, HostOwner::Unknown), None);
        let forwarder = IpAddr::from([127, 77, 12, 34]);
        let found = resolver(None, [forwarder], [], HostOwner::Unknown).unwrap();
        assert_eq!(found.owner, HostOwner::MasterVpn);
    }

    #[test]
    fn reads_this_computer_within_the_limits() {
        let Some(host) = read() else {
            eprintln!("no routes could be read here");
            return;
        };
        assert!(host.routes.len() <= MAX_ROUTES);
        for route in &host.routes {
            let (address, length) = route.destination.split_once('/').unwrap();
            address.parse::<IpAddr>().unwrap();
            length.parse::<u8>().unwrap();
        }
    }

    /// For comparing with the system's own tools.
    #[test]
    #[ignore = "prints this computer's routes, rules and DNS servers"]
    fn prints_this_computer() {
        println!("{}", serde_json::to_string_pretty(&read()).unwrap());
    }
}

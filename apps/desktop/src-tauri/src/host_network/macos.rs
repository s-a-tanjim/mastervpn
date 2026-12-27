//! The kernel's routing table through `sysctl`, DNS from System
//! Configuration's dynamic store. UNVERIFIED on a real Mac.
use super::{network_text, owner};
use crate::routing_socket::{AF_INET, AF_LINK, Message, RTF_GATEWAY, RTF_IFSCOPE};
use mastervpn_core::{
    model::{HostRoute, HostRouteKind, HostRouteOrigin},
    other_vpn::{IpNet, macos::Uplinks},
};
use std::net::{IpAddr, Ipv6Addr};

const RTF_UP: i32 = 0x1;
const RTF_HOST: i32 = 0x4;
const RTF_REJECT: i32 = 0x8;
const RTF_LLINFO: i32 = 0x400;
const RTF_STATIC: i32 = 0x800;
const RTF_BLACKHOLE: i32 = 0x1000;
const RTF_WASCLONED: i32 = 0x2_0000;
const RTF_LOCAL: i32 = 0x20_0000;
const RTF_BROADCAST: i32 = 0x40_0000;
const RTF_MULTICAST: i32 = 0x80_0000;
/// Neighbours, per-destination copies, group delivery, and routes that only
/// sockets bound to one interface use.
const NOT_POLICY: i32 = RTF_LLINFO | RTF_WASCLONED | RTF_BROADCAST | RTF_MULTICAST | RTF_IFSCOPE;
const AF_INET6: u8 = 30;

/// `leased` tells whether a gateway came with the interface's DHCP lease.
fn route(
    message: &Message,
    interface: impl Fn(u16) -> Option<String>,
    leased: impl Fn(&str, IpAddr) -> bool,
    uplinks: &Uplinks,
) -> Option<HostRoute> {
    let flags = message.flags;
    if flags & RTF_UP == 0 || flags & NOT_POLICY != 0 {
        return None;
    }
    let destination = address(message.destination)?;
    if destination.is_multicast() {
        return None;
    }
    let length = if flags & RTF_HOST != 0 {
        if destination.is_ipv4() { 32 } else { 128 }
    } else {
        prefix_length(message.netmask, destination.is_ipv4())?
    };
    if length == 0 && !destination.is_unspecified() {
        return None;
    }
    let gateway = (flags & RTF_GATEWAY != 0)
        .then(|| address(message.gateway))
        .flatten();
    let kind = if flags & RTF_BLACKHOLE != 0 {
        HostRouteKind::Blackhole
    } else if flags & RTF_REJECT != 0 {
        HostRouteKind::Unreachable
    } else if flags & RTF_LOCAL != 0 {
        HostRouteKind::Local
    } else {
        HostRouteKind::Unicast
    };
    let origin = if flags & RTF_STATIC != 0 && message.gateway.get(1) != Some(&AF_LINK) {
        HostRouteOrigin::Static
    } else if gateway.is_none() {
        HostRouteOrigin::Kernel
    } else {
        HostRouteOrigin::Other
    };
    let interface = interface(message.interface);
    let name = interface.as_deref().unwrap_or_default();
    let tunnel = uplinks.is_tunnel(name);
    let leased = gateway.is_some_and(|gateway| leased(name, gateway));
    Some(HostRoute {
        destination: network_text(destination, length),
        kind,
        gateway: gateway.map(|gateway| gateway.to_string()),
        owner: owner::macos_route(origin, tunnel, leased),
        interface,
        table: 0,
        metric: 0,
        origin,
    })
}

/// A route on a tunnel as the controller reads it from `netstat`: without
/// those of single sockets or peers, and without the tunnel's own address,
/// which is its own gateway.
fn tunnel_route(
    message: &Message,
    interface: impl Fn(u16) -> Option<String>,
    uplinks: &Uplinks,
) -> Option<(String, IpNet)> {
    let flags = message.flags;
    if flags & (RTF_WASCLONED | RTF_IFSCOPE) != 0 {
        return None;
    }
    let name = interface(message.interface).filter(|name| uplinks.is_tunnel(name))?;
    let destination = address(message.destination)?;
    let host = flags & RTF_HOST != 0;
    if host && address(message.gateway) == Some(destination) {
        return None;
    }
    let length = if host {
        if destination.is_ipv4() { 32 } else { 128 }
    } else {
        prefix_length(message.netmask, destination.is_ipv4())?
    };
    Some((name, IpNet::new(destination, length).ok()?))
}

/// The route whether or not only sockets bound to its interface use it, and
/// whether that is so.
pub(crate) fn unscoped_route(
    message: &Message,
    interface: impl Fn(u16) -> Option<String>,
) -> Option<(HostRoute, bool)> {
    let plain = Message {
        flags: message.flags & !RTF_IFSCOPE,
        ..*message
    };
    let scoped = message.flags & RTF_IFSCOPE != 0;
    Some((
        route(&plain, interface, |_, _| false, &Uplinks::default())?,
        scoped,
    ))
}

fn address(bytes: &[u8]) -> Option<IpAddr> {
    match *bytes.get(1)? {
        AF_INET => <[u8; 4]>::try_from(bytes.get(4..8)?).ok().map(IpAddr::from),
        AF_INET6 => {
            let mut octets = <[u8; 16]>::try_from(bytes.get(8..24)?).ok()?;
            // The kernel keeps a link-local address's interface inside it.
            if Ipv6Addr::from(octets).is_unicast_link_local() {
                octets[2..4].fill(0);
            }
            Some(octets.into())
        }
        _ => None,
    }
}

/// A mask is cut after its last byte that is not zero; without one the route
/// is a default route.
fn prefix_length(mask: Option<&[u8]>, ipv4: bool) -> Option<u8> {
    let (start, size) = if ipv4 { (4, 4) } else { (8, 16) };
    let mut octets = [0; 16];
    let given = mask.and_then(|mask| mask.get(start..)).unwrap_or_default();
    for (octet, given) in octets[..size].iter_mut().zip(given) {
        *octet = *given;
    }
    let bits = u128::from_be_bytes(octets);
    let length = bits.leading_ones();
    (length == 128 || bits << length == 0).then_some(length as u8)
}

#[cfg(target_os = "macos")]
pub(super) use store::read;

#[cfg(target_os = "macos")]
mod store {
    use super::*;
    use crate::{
        host_network::{interface_text, resolver, vpns, without_repeats},
        routing_socket::{dump, interface_name, messages},
    };
    use core_foundation::{
        array::CFArray,
        base::{CFType, TCFType},
        dictionary::CFDictionary,
        propertylist::CFPropertyList,
        string::CFString,
    };
    use mastervpn_core::{
        model::{HostNetwork, HostOwner, HostResolver},
        other_vpn::macos::{self, Resolver, resolver_files, service_resolver},
    };
    use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};

    /// The key the controller publishes a session's servers under
    /// (`DNS_SERVICE` in crates/service/src/macos/net.rs).
    const SESSION_SERVICE: &str = "com.mastervpn.tunnel";
    /// The session's own links in that entry (`LINKS_KEY` there).
    const SESSION_LINKS: &str = "MasterVPNInterfaces";
    const MAX_SERVICES: usize = 64;

    pub(crate) fn read() -> Option<HostNetwork> {
        let store = SCDynamicStoreBuilder::new("mastervpn").build();
        // As the controller reads them (`uplinks` in
        // crates/service/src/macos/net.rs).
        let uplinks = store.as_ref().map(uplinks).unwrap_or_default();
        let mut services = store
            .as_ref()
            .map(|store| services(store, &uplinks))
            .unwrap_or_default();
        let leased = |interface: &str, gateway: IpAddr| {
            services.iter().any(|service| {
                service.leased
                    && service.interface.as_deref() == Some(interface)
                    && service.router == Some(gateway)
            })
        };
        let table = dump(0, libc::NET_RT_DUMP, 0)?;
        let messages = messages(&table);
        let interface = |index| interface_text(&interface_name(index)?);
        let routes = messages
            .iter()
            .filter_map(|message| route(message, interface, leased, &uplinks))
            .collect();
        let own = store.as_ref().map(session_links).unwrap_or_default();
        let tunnels: Vec<_> = messages
            .iter()
            .filter_map(|message| tunnel_route(message, interface, &uplinks))
            .filter(|(name, _)| !own.contains(name))
            .collect();
        let files = resolver_files();
        let whole = files.is_ok();
        let known: Vec<Resolver> = services
            .iter()
            .filter_map(|service| service.claims.clone())
            .chain(files.unwrap_or_default())
            .collect();
        let seen = vpns::macos(&tunnels, &known);
        // The files come after every service's.
        let mut claims = seen.claims.into_iter();
        for service in services
            .iter_mut()
            .filter(|service| service.claims.is_some())
        {
            if let (Some(Some((interface, _))), Some(dns)) = (claims.next(), &mut service.dns) {
                dns.interface = Some(interface);
            }
        }
        let files = known[known.len() - claims.len()..]
            .iter()
            .zip(claims)
            .filter_map(|(file, claim)| {
                resolver(
                    claim.map(|(interface, _)| interface),
                    file.servers.iter().copied(),
                    file.domains.iter().map(|name| (name.clone(), true)),
                    HostOwner::Unknown,
                )
            })
            .collect::<Vec<_>>();
        Some(HostNetwork {
            routes: without_repeats(routes),
            incomplete: store.is_none() || !whole || !seen.whole,
            resolvers: services
                .into_iter()
                .filter_map(|service| service.dns)
                .chain(files)
                .collect(),
            rules: Vec::new(),
            vpns: seen.vpns,
            conflict: seen.conflict,
        })
    }

    struct Service {
        interface: Option<String>,
        router: Option<IpAddr>,
        leased: bool,
        dns: Option<HostResolver>,
        /// The same servers as the controller judges them.
        claims: Option<Resolver>,
    }

    fn session_links(store: &SCDynamicStore) -> Vec<String> {
        store
            .get(format!("State:/Network/Service/{SESSION_SERVICE}/DNS").as_str())
            .and_then(CFPropertyList::downcast_into::<CFDictionary>)
            .map(|entry| texts(&entry, SESSION_LINKS))
            .unwrap_or_default()
    }

    fn uplinks(store: &SCDynamicStore) -> Uplinks {
        let dictionary = |key: &str| {
            store
                .get(key)
                .and_then(CFPropertyList::downcast_into::<CFDictionary>)
        };
        let keys: Vec<String> = store
            .get_keys("State:/Network/Service/[^/]+/(IPv4|IPv6|PPP)")
            .map(|keys| keys.iter().map(|key| key.to_string()).collect())
            .unwrap_or_default();
        let services: Vec<_> = keys
            .iter()
            .filter_map(|key| {
                let link = text(&dictionary(key)?, "InterfaceName")?;
                let id = key.split('/').nth(3)?;
                let setup = dictionary(&format!("Setup:/Network/Service/{id}/Interface"));
                let field = |name: &str| setup.as_ref().and_then(|entry| text(entry, name));
                Some(macos::Service {
                    links: vec![link],
                    kind: field("Type"),
                    subtype: field("SubType"),
                })
            })
            .collect();
        Uplinks::of(&services)
    }

    fn services(store: &SCDynamicStore, uplinks: &Uplinks) -> Vec<Service> {
        let mut names: Vec<String> = store
            .get_keys("State:/Network/Service/[^/]+/(IPv4|IPv6|DNS)")
            .map(|keys| {
                keys.iter()
                    .filter_map(|key| key.to_string().split('/').nth(3).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names.dedup();
        names.truncate(MAX_SERVICES);
        let primary: Vec<String> = ["IPv4", "IPv6"]
            .iter()
            .filter_map(|family| {
                let global = store
                    .get(format!("State:/Network/Global/{family}").as_str())
                    .and_then(CFPropertyList::downcast_into::<CFDictionary>)?;
                text(&global, "PrimaryService")
            })
            .collect();
        names
            .iter()
            .map(|name| service(store, name, primary.contains(name), uplinks))
            .collect()
    }

    fn service(store: &SCDynamicStore, name: &str, primary: bool, uplinks: &Uplinks) -> Service {
        let entry = |kind: &str| {
            store
                .get(format!("State:/Network/Service/{name}/{kind}").as_str())
                .and_then(CFPropertyList::downcast_into::<CFDictionary>)
        };
        let (ipv4, ipv6, dns) = (entry("IPv4"), entry("IPv6"), entry("DNS"));
        let interface = [&dns, &ipv4, &ipv6]
            .into_iter()
            .flatten()
            .find_map(|entry| interface_text(&text(entry, "InterfaceName")?));
        let owner = if name == SESSION_SERVICE {
            HostOwner::MasterVpn
        } else {
            HostOwner::Unknown
        };
        let claims = dns
            .as_ref()
            .filter(|_| name != SESSION_SERVICE)
            .and_then(|dns| {
                let servers = texts(dns, "ServerAddresses")
                    .iter()
                    .filter_map(|server| server.split('%').next()?.parse().ok())
                    .collect();
                let mut search = texts(dns, "SearchDomains");
                search.extend(text(dns, "DomainName"));
                service_resolver(
                    interface.clone(),
                    servers,
                    texts(dns, "SupplementalMatchDomains"),
                    search,
                    primary,
                    uplinks,
                )
            });
        let dns = dns.and_then(|dns| {
            let servers = texts(&dns, "ServerAddresses");
            let matched = texts(&dns, "SupplementalMatchDomains")
                .into_iter()
                // The empty domain matches every name.
                .map(|name| (if name.is_empty() { ".".into() } else { name }, true));
            let search = texts(&dns, "SearchDomains")
                .into_iter()
                .chain(text(&dns, "DomainName"))
                .map(|name| (name, false));
            resolver(
                interface.clone(),
                servers.iter().filter_map(|server| {
                    let (address, _scope) = server.split_once('%').unwrap_or((server, ""));
                    address.parse().ok()
                }),
                matched.chain(search),
                owner,
            )
        });
        Service {
            router: ipv4
                .and_then(|entry| text(&entry, "Router"))
                .and_then(|router| router.parse().ok()),
            leased: entry("DHCP").is_some(),
            interface,
            dns,
            claims,
        }
    }

    fn value(dictionary: &CFDictionary, key: &str) -> Option<CFType> {
        let key = CFString::new(key);
        let found = dictionary.find(key.as_CFTypeRef())?;
        // SAFETY: a CF object owned by the dictionary, which outlives this
        // call; the get rule retains it for the wrapper.
        Some(unsafe { CFType::wrap_under_get_rule(*found) })
    }

    fn text(dictionary: &CFDictionary, key: &str) -> Option<String> {
        Some(value(dictionary, key)?.downcast::<CFString>()?.to_string())
    }

    fn texts(dictionary: &CFDictionary, key: &str) -> Vec<String> {
        let Some(array) = value(dictionary, key).and_then(|value| value.downcast::<CFArray>())
        else {
            return Vec::new();
        };
        array
            .iter()
            .filter_map(|item| {
                // SAFETY: as in `value`; the array owns the item.
                let item = unsafe { CFType::wrap_under_get_rule(*item) };
                Some(item.downcast::<CFString>()?.to_string())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing_socket::{
        fixture::{inet, link, message},
        messages,
    };
    use mastervpn_core::{model::HostOwner, other_vpn::macos};
    use std::net::Ipv4Addr;

    fn inet6(address: &str) -> Vec<u8> {
        let mut bytes = vec![28, AF_INET6, 0, 0, 0, 0, 0, 0];
        bytes.extend(address.parse::<Ipv6Addr>().unwrap().octets());
        bytes.resize(28, 0);
        bytes
    }

    /// A mask as the kernel writes it: without its trailing zeros.
    fn mask(start: usize, octets: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; start];
        bytes.extend(octets);
        bytes[0] = bytes.len() as u8;
        bytes
    }

    fn read(dump: &[u8]) -> Vec<HostRoute> {
        let router = IpAddr::from(Ipv4Addr::new(192, 0, 2, 1));
        messages(dump)
            .iter()
            .filter_map(|message| {
                route(
                    message,
                    |index| Some(["lo0", "en0", "utun4"][usize::from(index) - 1].into()),
                    |interface, gateway| interface == "en0" && gateway == router,
                    &Uplinks::default(),
                )
            })
            .collect()
    }

    #[test]
    fn routes_carry_their_prefix_gateway_and_owner() {
        let up = RTF_UP | RTF_STATIC;
        let table = read(
            &[
                message(
                    2,
                    up | RTF_GATEWAY,
                    &[inet([0; 4]), inet([192, 0, 2, 1]), vec![]],
                ),
                message(
                    2,
                    RTF_UP,
                    &[
                        inet([192, 0, 2, 0]),
                        link("", &[]),
                        mask(4, &[255, 255, 255]),
                    ],
                ),
                message(
                    3,
                    up,
                    &[inet([10, 0, 0, 0]), inet([10, 8, 0, 2]), mask(4, &[255])],
                ),
                message(
                    2,
                    up | RTF_GATEWAY | RTF_HOST,
                    &[inet([198, 51, 100, 7]), inet([192, 0, 2, 9])],
                ),
                message(
                    2,
                    up | RTF_GATEWAY,
                    &[
                        inet6("2001:db8::"),
                        inet6("fe80:4::1"),
                        mask(8, &[255, 255, 255, 255]),
                    ],
                ),
            ]
            .concat(),
        );
        let shown: Vec<_> = table
            .iter()
            .map(|route| {
                (
                    route.destination.as_str(),
                    route.gateway.as_deref(),
                    route.owner,
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                ("0.0.0.0/0", Some("192.0.2.1"), HostOwner::Dhcp),
                ("192.0.2.0/24", None, HostOwner::Kernel),
                ("10.0.0.0/8", None, HostOwner::Unknown),
                ("198.51.100.7/32", Some("192.0.2.9"), HostOwner::Static),
                // The interface number inside the gateway is removed.
                ("2001:db8::/32", Some("fe80::1"), HostOwner::Static),
            ]
        );
    }

    #[test]
    fn a_tunnels_routes_are_told_as_the_controller_tells_them() {
        let read = |flags, parts: &[Vec<u8>], index| {
            let dump = message(index, flags, parts);
            messages(&dump)
                .iter()
                .find_map(|message| {
                    tunnel_route(
                        message,
                        |index| Some(["lo0", "en0", "utun4"][usize::from(index) - 1].into()),
                        &Uplinks::default(),
                    )
                })
                .map(|(name, network)| format!("{name} {network}"))
        };
        let network = [inet([198, 51, 100, 0]), link("", &[]), mask(4, &[255; 3])];
        assert_eq!(
            read(RTF_UP, &network, 3).as_deref(),
            Some("utun4 198.51.100.0/24")
        );
        assert_eq!(read(RTF_UP, &network, 2), None);
        assert_eq!(read(RTF_UP | RTF_IFSCOPE, &network, 3), None);
        assert_eq!(read(RTF_UP | RTF_WASCLONED, &network, 3), None);
        let own = [inet([192, 0, 2, 9]), inet([192, 0, 2, 9])];
        assert_eq!(read(RTF_UP | RTF_HOST, &own, 3), None);
        let peer = [inet([192, 0, 2, 7]), inet([192, 0, 2, 9])];
        assert_eq!(
            read(RTF_UP | RTF_HOST, &peer, 3).as_deref(),
            Some("utun4 192.0.2.7/32")
        );
    }

    #[test]
    fn a_pppoe_lines_routes_are_a_networks_and_no_tunnels() {
        let service = |subtype: &str| macos::Service {
            links: vec!["ppp0".into()],
            kind: Some("PPP".into()),
            subtype: Some(subtype.into()),
        };
        let network = [inet([198, 51, 100, 0]), link("", &[]), mask(4, &[255; 3])];
        let dump = message(1, RTF_UP, &network);
        for (subtype, owner, tunnel) in [
            ("PPPoE", HostOwner::Kernel, false),
            ("L2TP", HostOwner::Unknown, true),
        ] {
            let uplinks = Uplinks::of(&[service(subtype)]);
            let name = |_| Some("ppp0".to_owned());
            for message in messages(&dump) {
                let seen = route(&message, name, |_, _| false, &uplinks).unwrap();
                assert_eq!(seen.owner, owner);
                assert_eq!(tunnel_route(&message, name, &uplinks).is_some(), tunnel);
            }
        }
    }

    #[test]
    fn neighbours_scoped_routes_and_odd_masks_are_left_out() {
        let subnet = |flags, mask: Vec<u8>| {
            read(&message(
                2,
                flags,
                &[inet([192, 0, 2, 0]), link("en0", &[2; 6]), mask],
            ))
        };
        let plain = mask(4, &[255, 255, 255]);
        assert_eq!(subnet(RTF_UP, plain.clone()).len(), 1);
        for flags in [
            0,
            RTF_UP | RTF_LLINFO,
            RTF_UP | RTF_WASCLONED,
            RTF_UP | RTF_IFSCOPE,
            RTF_UP | RTF_BROADCAST,
        ] {
            assert!(subnet(flags, plain.clone()).is_empty(), "{flags:x}");
        }
        assert!(subnet(RTF_UP, mask(4, &[255, 0, 255])).is_empty());
        // An address without a mask is not a default route.
        assert!(subnet(RTF_UP, vec![]).is_empty());
        let kinds = [
            (RTF_BLACKHOLE, HostRouteKind::Blackhole),
            (RTF_REJECT, HostRouteKind::Unreachable),
            (RTF_LOCAL, HostRouteKind::Local),
        ];
        for (flag, kind) in kinds {
            assert_eq!(subnet(RTF_UP | flag, plain.clone())[0].kind, kind);
        }
        assert_eq!(prefix_length(Some(&mask(8, &[255; 16])), false), Some(128));
        assert_eq!(prefix_length(None, true), Some(0));
    }
}

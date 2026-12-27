//! Other VPN software on macOS, read when a session connects and in every
//! full check. What the readings mean is decided in
//! [`mastervpn_core::other_vpn::macos`], tested on any platform. UNVERIFIED
//! on a real Mac: see the module root.
use super::{
    commands::{self, NETSTAT, run},
    dynamic_store::{self, Value},
    guard::Guard,
    net,
};
use crate::other_vpns::{LinkNames, OtherVpn, OtherVpns, Tunnel, changed, lost_tunnels, pin};
use mastervpn_core::{
    connection::model::FailureCode,
    other_vpn::{
        Detected, Link,
        macos::{self, Resolver},
    },
};
use std::io;

/// The tunnels with networks of their own, but for `own`.
async fn detect(own: &[String]) -> io::Result<Vec<Detected>> {
    let mut links: Vec<Link> = Vec::new();
    let mut routes = Vec::new();
    let uplinks = net::uplinks();
    for (family, ipv4) in [("inet", true), ("inet6", false)] {
        let listed = run(NETSTAT, &["-rn", "-f", family]).await?;
        if !listed.success {
            return Err(commands::failed("netstat", &listed));
        }
        let found = macos::listed_routes(&listed.stdout, ipv4, &uplinks)
            .ok_or_else(|| io::Error::other("a tunnel's route could not be read"))?;
        for (interface, network) in found {
            if own.contains(&interface) {
                continue;
            }
            let index = match links.iter().find(|link| link.name == interface) {
                Some(link) => link.index,
                None => {
                    let index = net::interface_index(&interface)?.get();
                    links.push(Link {
                        index,
                        name: interface,
                        tunnel: true,
                    });
                    index
                }
            };
            routes.push(macos::route(index, network));
        }
    }
    Ok(macos::detect(&links, &routes))
}

/// The DNS servers of every network service but ours, also those on `own`
/// links, and of `/etc/resolver`.
fn resolvers(own: &[String]) -> io::Result<Vec<Resolver>> {
    let text = |entry: &Value, key: &str| match entry.get(key) {
        Some(Value::Text(text)) => Some(text.clone()),
        _ => None,
    };
    let texts = |entry: &Value, key: &str| -> Vec<String> {
        entry
            .get(key)
            .map(Value::items)
            .unwrap_or_default()
            .iter()
            .filter_map(|item| match item {
                Value::Text(text) => Some(text.clone()),
                _ => None,
            })
            .collect()
    };
    let uplinks = net::uplinks();
    let mut primary = Vec::new();
    for family in ["IPv4", "IPv6"] {
        let global = dynamic_store::get(&format!("State:/Network/Global/{family}"))?;
        primary.extend(global.and_then(|global| text(&global, "PrimaryService")));
    }
    let mut found = macos::resolver_files()?;
    for key in dynamic_store::keys("(State|Setup):/Network/Service/[^/]+/DNS")? {
        let service = key.split('/').nth(3).unwrap_or_default();
        if service == net::DNS_SERVICE {
            continue;
        }
        let Some(entry) = dynamic_store::get(&key)? else {
            continue;
        };
        let mut interface = text(&entry, "InterfaceName");
        for family in ["IPv4", "IPv6"] {
            if interface.is_none() {
                let key = format!("State:/Network/Service/{service}/{family}");
                interface =
                    dynamic_store::get(&key)?.and_then(|state| text(&state, "InterfaceName"));
            }
        }
        if interface.as_ref().is_some_and(|name| own.contains(name)) {
            continue;
        }
        let servers = texts(&entry, "ServerAddresses")
            .iter()
            .filter_map(|server| server.split('%').next()?.parse().ok())
            .collect();
        let mut search = texts(&entry, "SearchDomains");
        search.extend(text(&entry, "DomainName"));
        found.extend(macos::service_resolver(
            interface,
            servers,
            texts(&entry, "SupplementalMatchDomains"),
            search,
            primary.iter().any(|name| name == service),
            &uplinks,
        ));
    }
    Ok(found)
}

fn unread(error: io::Error) -> FailureCode {
    crate::log_error!("routing", "Other VPNs could not be read: {error}");
    FailureCode::PolicyVerificationFailed
}

/// Takes the passes of kept VPNs whose interface is not among `present` out of
/// the guard. One that comes back is reachable from the next Connect.
async fn withdraw(
    others: &OtherVpns,
    present: &[Tunnel],
    guard: Option<&mut Guard>,
) -> Result<(), FailureCode> {
    let (Some(pinned), Some(guard)) = (others.pinned(), guard) else {
        return Ok(());
    };
    let lost = lost_tunnels(pinned, present);
    guard.withdraw(&lost).await.map_err(|error| {
        crate::log_error!(
            "guard",
            "A VPN that is gone could not be taken out of the guard: {error}"
        );
        FailureCode::ProtectionLost
    })
}

/// While only the guard is held: withdraws what [`check`] would. Interfaces
/// that cannot be read count as gone.
pub(super) async fn recheck(
    others: &OtherVpns,
    guard: Option<&mut Guard>,
) -> Result<(), FailureCode> {
    if guard.is_none() || others.pinned().is_none() {
        return Ok(());
    }
    let present = net::tunnels().unwrap_or_else(|error| {
        unread(error);
        Vec::new()
    });
    withdraw(others, &present, guard).await
}

/// Refuses an attempt beside a VPN that takes the Internet or answers every
/// name, before its server is looked up, and pins the other VPNs once per
/// connection. On a retry, passes of `guard` whose VPN is gone are withdrawn
/// first.
pub(super) async fn pin_found(
    others: &OtherVpns,
    guard: Option<&mut Guard>,
) -> Result<(), FailureCode> {
    let present = net::tunnels().map_err(unread)?;
    withdraw(others, &present, guard).await?;
    let found = detect(&[]).await.map_err(unread)?;
    let resolvers = resolvers(&[]).map_err(unread)?;
    if let Some(conflict) = macos::conflict(&found, &resolvers) {
        return Err(conflict.into());
    }
    if others.pinned().is_some() {
        return Ok(());
    }
    let names: Vec<LinkNames> = found
        .iter()
        .map(|vpn| {
            let (servers, domains) = macos::names(vpn, &resolvers);
            LinkNames {
                index: vpn.index,
                servers,
                domains,
            }
        })
        .collect();
    let mut pinned = pin(others.allowed(), found, &names)?;
    for vpn in &mut pinned {
        // Read before the routes: an interface made since is not pinned with
        // another's networks, but lost at the next check.
        let tunnel = present.iter().find(|now| now.interface == vpn.interface);
        vpn.generation = tunnel.and_then(|tunnel| tunnel.generation);
    }
    others.pin(pinned);
    others.log_pinned();
    Ok(())
}

/// What the guard holds for the pinned VPNs. One that went away since it was
/// pinned is only blocked.
pub(super) fn guarded(others: &OtherVpns) -> Result<Vec<OtherVpn>, FailureCode> {
    let mut pinned = others.pinned().unwrap_or_default().to_vec();
    if pinned.is_empty() {
        return Ok(pinned);
    }
    let lost = lost_tunnels(&pinned, &net::tunnels().map_err(unread)?);
    for vpn in &mut pinned {
        if lost.contains(&vpn.interface) {
            vpn.reachable = None;
        }
    }
    Ok(pinned)
}

/// Withdraws the passes of kept VPNs whose interface is gone or another, before
/// anything else. Then reports what differs from the pinned VPNs, and blocks
/// tunnels that were not there: nothing new is reachable until the next
/// connection. A conflict that would refuse Connect fails the session. `links`
/// are the session's own interfaces.
pub(super) async fn check(
    others: &OtherVpns,
    links: &[String],
    mut guard: Option<&mut Guard>,
) -> Result<(), FailureCode> {
    let Some(pinned) = others.pinned() else {
        return Ok(());
    };
    let present = net::tunnels().map_err(unread)?;
    withdraw(others, &present, guard.as_deref_mut()).await?;
    let found = detect(links).await.map_err(unread)?;
    let conflict = macos::conflict(&found, &resolvers(links).map_err(unread)?);
    let mut different = changed(pinned, &found);
    // A pass once withdrawn stays so.
    different.extend(
        pinned
            .iter()
            .filter(|vpn| {
                vpn.reachable.is_some()
                    && guard
                        .as_ref()
                        .is_some_and(|guard| !guard.permits(&vpn.interface))
            })
            .map(|vpn| vpn.interface.clone()),
    );
    others.set_changed(different);
    if let Some(guard) = guard {
        // One with the name of a pinned VPN is blocked already: the rules match
        // the name, and that VPN's passes are gone.
        let new = found
            .into_iter()
            .filter(|vpn| !pinned.iter().any(|known| known.interface == vpn.interface))
            .map(|vpn| OtherVpn {
                index: vpn.index,
                luid: 0,
                guid: String::new(),
                untrusted: false,
                generation: None,
                interface: vpn.interface,
                program: vpn.program,
                reachable: None,
                domains: Vec::new(),
            })
            .collect();
        guard.block_new(new).await.map_err(|error| {
            crate::log_error!("guard", "A new VPN could not be blocked: {error}");
            FailureCode::ProtectionLost
        })?;
    }
    conflict.map_or(Ok(()), |conflict| Err(conflict.into()))
}

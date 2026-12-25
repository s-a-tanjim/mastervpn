//! Other VPN software as the controller finds it on each platform, for the
//! map before a connection. The controller reads it again for itself.
use super::MAX_VPNS;
#[cfg(any(windows, test))]
use mastervpn_core::other_vpn::windows;
#[cfg(any(target_os = "macos", test))]
use mastervpn_core::other_vpn::{Link, macos};
#[cfg(any(windows, target_os = "macos", test))]
use mastervpn_core::{
    connection::model::FailureCode,
    model::HostOwner,
    other_vpn::{IpNet, OtherVpnProgram},
};
use mastervpn_core::{
    model::HostVpn,
    other_vpn::{Detected, MAX_PREFIXES},
};

/// The other VPNs, and whether that is all of them with all their networks.
pub(super) fn listed(found: Vec<Detected>) -> (Vec<HostVpn>, bool) {
    let whole = found.len() <= MAX_VPNS
        && found
            .iter()
            .all(|vpn| vpn.destinations.len() <= MAX_PREFIXES);
    let vpns = found
        .into_iter()
        .take(MAX_VPNS)
        .map(|vpn| HostVpn {
            interface: vpn.interface,
            program: vpn.program,
            destinations: vpn
                .destinations
                .iter()
                .take(MAX_PREFIXES)
                .map(ToString::to_string)
                .collect(),
            everything: vpn.everything,
            too_wide: vpn.too_wide,
        })
        .collect();
    (vpns, whole)
}

/// What Windows and macOS show of other VPNs.
#[cfg(any(windows, target_os = "macos", test))]
#[derive(Debug, Default)]
pub(super) struct Seen {
    pub vpns: Vec<HostVpn>,
    pub conflict: Option<FailureCode>,
    pub whole: bool,
    /// Whose each claiming name rule or given resolver is: its interface and
    /// owner.
    pub claims: Vec<Option<(String, HostOwner)>>,
}

#[cfg(any(windows, target_os = "macos", test))]
fn claim(vpn: &Detected) -> (String, HostOwner) {
    let owner = match vpn.program {
        OtherVpnProgram::Tailscale => HostOwner::Tailscale,
        OtherVpnProgram::Twingate => HostOwner::Twingate,
        OtherVpnProgram::Unknown => HostOwner::Unknown,
    };
    (vpn.interface.clone(), owner)
}

/// Only what the controller would keep reachable is listed.
#[cfg(any(windows, test))]
pub(super) fn windows(
    adapters: &[windows::Adapter],
    routes: &[(u32, IpNet)],
    rules: &windows::NameRules,
) -> Seen {
    let found = windows::find(adapters, routes, rules);
    let conflict = windows::conflict(&found, rules).map(Into::into);
    let claims = rules
        .claims()
        .iter()
        .map(|rule| {
            let owner = found
                .iter()
                .find(|found| found.keepable() && rule.belongs_to(&found.vpn))?;
            Some(claim(&owner.vpn))
        })
        .collect();
    let keepable = found
        .into_iter()
        .filter(windows::Found::keepable)
        .map(|found| found.vpn)
        .collect();
    let (vpns, whole) = listed(keepable);
    Seen {
        vpns,
        conflict,
        whole,
        claims,
    }
}

/// `routes` are those on tunnels, without the session's own.
#[cfg(any(target_os = "macos", test))]
pub(super) fn macos(routes: &[(String, IpNet)], resolvers: &[macos::Resolver]) -> Seen {
    let mut links: Vec<Link> = Vec::new();
    let routes: Vec<_> = routes
        .iter()
        .map(|(interface, network)| {
            let known = links.iter().find(|link| link.name == *interface);
            let index = known.map_or(links.len() as u32 + 1, |link| link.index);
            if known.is_none() {
                links.push(Link {
                    index,
                    name: interface.clone(),
                    tunnel: true,
                });
            }
            macos::route(index, *network)
        })
        .collect();
    let found = macos::detect(&links, &routes);
    let conflict = macos::conflict(&found, resolvers).map(Into::into);
    let claims = resolvers
        .iter()
        .map(|resolver| found.iter().find(|vpn| resolver.belongs_to(vpn)).map(claim))
        .collect();
    let (vpns, whole) = listed(found);
    Seen {
        vpns,
        conflict,
        whole,
        claims,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    #[test]
    fn windows_lists_installed_tunnels_and_what_refuses() {
        let adapter = |index, name: &str, kind, origin| windows::Adapter {
            index,
            name: name.into(),
            kind,
            origin,
            ..Default::default()
        };
        let adapters = [
            adapter(
                2,
                "Office",
                53,
                windows::Origin::Installed {
                    driver: "wireguard".into(),
                },
            ),
            adapter(3, "Dialled", 23, windows::Origin::Dialled),
            adapter(4, "Unknown", 53, windows::Origin::Unidentified),
        ];
        let routes = [
            (2, net("198.51.100.0/24")),
            (3, net("203.0.113.0/24")),
            (4, net("192.0.2.128/25")),
        ];
        let table = |stored: &[(&str, &str)]| {
            let mut rules = windows::NameRules::default();
            for (names, servers) in stored {
                let rule = windows::StoredRule {
                    version: Some(2),
                    names: Some((*names).into()),
                    servers: Some((*servers).into()),
                    options: Some(8),
                    ..Default::default()
                };
                assert!(rules.add("table", "rule", &rule));
            }
            rules
        };
        let rules = table(&[
            (".corp.example.com", "198.51.100.53"),
            (".example.net", "192.0.2.53"),
            (".example.org", "203.0.113.53"),
        ]);
        let seen = windows(&adapters, &routes, &rules);
        assert!(seen.whole && seen.conflict.is_none());
        assert_eq!(seen.vpns.len(), 1);
        assert_eq!(seen.vpns[0].interface, "Office");
        assert_eq!(seen.vpns[0].destinations, ["198.51.100.0/24"]);
        assert_eq!(
            seen.claims,
            [Some(("Office".into(), HostOwner::Unknown)), None, None]
        );
        let seen = windows(&adapters, &routes, &table(&[(".", "192.0.2.53")]));
        assert_eq!(seen.conflict, Some(FailureCode::OtherDns));
    }

    #[test]
    fn macos_lists_tunnels_by_their_routes_and_what_refuses() {
        let routes = [
            ("utun4".to_owned(), net("198.51.100.0/24")),
            ("utun5".to_owned(), net("203.0.113.0/24")),
            ("utun4".to_owned(), net("192.0.2.0/25")),
        ];
        let resolver = |domain: &str| macos::Resolver {
            interface: None,
            servers: vec!["198.51.100.53".parse().unwrap()],
            domains: vec![domain.into()],
        };
        let seen = macos(&routes, &[resolver("corp.example.com")]);
        assert_eq!(seen.vpns.len(), 2);
        assert_eq!(seen.vpns[0].destinations.len(), 2);
        assert_eq!(seen.conflict, None);
        assert_eq!(seen.claims[0].as_ref().unwrap().0, "utun4");
        let elsewhere = macos::Resolver {
            interface: Some("utun5".into()),
            ..resolver("corp.example.com")
        };
        let seen = macos(&routes, &[elsewhere]);
        assert_eq!(seen.claims[0].as_ref().unwrap().0, "utun5");
        let seen = macos(&routes, &[resolver("")]);
        assert_eq!(seen.conflict, Some(FailureCode::OtherDns));
        let all = [("utun6".to_owned(), net("0.0.0.0/0"))];
        let seen = macos(&all, &[]);
        assert_eq!(seen.conflict, Some(FailureCode::OtherVpnInternet));
        assert!(seen.vpns[0].too_wide);
    }
}

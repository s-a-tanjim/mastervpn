//! Edits of this computer's own network connections: what the desktop may
//! ask for and what the controller accepts. Everything here is data and pure
//! checks; `crates/service/src/host_network` applies it.
use crate::domain::normalize_query_name;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr};
use ts_rs::TS;

/// Connections listed, and changed at once.
pub const MAX_CONNECTIONS: usize = 16;
/// Editable static routes of one connection, per IP version.
pub const MAX_ROUTES: usize = 32;
pub const MAX_DNS_SERVERS: usize = 8;
pub const MAX_SEARCH_DOMAINS: usize = 16;
pub const MAX_METRIC: u32 = 65_535;
/// How long one unlock lasts.
pub const UNLOCK_SECONDS: u32 = 300;
/// How long an applied change waits to be kept before it is reverted.
pub const KEEP_SECONDS: u32 = 30;

/// Longer than any address, network or hostname.
const MAX_TEXT: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostStaticRoute {
    /// A CIDR network.
    pub destination: String,
    /// Absent for a network reached on the link itself.
    pub gateway: Option<String>,
    /// Absent for the connection's own.
    pub metric: Option<u32>,
}

/// The settings of one connection and IP version that can be edited.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostIpEdit {
    pub routes: Vec<HostStaticRoute>,
    /// Never used for the default route.
    pub never_default: bool,
    /// The lowest wins among connections with a default route.
    pub metric: Option<u32>,
    pub dns_servers: Vec<String>,
    /// DNS servers the network announces are ignored.
    pub ignore_auto_dns: bool,
    pub search_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostIpSettings {
    pub values: HostIpEdit,
    /// Routes with options MasterVPN does not edit; always kept.
    pub fixed_routes: Vec<HostStaticRoute>,
    /// A gateway is configured by hand, which NetworkManager drops when the
    /// connection is never used for the default route.
    pub fixed_gateway: bool,
}

/// An active connection whose settings can be edited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostConnection {
    pub id: String,
    pub name: String,
    pub interface: String,
    /// Absent while the connection has no such addresses to configure.
    pub ipv4: Option<HostIpSettings>,
    pub ipv6: Option<HostIpSettings>,
}

/// The wanted settings of one connection; an absent part stays as it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostConnectionChange {
    pub id: String,
    pub ipv4: Option<HostIpEdit>,
    pub ipv6: Option<HostIpEdit>,
}

/// What an unlocked desktop sees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostEditState {
    /// Seconds until editing locks by itself.
    pub unlocked_seconds: u32,
    pub connections: Vec<HostConnection>,
    /// Connections were left out: over a limit, or not readable.
    pub incomplete: bool,
    pub pending: Option<PendingHostEdit>,
    /// The settings from before the first edit are saved.
    pub restorable: bool,
    /// Names of connections the last restore could not put back.
    pub not_restored: Vec<String>,
}

/// An applied change that reverts by itself unless it is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PendingHostEdit {
    pub id: String,
    /// 0 while reverting.
    pub seconds: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum HostEditField {
    /// A static route, or its destination.
    Route,
    RouteGateway,
    RouteMetric,
    NeverDefault,
    Metric,
    DnsServers,
    IgnoreAutoDns,
    SearchDomains,
}

/// One line of the review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostEditRow {
    pub connection: String,
    pub ipv6: bool,
    pub field: HostEditField,
    /// A route's network.
    pub destination: Option<String>,
    /// Absent where nothing is set.
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum HostEditReason {
    /// Not a network, address, metric or hostname of this IP version.
    Invalid,
    /// Loopback, link-local, multicast or another range with its own meaning.
    Reserved,
    /// A default route, or a large part of one.
    DefaultRoute,
    /// The gateway is not in a network of this connection.
    NotOnLink,
    Duplicate,
    TooMany,
    /// See `HostIpSettings::fixed_gateway`.
    FixedGateway,
    /// The connection is gone, inactive, or not one that can be edited.
    NotEditable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostEditProblem {
    /// The connection's ID.
    pub connection: String,
    pub ipv6: bool,
    /// Absent when the connection itself is the problem.
    pub field: Option<HostEditField>,
    /// Which entry of a list.
    pub index: Option<u32>,
    pub reason: HostEditReason,
}

/// What an edit would change, or why it cannot be applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostEditPreview {
    /// Applies exactly these rows, once. Absent when there are problems or
    /// nothing changes.
    pub review: Option<String>,
    pub rows: Vec<HostEditRow>,
    pub problems: Vec<HostEditProblem>,
}

/// A refusal within one connection's settings of one IP version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub field: HostEditField,
    pub index: Option<u32>,
    pub reason: HostEditReason,
}

/// `edit` in canonical spelling, checked against the connection's `current`
/// settings and its `addresses`. An entry the connection already has passes
/// as it is, so a setting this version would not add can still be kept.
pub fn validate(
    edit: &HostIpEdit,
    current: &HostIpSettings,
    ipv6: bool,
    addresses: &[IpNet],
) -> Result<HostIpEdit, Vec<Refusal>> {
    let mut refused = Vec::new();
    let mut refuse = |field, index: Option<usize>, reason| {
        refused.push(Refusal {
            field,
            index: index.and_then(|index| u32::try_from(index).ok()),
            reason,
        });
    };
    let had = &current.values;
    let mut checked = HostIpEdit {
        never_default: edit.never_default,
        metric: edit.metric,
        ignore_auto_dns: edit.ignore_auto_dns,
        ..HostIpEdit::default()
    };

    if edit.routes.len() > MAX_ROUTES.max(had.routes.len()) {
        refuse(HostEditField::Route, None, HostEditReason::TooMany);
    } else {
        for (index, route) in edit.routes.iter().enumerate() {
            let route = if had.routes.contains(route) {
                Ok(route.clone())
            } else {
                static_route(route, ipv6, addresses)
            };
            let same = |other: &HostStaticRoute, route: &HostStaticRoute| {
                other.destination == route.destination && other.metric == route.metric
            };
            // As often as the connection already has it.
            let kept = |route: &HostStaticRoute| {
                let times = |routes: &[HostStaticRoute]| {
                    routes.iter().filter(|other| *other == route).count()
                };
                times(&checked.routes) < times(&had.routes)
            };
            match route {
                Ok(route)
                    if !kept(&route)
                        && checked
                            .routes
                            .iter()
                            .chain(&current.fixed_routes)
                            .any(|other| same(other, &route)) =>
                {
                    refuse(HostEditField::Route, Some(index), HostEditReason::Duplicate);
                }
                Ok(route) => checked.routes.push(route),
                Err((field, reason)) => refuse(field, Some(index), reason),
            }
        }
    }
    if edit.never_default && !had.never_default && current.fixed_gateway {
        refuse(
            HostEditField::NeverDefault,
            None,
            HostEditReason::FixedGateway,
        );
    }
    if edit.metric != had.metric && edit.metric.is_some_and(|metric| !valid_metric(metric)) {
        refuse(HostEditField::Metric, None, HostEditReason::Invalid);
    }
    checked.dns_servers = list(
        &edit.dns_servers,
        &had.dns_servers,
        MAX_DNS_SERVERS,
        |text| dns_server(text, ipv6),
        |index, reason| refuse(HostEditField::DnsServers, index, reason),
    );
    checked.search_domains = list(
        &edit.search_domains,
        &had.search_domains,
        MAX_SEARCH_DOMAINS,
        |text| {
            (text.len() <= MAX_TEXT && text.parse::<IpAddr>().is_err())
                .then(|| normalize_query_name(text))
                .flatten()
                .ok_or(HostEditReason::Invalid)
        },
        |index, reason| refuse(HostEditField::SearchDomains, index, reason),
    );
    if refused.is_empty() {
        Ok(checked)
    } else {
        Err(refused)
    }
}

fn list(
    wanted: &[String],
    had: &[String],
    limit: usize,
    read: impl Fn(&str) -> Result<String, HostEditReason>,
    mut refuse: impl FnMut(Option<usize>, HostEditReason),
) -> Vec<String> {
    let mut checked = Vec::new();
    if wanted.len() > limit.max(had.len()) {
        refuse(None, HostEditReason::TooMany);
        return checked;
    }
    for (index, text) in wanted.iter().enumerate() {
        let entry = if had.contains(text) {
            Ok(text.clone())
        } else {
            read(text)
        };
        match entry {
            Ok(entry) if checked.contains(&entry) => {
                refuse(Some(index), HostEditReason::Duplicate);
            }
            Ok(entry) => checked.push(entry),
            Err(reason) => refuse(Some(index), reason),
        }
    }
    checked
}

fn valid_metric(metric: u32) -> bool {
    (1..=MAX_METRIC).contains(&metric)
}

fn static_route(
    route: &HostStaticRoute,
    ipv6: bool,
    addresses: &[IpNet],
) -> Result<HostStaticRoute, (HostEditField, HostEditReason)> {
    let destination = |reason| (HostEditField::Route, reason);
    let network: IpNet = Some(&route.destination)
        .filter(|text| text.len() <= MAX_TEXT)
        .and_then(|text| text.parse().ok())
        .ok_or(destination(HostEditReason::Invalid))?;
    if network.addr().is_ipv6() != ipv6 || network != network.trunc() {
        return Err(destination(HostEditReason::Invalid));
    }
    // An eighth of the Internet and more belongs to the default route, which
    // has settings of its own.
    let broadest = if ipv6 { 7 } else { 4 };
    if network.prefix_len() < broadest {
        return Err(destination(HostEditReason::DefaultRoute));
    }
    if reserved(network) {
        return Err(destination(HostEditReason::Reserved));
    }
    if route.metric.is_some_and(|metric| !valid_metric(metric)) {
        return Err((HostEditField::RouteMetric, HostEditReason::Invalid));
    }
    let gateway = route
        .gateway
        .as_deref()
        .map(|text| gateway(text, ipv6, addresses))
        .transpose()
        .map_err(|reason| (HostEditField::RouteGateway, reason))?;
    Ok(HostStaticRoute {
        destination: network.to_string(),
        gateway: gateway.map(|gateway| gateway.to_string()),
        metric: route.metric,
    })
}

fn address(text: &str, ipv6: bool) -> Result<IpAddr, HostEditReason> {
    Some(text)
        .filter(|text| text.len() <= MAX_TEXT)
        .and_then(|text| text.parse::<IpAddr>().ok())
        .filter(|address| address.is_ipv6() == ipv6)
        .ok_or(HostEditReason::Invalid)
}

fn gateway(text: &str, ipv6: bool, addresses: &[IpNet]) -> Result<IpAddr, HostEditReason> {
    let gateway = address(text, ipv6)?;
    let own = |net: &&IpNet| net.addr().is_ipv6() == ipv6;
    // Every IPv6 link reaches its routers at their link-local addresses.
    let link_local = matches!(gateway, IpAddr::V6(v6) if is_link_local(v6));
    if link_local && addresses.iter().any(|net| own(&net)) {
        return Ok(gateway);
    }
    if reserved(IpNet::from(gateway)) {
        return Err(HostEditReason::Reserved);
    }
    let on_link = addresses.iter().filter(own).any(|net| {
        let whole = net.max_prefix_len() - net.prefix_len() < 2;
        net.contains(&gateway) && (ipv6 || whole || gateway != net.broadcast())
            // The first address of a larger network is the network itself.
            && (whole || gateway != net.network())
    });
    let ours = addresses.iter().any(|net| net.addr() == gateway);
    if on_link && !ours {
        Ok(gateway)
    } else {
        Err(HostEditReason::NotOnLink)
    }
}

fn dns_server(text: &str, ipv6: bool) -> Result<String, HostEditReason> {
    let server = address(text, ipv6)?;
    if reserved(IpNet::from(server)) {
        return Err(HostEditReason::Reserved);
    }
    Ok(server.to_string())
}

fn is_link_local(address: Ipv6Addr) -> bool {
    address.segments()[0] & 0xffc0 == 0xfe80
}

/// Whether `network` touches a range no static route, gateway or DNS server
/// belongs in: "this network", loopback, link-local, multicast and beyond,
/// and IPv6's unspecified and IPv4-mapped addresses.
fn reserved(network: IpNet) -> bool {
    [
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/3",
        "::/8",
        "fe80::/10",
        "ff00::/8",
    ]
    .iter()
    .filter_map(|range| range.parse::<IpNet>().ok())
    .any(|range| range.contains(&network) || network.contains(&range))
}

fn text(values: &[String]) -> Option<String> {
    (!values.is_empty()).then(|| values.join(", "))
}

fn flag(value: bool) -> Option<String> {
    Some(if value { "Yes" } else { "No" }.into())
}

fn path(route: &HostStaticRoute, interface: &str) -> String {
    let mut path = match &route.gateway {
        Some(gateway) => format!("{interface} · {gateway}"),
        None => interface.to_owned(),
    };
    if let Some(metric) = route.metric {
        path.push_str(&format!(" · metric {metric}"));
    }
    path
}

/// The review of one IP version's edit: a line per setting that differs.
pub fn rows(
    connection: &str,
    interface: &str,
    ipv6: bool,
    before: &HostIpEdit,
    after: &HostIpEdit,
) -> Vec<HostEditRow> {
    let row = |field, destination, before, after| HostEditRow {
        connection: connection.to_owned(),
        ipv6,
        field,
        destination,
        before,
        after,
    };
    let mut rows = Vec::new();
    let mut destinations: Vec<&String> = Vec::new();
    for route in before.routes.iter().chain(&after.routes) {
        if !destinations.contains(&&route.destination) {
            destinations.push(&route.destination);
        }
    }
    for destination in destinations {
        let paths = |edit: &HostIpEdit| {
            let found: Vec<String> = edit
                .routes
                .iter()
                .filter(|route| route.destination == *destination)
                .map(|route| path(route, interface))
                .collect();
            text(&found)
        };
        rows.push(row(
            HostEditField::Route,
            Some(destination.clone()),
            paths(before),
            paths(after),
        ));
    }
    let metric = |edit: &HostIpEdit| edit.metric.map(|metric| metric.to_string());
    rows.extend([
        row(
            HostEditField::NeverDefault,
            None,
            flag(before.never_default),
            flag(after.never_default),
        ),
        row(HostEditField::Metric, None, metric(before), metric(after)),
        row(
            HostEditField::DnsServers,
            None,
            text(&before.dns_servers),
            text(&after.dns_servers),
        ),
        row(
            HostEditField::IgnoreAutoDns,
            None,
            flag(before.ignore_auto_dns),
            flag(after.ignore_auto_dns),
        ),
        row(
            HostEditField::SearchDomains,
            None,
            text(&before.search_domains),
            text(&after.search_domains),
        ),
    ]);
    rows.retain(|row| row.before != row.after);
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(destination: &str, gateway: Option<&str>) -> HostStaticRoute {
        HostStaticRoute {
            destination: destination.into(),
            gateway: gateway.map(Into::into),
            metric: None,
        }
    }

    fn current() -> HostIpSettings {
        HostIpSettings {
            values: HostIpEdit::default(),
            fixed_routes: Vec::new(),
            fixed_gateway: false,
        }
    }

    const V4: &[&str] = &["192.0.2.20/24"];
    const V6: &[&str] = &["2001:db8:1::20/64"];

    fn check(
        edit: &HostIpEdit,
        current: &HostIpSettings,
        ipv6: bool,
    ) -> Result<HostIpEdit, Vec<Refusal>> {
        let addresses: Vec<IpNet> = V4
            .iter()
            .chain(V6)
            .map(|net| net.parse().unwrap())
            .collect();
        validate(edit, current, ipv6, &addresses)
    }

    fn refusal(edit: HostIpEdit, ipv6: bool) -> (HostEditField, Option<u32>, HostEditReason) {
        let refused = check(&edit, &current(), ipv6).unwrap_err();
        assert_eq!(refused.len(), 1, "{refused:?}");
        (refused[0].field, refused[0].index, refused[0].reason)
    }

    #[test]
    fn routes_are_real_networks_beside_the_default_route() {
        use HostEditReason::*;
        for (destination, ipv6, reason) in [
            ("", false, Invalid),
            ("198.51.100.0", false, Invalid),
            ("198.51.100.7/24", false, Invalid),
            ("198.51.100.0/33", false, Invalid),
            ("2001:db8:2::/48", false, Invalid),
            ("198.51.100.0/24", true, Invalid),
            ("0.0.0.0/0", false, DefaultRoute),
            ("128.0.0.0/1", false, DefaultRoute),
            ("::/0", true, DefaultRoute),
            ("2000::/3", true, DefaultRoute),
            ("127.0.0.0/8", false, Reserved),
            ("169.254.7.0/24", false, Reserved),
            ("224.0.0.0/4", false, Reserved),
            ("255.255.255.255/32", false, Reserved),
            ("fe80::/64", true, Reserved),
            ("ff02::/16", true, Reserved),
            ("::1/128", true, Reserved),
        ] {
            let edit = HostIpEdit {
                routes: vec![route(destination, None)],
                ..Default::default()
            };
            assert_eq!(
                refusal(edit, ipv6),
                (HostEditField::Route, Some(0), reason),
                "{destination}"
            );
        }
        let long = HostIpEdit {
            routes: vec![route(&"1".repeat(10_000), None)],
            ..Default::default()
        };
        assert_eq!(refusal(long, false).2, Invalid);
    }

    #[test]
    fn a_gateway_is_another_address_on_the_connections_own_link() {
        use HostEditReason::*;
        for (gateway, ipv6, reason) in [
            ("router.example.com", false, Invalid),
            ("2001:db8:1::1", false, Invalid),
            ("198.51.100.1", false, NotOnLink),
            // This computer, the network and its broadcast address.
            ("192.0.2.20", false, NotOnLink),
            ("192.0.2.0", false, NotOnLink),
            ("192.0.2.255", false, NotOnLink),
            ("127.0.0.1", false, Reserved),
            ("224.0.0.1", false, Reserved),
            ("2001:db8:2::1", true, NotOnLink),
            ("ff02::2", true, Reserved),
        ] {
            let destination = if ipv6 {
                "2001:db8:7::/48"
            } else {
                "198.51.100.0/24"
            };
            let edit = HostIpEdit {
                routes: vec![route(destination, Some(gateway))],
                ..Default::default()
            };
            assert_eq!(
                refusal(edit, ipv6),
                (HostEditField::RouteGateway, Some(0), reason),
                "{gateway}"
            );
        }
        for (gateway, ipv6) in [
            ("192.0.2.1", false),
            ("2001:db8:1::1", true),
            ("fe80::1", true),
        ] {
            let destination = if ipv6 {
                "2001:db8:7::/48"
            } else {
                "198.51.100.0/24"
            };
            let edit = HostIpEdit {
                routes: vec![route(destination, Some(gateway))],
                ..Default::default()
            };
            assert_eq!(check(&edit, &current(), ipv6), Ok(edit), "{gateway}");
        }
        // Without an address of its own, a connection reaches no gateway.
        let edit = HostIpEdit {
            routes: vec![route("2001:db8:7::/48", Some("fe80::1"))],
            ..Default::default()
        };
        let only_v4 = ["192.0.2.20/24".parse().unwrap()];
        assert!(validate(&edit, &current(), true, &only_v4).is_err());
    }

    #[test]
    fn counts_metrics_and_repeats_are_bounded() {
        use HostEditReason::*;
        let many = |count: usize| HostIpEdit {
            routes: (0..count)
                .map(|n| route(&format!("10.{n}.0.0/16"), None))
                .collect(),
            ..Default::default()
        };
        assert!(check(&many(MAX_ROUTES), &current(), false).is_ok());
        assert_eq!(
            refusal(many(MAX_ROUTES + 1), false),
            (HostEditField::Route, None, TooMany)
        );
        let twice = HostIpEdit {
            routes: vec![
                route("10.1.0.0/16", None),
                route("10.1.0.0/16", Some("192.0.2.1")),
            ],
            ..Default::default()
        };
        assert_eq!(refusal(twice, false).1, Some(1));
        for metric in [0, MAX_METRIC + 1, u32::MAX] {
            let edit = HostIpEdit {
                metric: Some(metric),
                ..Default::default()
            };
            assert_eq!(refusal(edit, false).0, HostEditField::Metric);
            let mut routed = many(1);
            routed.routes[0].metric = Some(metric);
            assert_eq!(refusal(routed, false).0, HostEditField::RouteMetric);
        }
        let servers = |count: usize| HostIpEdit {
            dns_servers: (1..=count).map(|n| format!("203.0.113.{n}")).collect(),
            ..Default::default()
        };
        assert!(check(&servers(MAX_DNS_SERVERS), &current(), false).is_ok());
        assert_eq!(refusal(servers(MAX_DNS_SERVERS + 1), false).2, TooMany);
    }

    #[test]
    fn dns_servers_are_unicast_and_search_domains_are_hostnames() {
        for server in [
            "dns.example.com",
            "127.0.0.53",
            "127.77.1.1",
            "0.0.0.0",
            "239.1.1.1",
            "2001:db8::53",
            "203.0.113.53#dns.example.com",
            "203.0.113.53\nnameserver 198.51.100.1",
        ] {
            let edit = HostIpEdit {
                dns_servers: vec![server.into()],
                ..Default::default()
            };
            assert_eq!(
                refusal(edit, false).0,
                HostEditField::DnsServers,
                "{server}"
            );
        }
        for domain in [
            "",
            ".",
            "~.",
            "~example.com",
            "*.example.com",
            "exa mple.com",
            "-a.example.com",
            "a_b.example.com",
            "192.0.2.1",
            "example.com\u{202e}",
        ] {
            let edit = HostIpEdit {
                search_domains: vec![domain.into()],
                ..Default::default()
            };
            assert_eq!(
                refusal(edit, false).0,
                HostEditField::SearchDomains,
                "{domain}"
            );
        }
        let edit = HostIpEdit {
            search_domains: vec!["Corp.Example.COM.".into(), "lan".into()],
            ..Default::default()
        };
        assert_eq!(
            check(&edit, &current(), false).unwrap().search_domains,
            ["corp.example.com", "lan"]
        );
    }

    #[test]
    fn what_the_connection_already_has_can_stay_but_not_be_added() {
        let odd = HostIpEdit {
            routes: vec![route("0.0.0.0/1", Some("198.51.100.1"))],
            metric: Some(MAX_METRIC + 9),
            dns_servers: vec!["203.0.113.53#dns.example.com".into()],
            search_domains: vec!["~.".into()],
            ..Default::default()
        };
        let has = HostIpSettings {
            values: odd.clone(),
            ..current()
        };
        assert_eq!(check(&odd, &has, false), Ok(odd.clone()));
        assert_eq!(check(&odd, &current(), false).unwrap_err().len(), 4);
    }

    #[test]
    fn a_route_the_connection_already_has_is_not_added_again() {
        let had = |count| HostIpSettings {
            values: HostIpEdit {
                routes: vec![route("10.1.0.0/16", None); count],
                ..Default::default()
            },
            ..current()
        };
        let twice = had(2).values;
        assert_eq!(check(&twice, &had(2), false).unwrap(), twice);
        let refused = check(&twice, &had(1), false).unwrap_err();
        assert_eq!(
            refused,
            [Refusal {
                field: HostEditField::Route,
                index: Some(1),
                reason: HostEditReason::Duplicate,
            }]
        );
    }

    #[test]
    fn a_fixed_gateway_and_fixed_routes_are_not_overridden() {
        let edit = HostIpEdit {
            never_default: true,
            ..Default::default()
        };
        let fixed = HostIpSettings {
            fixed_gateway: true,
            fixed_routes: vec![route("10.1.0.0/16", None)],
            ..current()
        };
        assert_eq!(
            check(&edit, &fixed, false).unwrap_err()[0].reason,
            HostEditReason::FixedGateway
        );
        assert!(check(&edit, &current(), false).is_ok());
        let covered = HostIpEdit {
            routes: vec![route("10.1.0.0/16", Some("192.0.2.1"))],
            ..Default::default()
        };
        assert_eq!(
            check(&covered, &fixed, false).unwrap_err()[0].reason,
            HostEditReason::Duplicate
        );
    }

    #[test]
    fn the_review_lists_only_what_differs() {
        let before = HostIpEdit {
            routes: vec![
                route("10.1.0.0/16", Some("192.0.2.1")),
                route("10.2.0.0/16", None),
            ],
            metric: Some(100),
            ..Default::default()
        };
        let mut after = before.clone();
        after.routes.remove(0);
        after.routes.push(HostStaticRoute {
            metric: Some(50),
            ..route("10.3.0.0/16", Some("192.0.2.2"))
        });
        after.metric = None;
        after.never_default = true;
        let found: Vec<_> = rows("Office", "eth0", false, &before, &after)
            .into_iter()
            .map(|row| (row.field, row.destination, row.before, row.after))
            .collect();
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(
            found,
            [
                (
                    HostEditField::Route,
                    some("10.1.0.0/16"),
                    some("eth0 · 192.0.2.1"),
                    None
                ),
                (
                    HostEditField::Route,
                    some("10.3.0.0/16"),
                    None,
                    some("eth0 · 192.0.2.2 · metric 50")
                ),
                (HostEditField::NeverDefault, None, some("No"), some("Yes")),
                (HostEditField::Metric, None, some("100"), None),
            ]
        );
        assert!(rows("Office", "eth0", false, &before, &before).is_empty());
    }
}

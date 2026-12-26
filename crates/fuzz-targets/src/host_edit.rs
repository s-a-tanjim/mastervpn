use ipnet::IpNet;
use mastervpn_core::{
    domain::normalize_query_name,
    host_edit::{
        HostIpEdit, HostIpSettings, MAX_DNS_SERVERS, MAX_METRIC, MAX_ROUTES, MAX_SEARCH_DOMAINS,
        rows, validate,
    },
};
use std::net::IpAddr;

/// The entries of `checked` that the connection did not have.
fn added<'a, T: PartialEq>(checked: &'a [T], had: &'a [T]) -> impl Iterator<Item = &'a T> {
    checked.iter().filter(|entry| !had.contains(entry))
}

fn assert_usable(address: IpAddr, ipv6: bool) {
    assert_eq!(address.is_ipv6(), ipv6);
    assert!(!address.is_unspecified() && !address.is_loopback() && !address.is_multicast());
}

/// Input: the wanted settings of one connection and IP version, as the JSON
/// array `[ipv6, addresses, current settings, wanted settings]`.
pub fn host_edit(data: &[u8]) -> bool {
    let Ok((ipv6, addresses, current, edit)) =
        serde_json::from_slice::<(bool, Vec<String>, HostIpSettings, HostIpEdit)>(data)
    else {
        return false;
    };
    let Ok(addresses) = addresses
        .iter()
        .map(|address| address.parse())
        .collect::<Result<Vec<IpNet>, _>>()
    else {
        return false;
    };
    let had = &current.values;
    let checked = match validate(&edit, &current, ipv6, &addresses) {
        Ok(checked) => checked,
        Err(refused) => {
            assert!(!refused.is_empty());
            return false;
        }
    };
    // What was reviewed passes again unchanged.
    assert_eq!(
        validate(&checked, &current, ipv6, &addresses).as_ref(),
        Ok(&checked)
    );
    assert!(checked.routes.len() <= MAX_ROUTES.max(had.routes.len()));
    assert!(checked.dns_servers.len() <= MAX_DNS_SERVERS.max(had.dns_servers.len()));
    assert!(checked.search_domains.len() <= MAX_SEARCH_DOMAINS.max(had.search_domains.len()));
    for route in added(&checked.routes, &had.routes) {
        let network: IpNet = route.destination.parse().unwrap();
        assert_eq!(network, network.trunc());
        assert!(network.prefix_len() >= if ipv6 { 7 } else { 4 });
        assert_usable(network.addr(), ipv6);
        assert!(
            route
                .metric
                .is_none_or(|metric| (1..=MAX_METRIC).contains(&metric))
        );
        if let Some(gateway) = &route.gateway {
            let gateway: IpAddr = gateway.parse().unwrap();
            assert_usable(gateway, ipv6);
            assert!(addresses.iter().all(|address| address.addr() != gateway));
        }
        let times = checked.routes.iter().filter(|other| *other == route);
        assert_eq!(times.count(), 1);
    }
    for server in added(&checked.dns_servers, &had.dns_servers) {
        assert_usable(server.parse().unwrap(), ipv6);
    }
    for domain in added(&checked.search_domains, &had.search_domains) {
        assert_eq!(normalize_query_name(domain).as_ref(), Some(domain));
    }
    assert!(
        checked.metric == had.metric
            || checked
                .metric
                .is_none_or(|metric| (1..=MAX_METRIC).contains(&metric))
    );
    let review = rows("Office", "eth0", ipv6, had, &checked);
    assert!(review.iter().all(|row| row.before != row.after));
    assert!(checked != *had || review.is_empty());
    true
}

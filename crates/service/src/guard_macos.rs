//! The macOS guard's pure parts: the session's pf anchor as text and what is
//! read from pf's listings. Compiled for tests on every host; loading it is
//! `macos::guard`.
//!
//! NOT YET RUN on a Mac: the tunnel address rules, the block of what arrives
//! through the tunnel and the state bound to it, see [`write_tunnel_rules`]; the stateless passes outside it, see
//! [`render`]; and what is taken from a saved anchor, see [`without_tunnels`]
//! and [`hosts_with_state`].
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
use crate::names::darwin::{DIRECT_TABLE, DNS_TABLE, TUNNEL_TABLE};
use crate::other_vpns::OtherVpn;
use ipnet::IpNet;
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    net::{IpAddr, SocketAddr},
};

pub(crate) mod left;
/// Its sockets are Unix ones; Windows compiles this module for its tests only.
#[cfg(unix)]
pub(crate) mod sign_in;

/// Addresses of the sign-in page's sites, open on TCP 443 during a sign-in.
pub(crate) const SIGN_IN_TABLE: &str = "pyxis_sign_in";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    /// Everything not carried by the tunnel is blocked.
    Full,
    /// Only the selected destinations are blocked off-tunnel.
    Protected(Vec<IpNet>),
}

#[derive(Clone, Debug)]
pub(crate) struct Policy {
    pub scope: Scope,
    /// Peer endpoints, reachable on the physical network over UDP.
    pub endpoints: Vec<SocketAddr>,
    /// Servers reached over TCP: OpenVPN over TCP, PPTP's control
    /// channel, SSTP.
    pub tcp_endpoints: Vec<SocketAddr>,
    /// Hosts that GRE may reach (a PPTP server's data channel).
    pub gre: Vec<IpAddr>,
    /// Hosts that ESP may reach unencapsulated (an L2TP server's IPsec).
    pub esp: Vec<IpAddr>,
    /// Local networks the user left off the tunnel.
    pub local: Vec<IpNet>,
    /// Resolver ports are blocked off the tunnel, before the local networks
    /// are passed, so a LAN resolver cannot answer: the tunnel has DNS.
    pub block_dns: bool,
    /// Learned addresses kept in pf tables, for name rules and split DNS.
    pub names: Option<Names>,
    /// Other VPNs' tunnels: nothing but the networks and DNS servers of a
    /// reachable one leaves through them.
    pub others: Vec<OtherVpn>,
    /// The session's resolvers inside another VPN's networks, known once the
    /// tunnel is up: only DNS reaches them through it.
    pub dns_only: Vec<IpAddr>,
    /// The other end of the tunnel may connect to this Mac.
    pub incoming: bool,
}

impl Policy {
    /// Takes the passes of other VPNs' `links` away for good; what blocks them
    /// stays. Whether there were any.
    pub(crate) fn close(&mut self, links: &BTreeSet<String>) -> bool {
        let mut closed = false;
        for vpn in &mut self.others {
            if links.contains(&vpn.interface) {
                closed |= vpn.reachable.take().is_some();
            }
        }
        closed
    }
}

/// The forwarder's tables: tunnel-ruled addresses are blocked off the tunnel,
/// direct-ruled ones pass outside it, and with `split` root (the controller's
/// forwarder) may ask the DNS servers outside the tunnel: this computer's own
/// and those of resolvers the user added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Names {
    pub split: bool,
}

/// A link the session's traffic takes, once it is up, and the addresses the
/// tunnel gave it: a utun, or the ppp link of an L2TP service. charon may
/// give each address family a utun of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tunnel {
    pub interface: String,
    pub addresses: Vec<IpAddr>,
}

impl Tunnel {
    /// Each interface once, with the addresses it holds.
    pub(crate) fn of_links(links: &[(String, IpAddr)]) -> Vec<Self> {
        let mut tunnels: Vec<Self> = Vec::new();
        for (interface, address) in links {
            match tunnels.iter_mut().find(|held| held.interface == *interface) {
                Some(held) => held.addresses.push(*address),
                None => tunnels.push(Self {
                    interface: interface.clone(),
                    addresses: vec![*address],
                }),
            }
        }
        tunnels
    }
}

/// Everything the anchor is made of at one moment.
#[derive(Clone, Copy)]
pub(crate) struct Anchor<'a> {
    pub policy: &'a Policy,
    /// The only user whose connections reach `tcp_endpoints`: the one an
    /// engine's unprivileged helper runs as. It reaches nothing else but
    /// loopback. `None` lets any process.
    pub user: Option<&'a str>,
    /// The session's own links, from before they have an address.
    pub tunnels: &'a [Tunnel],
    /// Whether anything leaves through `tunnels` yet.
    pub permitted: bool,
    /// A web sign-in's window is open.
    pub sign_in: bool,
}

/// Classic DNS, DNS over TLS, multicast DNS and LLMNR, as on Linux and
/// Windows. Only Bonjour's own groups are passed, and only with local access.
const DNS_PORTS: &str = "{ 53 853 5353 5355 }";

/// Bonjour's link-local multicast groups (mDNS).
const MDNS_V4: &str = "224.0.0.251";
const MDNS_V6: &str = "ff02::fb";

pub(crate) fn family(network: &IpNet) -> &'static str {
    family_of(network.addr())
}

fn family_of(address: IpAddr) -> &'static str {
    if address.is_ipv4() { "inet" } else { "inet6" }
}

/// Other VPNs' tunnels. pf cannot tell a program, so another VPN's own
/// packets outside the tunnel get no pass: `user 0` would open every process
/// of root's.
fn write_other_vpn_rules(rules: &mut String, others: &[OtherVpn]) {
    for vpn in others {
        let interface = &vpn.interface;
        let _ = writeln!(
            rules,
            "block drop out quick on {interface} proto {{ udp tcp }} to any port {DNS_PORTS}"
        );
        for network in vpn.reachable.iter().flat_map(|open| &open.networks) {
            let _ = writeln!(
                rules,
                "pass out quick on {interface} {} to {network} no state",
                family(network)
            );
        }
        let _ = writeln!(rules, "block drop out quick on {interface} all");
    }
}

/// How each pass on the session's own links ends, and no other.
const TUNNEL_STATE: &str = "keep state (if-bound)";

const LOOPBACK: &str = "pass quick on lo0 all no state";

/// Loopback, DHCP and IPv6 neighbour discovery: always allowed.
pub(crate) fn write_basic_rules(rules: &mut String) {
    let _ = writeln!(rules, "{LOOPBACK}");
    write_link_rules(rules);
}

/// The TCP servers, and for `user` that nothing else of its leaves, whatever
/// is routed into the tunnel. pf knows the user of TCP and UDP only, so its
/// pings are like anyone's.
fn write_tcp_endpoints(rules: &mut String, endpoints: &[SocketAddr], user: Option<&str>) {
    // pfctl refuses the anchor when there is no such user.
    let of = user.map(|user| format!(" user {user}")).unwrap_or_default();
    for endpoint in endpoints {
        let _ = writeln!(
            rules,
            "pass out quick {} proto tcp to {} port {}{of}",
            family_of(endpoint.ip()),
            endpoint.ip(),
            endpoint.port()
        );
    }
    if user.is_some() {
        let _ = writeln!(rules, "block drop out quick proto {{ udp tcp }} all{of}");
    }
}

fn write_link_rules(rules: &mut String) {
    // Without DHCP the lease lapses and the physical link is lost.
    let _ = writeln!(
        rules,
        "pass out quick inet proto udp from any port 68 to any port 67 no state"
    );
    let _ = writeln!(
        rules,
        "pass out quick inet6 proto udp from any port 546 to any port 547 no state"
    );
    // IPv6 needs neighbour and router discovery on the link to work at all.
    let _ = writeln!(
        rules,
        "pass out quick inet6 proto icmp6 icmp6-type {{ routersol, neighbrsol, neighbradv }} no state"
    );
}

/// With local network access the user wants the LAN, which on a Mac means
/// Bonjour: AirPlay, AirPrint and `.local` names. Only mDNS to its groups
/// passes, for each family `local` has; unicast DNS, DoT and LLMNR stay
/// blocked. Without local access, discovered services would be unreachable,
/// so mDNS stays blocked.
pub(crate) fn write_bonjour_rules(rules: &mut String, local: &[IpNet]) {
    for (ipv4, group) in [(true, MDNS_V4), (false, MDNS_V6)] {
        if local.iter().any(|network| network.addr().is_ipv4() == ipv4) {
            let family = if ipv4 { "inet" } else { "inet6" };
            let _ = writeln!(
                rules,
                "pass out quick {family} proto udp to {group} port 5353 no state"
            );
        }
    }
}

/// Has fragments that arrive on the session's own links put together: pf finds
/// no state for one, so [`write_tunnel_rules`] would drop every reply that comes
/// in parts. pf takes these rules only before all others.
fn write_reassembly(rules: &mut String, tunnels: &[Tunnel]) {
    for Tunnel { interface, .. } in tunnels {
        let _ = writeln!(rules, "scrub in on {interface} all fragment reassemble");
    }
}

/// The session's own links. Nobody on another link reaches a tunnel address
/// (CVE-2019-14899): a packet for it that arrives elsewhere is dropped. The
/// host's own traffic to it passes, over lo0 by the basic rules before these
/// and over the tunnel as its own link.
///
/// Nothing that begins at the other end of the tunnel comes in: no connection,
/// nothing to forward, no router advertisement. Replies and the ICMP errors for
/// what this Mac sent fit the state its packets made, which pf looks for before
/// it evaluates rules. A floating state matches on any link, so the tunnel's
/// states are bound to it, or a packet forged to fit an open connection would
/// never meet the block of its address.
///
/// With `incoming`, TCP, UDP and pings for the tunnel's own addresses come in as
/// well once it is permitted.
fn write_tunnel_rules(rules: &mut String, tunnels: &[Tunnel], permitted: bool, policy: &Policy) {
    for Tunnel {
        interface,
        addresses,
    } in tunnels
    {
        for address in addresses {
            let _ = writeln!(
                rules,
                "block drop in quick on ! {interface} {} to {address}",
                family_of(*address)
            );
        }
        if permitted && policy.incoming {
            for address in addresses {
                let on = format!("pass in quick on {interface} {}", family_of(*address));
                let (icmp, icmp_type) = if address.is_ipv4() {
                    ("icmp", "icmp-type")
                } else {
                    ("icmp6", "icmp6-type")
                };
                let _ = writeln!(
                    rules,
                    "{on} proto {{ tcp udp }} to {address} {TUNNEL_STATE}"
                );
                let _ = writeln!(
                    rules,
                    "{on} proto {icmp} to {address} {icmp_type} echoreq {TUNNEL_STATE}"
                );
            }
        }
        let _ = writeln!(rules, "block drop in quick on {interface} all");
        if !permitted {
            continue;
        }
        for server in &policy.dns_only {
            let on = format!("on {interface} {}", family_of(*server));
            let _ = writeln!(
                rules,
                "pass out quick {on} proto {{ udp tcp }} to {server} port 53 {TUNNEL_STATE}"
            );
            let _ = writeln!(rules, "block drop out quick {on} to {server}");
        }
        let _ = writeln!(rules, "pass out quick on {interface} all {TUNNEL_STATE}");
    }
}

/// An anchor's text without the passes on any tunnel, and the session's own
/// links among those: for a guard that a stopped daemon left. Its utun is gone,
/// nobody watched the other VPNs' links, and each number may already be
/// another's.
pub(crate) fn without_tunnels(text: &str) -> (String, BTreeSet<String>) {
    let mut own = BTreeSet::new();
    let mut rest = String::new();
    for line in text.lines() {
        match passed_link(line) {
            Some(link) if line.ends_with(TUNNEL_STATE) => _ = own.insert(link.to_owned()),
            Some(_) => {}
            None => _ = writeln!(rest, "{line}"),
        }
    }
    (rest, own)
}

/// The tunnel a rule passes something on, in our text and in pf's listing.
fn passed_link(rule: &str) -> Option<&str> {
    let mut words = rule.split_whitespace();
    if words.next() != Some("pass") {
        return None;
    }
    words.find(|word| *word == "on")?;
    words.next().filter(|link| *link != "lo0")
}

/// The tunnels on which the listed rules pass something.
pub(crate) fn passed_links(listing: &str) -> BTreeSet<String> {
    listing
        .lines()
        .filter_map(passed_link)
        .map(str::to_owned)
        .collect()
}

/// Whether `pfctl -a <anchor> -sr` shows rules; `None` when it does not say.
/// pfctl only warns of what the kernel refuses and still exits with 0, so an
/// empty listing means no rules only without such a warning, or with the
/// kernel's for an anchor that does not exist.
pub(crate) fn holds_rules(success: bool, listing: &str, warnings: &str) -> Option<bool> {
    if !listing.trim().is_empty() {
        return Some(true);
    }
    let refusals: BTreeSet<&str> = warnings
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("pfctl:"))
        .collect();
    let no_rules = if refusals.is_empty() {
        success
    } else {
        refusals == BTreeSet::from(["pfctl: DIOCGETRULES: Invalid argument"])
    };
    no_rules.then_some(false)
}

/// Blocks everything a guard may block: for one that a stopped daemon left and
/// whose text is lost.
pub(crate) fn block_everything() -> String {
    let mut rules = String::new();
    write_basic_rules(&mut rules);
    let _ = writeln!(rules, "block drop out quick all");
    rules
}

/// The hosts an anchor's text lets out with a state on any link: servers of
/// the VPN and DNS servers of others. Everything else keeps no state, is bound
/// to the tunnel, or is root's lookups in a table.
pub(crate) fn hosts_with_state(text: &str) -> BTreeSet<IpAddr> {
    text.lines()
        .filter(|line| line.starts_with("pass out ") && !line.ends_with(" no state"))
        .filter_map(|line| line.split_once(" to ")?.1.split(' ').next()?.parse().ok())
        .collect()
}

/// The complete anchor text. Pure, so it is tested without a Mac.
///
/// `quick` rules decide at the first match, so order is the policy: what is
/// always allowed, then the tunnel, then the block.
///
/// What may leave outside the tunnel for more than one host keeps no state, or
/// a connection would outlive the session and lockdown would close around it.
/// Replies need no pass: nothing here blocks what arrives but on the tunnel,
/// where every pass keeps a state, and for the tunnel's addresses.
pub(crate) fn render(anchor: Anchor<'_>) -> String {
    let Anchor {
        policy,
        user,
        tunnels,
        permitted,
        sign_in,
    } = anchor;
    let mut rules = String::new();
    write_reassembly(&mut rules, tunnels);
    let _ = writeln!(rules, "{LOOPBACK}");
    if user.is_some() {
        // Before the DHCP passes, which name ports and no user.
        write_tcp_endpoints(&mut rules, &policy.tcp_endpoints, user);
    }
    write_link_rules(&mut rules);
    for endpoint in &policy.endpoints {
        let family = if endpoint.is_ipv4() { "inet" } else { "inet6" };
        let _ = writeln!(
            rules,
            "pass out quick {family} proto udp to {} port {}",
            endpoint.ip(),
            endpoint.port()
        );
    }
    if user.is_none() {
        write_tcp_endpoints(&mut rules, &policy.tcp_endpoints, user);
    }
    for (protocol, hosts) in [("esp", &policy.esp), ("gre", &policy.gre)] {
        for host in hosts {
            let family = if host.is_ipv4() { "inet" } else { "inet6" };
            let _ = writeln!(rules, "pass out quick {family} proto {protocol} to {host}");
        }
    }
    write_tunnel_rules(&mut rules, tunnels, permitted, policy);
    // Only the forwarder, as root, asks another VPN's DNS servers.
    for vpn in &policy.others {
        for server in vpn.reachable.iter().flat_map(|open| &open.resolvers) {
            let _ = writeln!(
                rules,
                "pass out quick on {} {} proto {{ udp tcp }} to {server} port 53 user 0",
                vpn.interface,
                family_of(*server)
            );
        }
    }
    // Tables are not declared: pf creates them when a rule names them, and a
    // reload must not empty them. [`Guard`] re-asserts their contents.
    // The forwarder's own queries come first: a name rule may protect a DNS
    // server's address for everything else. A sign-in window asks this
    // network's servers the same way.
    if sign_in || policy.names.is_some_and(|names| names.split) {
        let _ = writeln!(
            rules,
            "pass out quick proto {{ udp tcp }} to <{DNS_TABLE}> port 53 user 0"
        );
    }
    if policy.names.is_some() {
        let _ = writeln!(rules, "block drop out quick to <{TUNNEL_TABLE}>");
    }
    write_other_vpn_rules(&mut rules, &policy.others);
    write_bonjour_rules(&mut rules, &policy.local);
    if policy.block_dns {
        let _ = writeln!(
            rules,
            "block drop out quick proto {{ udp tcp }} to any port {DNS_PORTS}"
        );
    }
    // For any program: pf cannot tell a browser. Without a state, an open
    // connection ends with the window.
    if sign_in {
        let _ = writeln!(
            rules,
            "pass out quick proto tcp to <{SIGN_IN_TABLE}> port 443 no state"
        );
    }
    if policy.names.is_some() {
        let _ = writeln!(rules, "pass out quick to <{DIRECT_TABLE}> no state");
    }
    for network in &policy.local {
        let _ = writeln!(
            rules,
            "pass out quick {} to {network} no state",
            family(network)
        );
    }
    match &policy.scope {
        Scope::Full => {
            let _ = writeln!(rules, "block drop out quick all");
        }
        Scope::Protected(destinations) => {
            for network in destinations {
                let _ = writeln!(
                    rules,
                    "block drop out quick {} to {network}",
                    family(network)
                );
            }
        }
    }
    rules
}

pub(crate) fn evaluates_anchor(listing: &str) -> bool {
    for line in listing.lines().map(str::trim) {
        if line.starts_with("anchor \"com.apple/*\"") {
            return true;
        }
        if line.split_whitespace().any(|word| word == "quick") {
            return false;
        }
    }
    false
}

/// A listing without blank lines or trailing space.
pub(crate) fn normalise(listing: &str) -> String {
    listing
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(policy: &Policy, tunnels: &[Tunnel]) -> String {
        super::render(Anchor {
            policy,
            user: None,
            tunnels,
            permitted: true,
            sign_in: false,
        })
    }

    fn signing_in(policy: &Policy) -> String {
        super::render(Anchor {
            policy,
            user: None,
            tunnels: &[],
            permitted: false,
            sign_in: true,
        })
    }

    fn policy(scope: Scope) -> Policy {
        Policy {
            scope,
            endpoints: vec!["192.0.2.2:51820".parse().unwrap()],
            tcp_endpoints: Vec::new(),
            esp: Vec::new(),
            gre: Vec::new(),
            local: vec!["198.51.100.0/24".parse().unwrap()],
            block_dns: true,
            names: None,
            others: Vec::new(),
            dns_only: Vec::new(),
            incoming: false,
        }
    }

    fn tunnel(interface: &str, addresses: &[&str]) -> Tunnel {
        Tunnel {
            interface: interface.into(),
            addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn name_tables_block_tunnel_addresses_and_pass_direct_ones_in_order() {
        let tunnel_block = "block drop out quick to <pyxis_tunnel>";
        let direct_pass = "pass out quick to <pyxis_direct>";
        let resolvers = "pass out quick proto { udp tcp } to <pyxis_dns> port 53 user 0";
        let dns_block = "block drop out quick proto { udp tcp } to any port { 53 853 5353 5355 }";

        // No name rules: no tables.
        let text = render(&policy(Scope::Full), &[tunnel("utun4", &["10.8.0.2"])]);
        assert!(!text.contains('<'));

        let mut named = policy(Scope::Full);
        named.names = Some(Names { split: false });
        let text = render(&named, &[tunnel("utun4", &["10.8.0.2"])]);
        let at = |needle: &str| text.find(needle).unwrap();
        assert!(at("pass out quick on utun4 all") < at(tunnel_block));
        assert!(at(tunnel_block) < at(dns_block));
        assert!(at(dns_block) < at(direct_pass));
        assert!(at(direct_pass) < at("pass out quick inet to 198.51.100.0/24"));
        assert!(at(direct_pass) < at("block drop out quick all"));
        assert!(!text.contains("pyxis_dns"));

        // Split DNS: root may ask this computer's servers, before the block.
        named.names = Some(Names { split: true });
        let text = render(&named, &[tunnel("utun4", &["10.8.0.2"])]);
        let at = |needle: &str| text.find(needle).unwrap();
        // Before the tunnel block too: a name rule may protect the same address.
        assert!(at(resolvers) < at(tunnel_block) && at(tunnel_block) < at(dns_block));

        // Before the tunnel exists the tables are already in force.
        let text = render(&named, &[]);
        assert!(text.contains(tunnel_block) && text.contains(direct_pass));
    }

    #[test]
    fn another_vpns_tunnel_is_blocked_but_for_its_pinned_networks() {
        let vpn = |interface: &str, open: bool| OtherVpn {
            index: 7,
            luid: 0,
            guid: String::new(),
            untrusted: false,
            generation: None,
            interface: interface.into(),
            program: pyxis_core::other_vpn::OtherVpnProgram::Unknown,
            reachable: open.then(|| crate::other_vpns::Reachable {
                networks: vec!["203.0.113.0/24".parse().unwrap()],
                resolvers: vec!["203.0.113.53".parse().unwrap()],
            }),
            domains: Vec::new(),
        };
        for scope in [
            Scope::Full,
            Scope::Protected(vec!["203.0.113.0/24".parse().unwrap()]),
        ] {
            let mut policy = policy(scope);
            policy.names = Some(Names { split: false });
            policy.others = vec![vpn("utun6", true), vpn("utun7", false)];
            policy.dns_only = vec!["203.0.113.9".parse().unwrap()];
            let text = render(&policy, &[tunnel("utun4", &["10.8.0.2"])]);
            let at = |needle: &str| {
                text.find(needle)
                    .unwrap_or_else(|| panic!("{needle}\n{text}"))
            };
            // The session's own resolver: DNS alone goes through the tunnel.
            let dns = at(
                "pass out quick on utun4 inet proto { udp tcp } to 203.0.113.9 port 53 keep state (if-bound)\n",
            );
            let rest = at("block drop out quick on utun4 inet to 203.0.113.9\n");
            assert!(dns < rest && rest < at("pass out quick on utun4 all"));
            // Its DNS server for root only, then no DNS, its networks, nothing.
            let order = [
                at("pass out quick on utun6 inet proto { udp tcp } to 203.0.113.53 port 53 user 0"),
                at("block drop out quick to <pyxis_tunnel>"),
                at("block drop out quick on utun6 proto { udp tcp } to any port { 53"),
                at("pass out quick on utun6 inet to 203.0.113.0/24"),
                at("block drop out quick on utun6 all"),
                at("pass out quick inet proto udp to 224.0.0.251"),
                at("pass out quick to <pyxis_direct>"),
            ];
            assert!(order.is_sorted(), "{text}");
            assert!(
                at("block drop out quick on utun7 all") < at("pass out quick to <pyxis_direct>")
            );
            assert!(!text.contains("pass out quick on utun7"));
        }
    }

    #[test]
    fn a_full_guard_passes_the_basics_then_blocks_everything() {
        let text = render(&policy(Scope::Full), &[tunnel("utun4", &["10.8.0.2"])]);
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.last(), Some(&"block drop out quick all"));
        let position = |needle: &str| lines.iter().position(|l| l.contains(needle)).unwrap();
        assert!(position("pass out quick on utun4 all") < lines.len() - 1);
        assert!(text.contains("pass out quick inet proto udp to 192.0.2.2 port 51820"));
        assert!(text.contains("pass out quick inet to 198.51.100.0/24"));
        assert!(text.contains("port 68 to any port 67"));
        // The tunnel is permitted only once it exists.
        assert!(!render(&policy(Scope::Full), &[]).contains("utun"));
    }

    #[test]
    fn off_tunnel_dns_is_blocked_before_local_networks_pass() {
        let text = render(&policy(Scope::Full), &[tunnel("utun4", &["10.8.0.2"])]);
        let at = |needle: &str| text.find(needle).unwrap();
        assert!(at("pass out quick on utun4 all") < at("port { 53 853 5353 5355 }"));
        assert!(at("port { 53 853 5353 5355 }") < at("pass out quick inet to 198.51.100.0/24"));
        let mut without = policy(Scope::Full);
        without.block_dns = false;
        assert!(!render(&without, &[]).contains("port { 53"));
    }

    #[test]
    fn bonjour_passes_only_to_its_groups_and_only_with_local_access() {
        let mdns_v4 = "pass out quick inet proto udp to 224.0.0.251 port 5353 no state";
        let mdns_v6 = "pass out quick inet6 proto udp to ff02::fb port 5353 no state";
        let dns_block = "block drop out quick proto { udp tcp } to any port { 53 853 5353 5355 }";

        // An IPv4 local network: the IPv4 group, after the tunnel and before the DNS block.
        let text = render(&policy(Scope::Full), &[tunnel("utun4", &["10.8.0.2"])]);
        let at = |needle: &str| text.find(needle).unwrap();
        assert!(at("pass out quick on utun4 all") < at(mdns_v4));
        assert!(at(mdns_v4) < at(dns_block));
        assert!(!text.contains("ff02::fb"));

        // An IPv6 local network adds the IPv6 group.
        let mut both = policy(Scope::Full);
        both.local.push("fd00:db8::/64".parse().unwrap());
        assert!(render(&both, &[]).contains(mdns_v6));

        // No local access: no group, in either scope.
        for scope in [
            Scope::Full,
            Scope::Protected(vec!["10.8.0.0/24".parse().unwrap()]),
        ] {
            let mut tunneled = policy(scope);
            tunneled.local.clear();
            let text = render(&tunneled, &[]);
            assert!(!text.contains("224.0.0.251") && !text.contains("ff02::fb"));
        }

        // LLMNR never passes, and the DNS block is unchanged.
        assert!(!text.contains("224.0.0.252") && !text.contains("ff02::1:3"));
        assert!(text.contains(dns_block));

        // Without tunnel DNS the pass is still there.
        let mut no_dns = policy(Scope::Full);
        no_dns.block_dns = false;
        assert!(render(&no_dns, &[]).contains(mdns_v4));
    }

    #[test]
    fn the_main_ruleset_must_reach_the_anchor_before_any_quick_rule() {
        let stock =
            "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n";
        assert!(evaluates_anchor(stock));
        assert!(!evaluates_anchor(
            "pass out quick all\nanchor \"com.apple/*\" all\n"
        ));
        assert!(!evaluates_anchor("block drop all\n"));
        assert!(!evaluates_anchor(""));
    }

    #[test]
    fn a_split_guard_blocks_only_the_protected_destinations() {
        let scope = Scope::Protected(vec![
            "10.8.0.0/24".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ]);
        let text = render(&policy(scope), &[tunnel("utun4", &["10.8.0.2"])]);
        assert!(text.contains("block drop out quick inet to 10.8.0.0/24"));
        assert!(text.contains("block drop out quick inet6 to 2001:db8::/32"));
        assert!(!text.contains("block drop out quick all"));
    }

    #[test]
    fn an_l2tp_guard_passes_ike_l2tp_and_esp_to_the_server_and_its_ppp_link() {
        let mut policy = policy(Scope::Full);
        policy.endpoints = ["192.0.2.1:500", "192.0.2.1:4500", "192.0.2.1:1701"]
            .iter()
            .map(|text| text.parse().unwrap())
            .collect();
        policy.esp = vec!["192.0.2.1".parse().unwrap()];
        let text = render(&policy, &[tunnel("ppp0", &["10.8.0.2"])]);
        for port in [500, 4500, 1701] {
            assert!(text.contains(&format!(
                "pass out quick inet proto udp to 192.0.2.1 port {port}"
            )));
        }
        let at = |needle: &str| text.find(needle).unwrap();
        assert!(at("pass out quick inet proto esp to 192.0.2.1") < at("block drop out quick all"));
        assert!(at("pass out quick on ppp0 all") < at("block drop out quick all"));
        assert!(!render(&policy, &[]).contains("ppp0"));
    }

    #[test]
    fn a_utun_per_family_is_passed_on_each() {
        let links = [
            tunnel("utun4", &["10.8.0.2"]),
            tunnel("utun5", &["2001:db8:8::2"]),
        ];
        let text = render(&policy(Scope::Full), &links);
        let at = |needle: &str| text.find(needle).unwrap();
        assert!(at("pass out quick on utun4 all") < at("block drop out quick all"));
        assert!(at("pass out quick on utun5 all") < at("block drop out quick all"));
        // Each address belongs to its own utun, not to the other's.
        let blocks: Vec<_> = text.lines().filter(|l| l.contains(" in ")).collect();
        assert_eq!(
            blocks,
            [
                "scrub in on utun4 all fragment reassemble",
                "scrub in on utun5 all fragment reassemble",
                "block drop in quick on ! utun4 inet to 10.8.0.2",
                "block drop in quick on utun4 all",
                "block drop in quick on ! utun5 inet6 to 2001:db8:8::2",
                "block drop in quick on utun5 all",
            ]
        );
    }

    #[test]
    fn links_are_grouped_by_the_interface_that_holds_them() {
        let link = |interface: &str, address: &str| (interface.into(), address.parse().unwrap());
        assert_eq!(
            Tunnel::of_links(&[link("utun4", "10.8.0.2"), link("utun4", "2001:db8:8::2")]),
            [tunnel("utun4", &["10.8.0.2", "2001:db8:8::2"])]
        );
        assert_eq!(
            Tunnel::of_links(&[link("utun4", "10.8.0.2"), link("utun5", "2001:db8:8::2")]),
            [
                tunnel("utun4", &["10.8.0.2"]),
                tunnel("utun5", &["2001:db8:8::2"])
            ]
        );
    }

    #[test]
    fn a_tunnel_address_is_reached_only_through_its_own_link() {
        for (interface, addresses, blocks) in [
            // PPTP and SSTP; L2TP on its ppp link.
            (
                "utun4",
                &["10.8.0.2"][..],
                &["block drop in quick on ! utun4 inet to 10.8.0.2"][..],
            ),
            (
                "ppp0",
                &["10.8.0.2"],
                &["block drop in quick on ! ppp0 inet to 10.8.0.2"],
            ),
            // OpenVPN with both families.
            (
                "utun4",
                &["10.8.0.2", "2001:db8:8::2"],
                &[
                    "block drop in quick on ! utun4 inet to 10.8.0.2",
                    "block drop in quick on ! utun4 inet6 to 2001:db8:8::2",
                ],
            ),
            // A WireGuard profile with several addresses.
            (
                "utun4",
                &["10.8.0.2", "10.9.0.2", "2001:db8:8::2"],
                &[
                    "block drop in quick on ! utun4 inet to 10.8.0.2",
                    "block drop in quick on ! utun4 inet to 10.9.0.2",
                    "block drop in quick on ! utun4 inet6 to 2001:db8:8::2",
                ],
            ),
        ] {
            for scope in [
                Scope::Full,
                Scope::Protected(vec!["10.8.0.0/24".parse().unwrap()]),
            ] {
                let text = render(&policy(scope), &[tunnel(interface, addresses)]);
                let lines: Vec<_> = text.lines().collect();
                let first = lines.iter().position(|l| *l == blocks[0]).unwrap();
                assert_eq!(&lines[first..first + blocks.len()], blocks);
                // Loopback was passed before; the tunnel's own pass follows.
                assert_eq!(lines[1], "pass quick on lo0 all no state");
                assert_eq!(
                    lines[first + blocks.len()],
                    format!("block drop in quick on {interface} all")
                );
                assert_eq!(
                    lines[first + blocks.len() + 1],
                    format!("pass out quick on {interface} all keep state (if-bound)")
                );
            }
        }
        assert!(!render(&policy(Scope::Full), &[]).contains("block drop in"));
    }

    #[test]
    fn incoming_connections_reach_only_the_tunnels_own_addresses_while_it_is_permitted() {
        let policy = Policy {
            incoming: true,
            ..policy(Scope::Full)
        };
        let links = [tunnel("utun4", &["10.8.0.2", "2001:db8:8::2"])];
        let of = |permitted| {
            super::render(Anchor {
                policy: &policy,
                user: None,
                tunnels: &links,
                permitted,
                sign_in: false,
            })
        };
        assert!(!of(false).contains("pass in"));
        let open = of(true);
        let lines: Vec<_> = open
            .lines()
            .filter(|line| line.contains(" on utun4 "))
            .collect();
        assert_eq!(
            lines[1..6],
            [
                "pass in quick on utun4 inet proto { tcp udp } to 10.8.0.2 keep state (if-bound)",
                "pass in quick on utun4 inet proto icmp to 10.8.0.2 icmp-type echoreq keep state (if-bound)",
                "pass in quick on utun4 inet6 proto { tcp udp } to 2001:db8:8::2 keep state (if-bound)",
                "pass in quick on utun4 inet6 proto icmp6 to 2001:db8:8::2 icmp6-type echoreq keep state (if-bound)",
                "block drop in quick on utun4 all",
            ]
        );
        // They go with the rest of the tunnel's passes.
        assert!(!without_tunnels(&open).0.contains("pass in"));
        assert!(passed_links(&open).contains("utun4"));
    }

    #[test]
    fn a_link_is_closed_both_ways_until_it_is_permitted_and_after() {
        let mut policy = everything();
        policy.dns_only = vec!["203.0.113.9".parse().unwrap()];
        let links = [tunnel("utun4", &["10.8.0.2", "2001:db8:8::2"])];
        let of = |permitted| {
            super::render(Anchor {
                policy: &policy,
                user: None,
                tunnels: &links,
                permitted,
                sign_in: false,
            })
        };
        let (closed, open) = (of(false), of(true));
        // Whoever listens on this Mac is not reached through the link, nor are
        // its addresses on another; only what leaves differs.
        for block in [
            "block drop in quick on ! utun4 inet to 10.8.0.2\n",
            "block drop in quick on ! utun4 inet6 to 2001:db8:8::2\n",
            "block drop in quick on utun4 all\n",
        ] {
            assert!(closed.contains(block) && open.contains(block), "{block}");
        }
        assert!(!passed_links(&closed).contains("utun4"));
        let rest: Vec<_> = open
            .lines()
            .filter(|line| !line.contains("quick on utun4") || line.contains(" in "))
            .collect();
        assert_eq!(closed.lines().collect::<Vec<_>>(), rest);
        // pf refuses a rule for fragments after any other.
        let scrub = "scrub in on utun4 all fragment reassemble\n";
        assert!(closed.starts_with(scrub) && open.starts_with(scrub));
        // Nothing passes inward but on loopback.
        assert!(
            open.lines().all(|line| !line.starts_with("pass")
                || line.contains(" out ")
                || line == LOOPBACK)
        );
    }

    #[test]
    fn every_state_on_the_tunnel_is_bound_to_it() {
        let mut policy = policy(Scope::Full);
        policy.dns_only = vec!["203.0.113.9".parse().unwrap()];
        let text = render(&policy, &[tunnel("utun4", &["10.8.0.2"])]);
        let passes: Vec<_> = text
            .lines()
            .filter(|line| line.starts_with("pass out quick on utun4"))
            .collect();
        assert_eq!(passes.len(), 2);
        assert!(passes.iter().all(|l| l.ends_with("keep state (if-bound)")));
    }

    #[test]
    fn an_open_sign_in_window_adds_two_passes_and_moves_no_block() {
        let lookups = "pass out quick proto { udp tcp } to <pyxis_dns> port 53 user 0";
        let pages = "pass out quick proto tcp to <pyxis_sign_in> port 443 no state";
        let mut plain = policy(Scope::Full);
        plain.local.clear();
        plain.endpoints = vec!["192.0.2.2:1194".parse().unwrap()];
        let open = signing_in(&plain);
        println!("{open}");
        assert_eq!(
            open,
            "pass quick on lo0 all no state\n\
             pass out quick inet proto udp from any port 68 to any port 67 no state\n\
             pass out quick inet6 proto udp from any port 546 to any port 547 no state\n\
             pass out quick inet6 proto icmp6 icmp6-type { routersol, neighbrsol, neighbradv } no state\n\
             pass out quick inet proto udp to 192.0.2.2 port 1194\n\
             pass out quick proto { udp tcp } to <pyxis_dns> port 53 user 0\n\
             block drop out quick proto { udp tcp } to any port { 53 853 5353 5355 }\n\
             pass out quick proto tcp to <pyxis_sign_in> port 443 no state\n\
             block drop out quick all\n"
        );
        let mut split = plain.clone();
        split.names = Some(Names { split: true });
        for policy in [plain, split, everything()] {
            let (open, closed) = (signing_in(&policy), render(&policy, &[]));
            // Without the window's own lines it is the ordinary anchor.
            let had_lookups = closed.contains(lookups);
            let rest: String = open
                .lines()
                .filter(|line| *line != pages && (had_lookups || *line != lookups))
                .map(|line| format!("{line}\n"))
                .collect();
            assert_eq!(rest, closed);
            assert!(!closed.contains("pyxis_sign_in"));
            assert_eq!(open.matches(lookups).count(), 1);
            assert_eq!(open.matches(pages).count(), 1);
            let at = |text: &str| open.find(text).unwrap();
            // The first match decides: every block that must win stands above.
            for block in [
                "block drop out quick to <pyxis_tunnel>",
                "block drop out quick on utun6 all",
                "block drop out quick proto { udp tcp } to any port { 53",
            ] {
                assert!(!open.contains(block) || at(block) < at(pages), "{block}");
            }
            let last = open.rfind("block drop out quick").unwrap();
            assert!(at(pages) < last);
            // No connection of a browser's outlives the window.
            assert_eq!(hosts_with_state(&open), hosts_with_state(&closed));
        }
    }

    /// A session with every kind of pass.
    fn everything() -> Policy {
        let mut policy = policy(Scope::Protected(vec!["10.0.0.0/8".parse().unwrap()]));
        policy.endpoints.push("[2001:db8::2]:443".parse().unwrap());
        policy.tcp_endpoints = vec!["192.0.2.3:443".parse().unwrap()];
        policy.gre = vec!["192.0.2.4".parse().unwrap()];
        policy.esp = vec!["192.0.2.5".parse().unwrap()];
        policy.names = Some(Names { split: true });
        policy.dns_only = vec!["203.0.113.9".parse().unwrap()];
        policy.others = vec![OtherVpn {
            index: 7,
            luid: 0,
            guid: String::new(),
            untrusted: false,
            generation: None,
            interface: "utun6".into(),
            program: pyxis_core::other_vpn::OtherVpnProgram::Unknown,
            reachable: Some(crate::other_vpns::Reachable {
                networks: vec!["203.0.113.0/24".parse().unwrap()],
                resolvers: vec!["203.0.113.53".parse().unwrap()],
            }),
            domains: Vec::new(),
        }];
        policy
    }

    #[test]
    fn only_single_hosts_and_the_tunnel_keep_state() {
        let text = render(&everything(), &[tunnel("utun4", &["10.8.0.2"])]);
        for stateless in [
            "pass out quick to <pyxis_direct> no state\n",
            "pass out quick inet to 198.51.100.0/24 no state\n",
            "pass out quick on utun6 inet to 203.0.113.0/24 no state\n",
        ] {
            assert!(text.contains(stateless), "{stateless}");
        }
        let hosts = hosts_with_state(&text);
        for line in text.lines().filter(|line| line.starts_with("pass")) {
            assert!(
                line.ends_with(" no state")
                    || (line.starts_with("pass out quick on utun4 ")
                        && line.ends_with(TUNNEL_STATE))
                    || line == "pass out quick proto { udp tcp } to <pyxis_dns> port 53 user 0"
                    || hosts
                        .iter()
                        .any(|host| line.contains(&format!(" to {host}"))),
                "{line}"
            );
        }
        let expected = [
            "192.0.2.2",
            "192.0.2.3",
            "192.0.2.4",
            "192.0.2.5",
            "203.0.113.53",
            "2001:db8::2",
        ];
        // The tunnel is closed before a release, so none of its hosts is left.
        let blocking = render(&everything(), &[]);
        assert_eq!(
            hosts_with_state(&blocking).into_iter().collect::<Vec<_>>(),
            expected.map(|host| host.parse::<IpAddr>().unwrap())
        );
    }

    #[test]
    fn a_left_guard_loses_the_passes_on_every_tunnel_and_nothing_else() {
        let links = [
            tunnel("utun4", &["10.8.0.2"]),
            tunnel("ppp0", &["2001:db8:8::2"]),
        ];
        let before = render(&everything(), &links);
        let (after, own) = without_tunnels(&before);
        assert_eq!(own, ["ppp0", "utun4"].map(String::from).into());
        assert_eq!(
            passed_links(&before),
            ["ppp0", "utun4", "utun6"].map(String::from).into()
        );
        assert!(passed_links(&after).is_empty());
        // Every block and every other pass stay, in order.
        let kept: Vec<_> = before
            .lines()
            .filter(|line| !line.starts_with("pass out quick on "))
            .collect();
        assert_eq!(after.lines().collect::<Vec<_>>(), kept);
        assert!(after.contains("block drop out quick on utun6 all"));
        // The states to the other VPN's DNS server are the ones to end.
        let (before, left) = (hosts_with_state(&before), hosts_with_state(&after));
        assert!(before.contains(&"203.0.113.53".parse().unwrap()));
        assert!(!left.contains(&"203.0.113.53".parse().unwrap()));
        // A guard without a tunnel is as it was.
        assert_eq!(without_tunnels(&after), (after.clone(), BTreeSet::new()));
    }

    #[test]
    fn a_lost_vpn_loses_its_passes_and_no_block() {
        let lost = BTreeSet::from(["utun6".to_owned()]);
        for user in [None, Some("_helper")] {
            for sign_in in [false, true] {
                for tunnels in [&[][..], &[tunnel("utun4", &["10.8.0.2"])]] {
                    let mut policy = everything();
                    let mut kept = policy.others[0].clone();
                    kept.interface = "utun7".into();
                    kept.reachable.as_mut().unwrap().resolvers.clear();
                    policy.others.push(kept);
                    let text = |policy: &Policy| {
                        super::render(Anchor {
                            policy,
                            user,
                            tunnels,
                            permitted: true,
                            sign_in,
                        })
                    };
                    let before = text(&policy);
                    assert!(passed_links(&before).contains("utun6"));
                    assert!(policy.close(&lost));
                    let after = text(&policy);
                    let expected: Vec<_> = before
                        .lines()
                        .filter(|line| !line.starts_with("pass out quick on utun6 "))
                        .collect();
                    assert_eq!(after.lines().collect::<Vec<_>>(), expected);
                    assert_eq!(before.lines().count(), expected.len() + 2);
                    assert!(after.contains("block drop out quick on utun6 all"));
                    assert!(passed_links(&after).contains("utun7"));
                    assert!(!hosts_with_state(&after).contains(&"203.0.113.53".parse().unwrap()));
                    // Nothing is left to close.
                    assert!(!policy.close(&lost));
                }
            }
        }
    }

    #[test]
    fn a_pass_on_a_tunnel_is_found_in_pfs_listing() {
        let listing = "pass quick on lo0 all no state\n\
             pass out quick inet proto udp from any to 192.0.2.2 port = 51820 keep state\n\
             pass out quick on utun6 inet from any to 203.0.113.0/24 no state\n\
             pass out quick on ppp0 all flags S/SA keep state (if-bound)\n\
             block drop in quick on ! utun4 inet from any to 10.8.0.2\n\
             block drop out quick on utun7 all\n";
        assert_eq!(
            passed_links(listing),
            ["ppp0", "utun6"].map(String::from).into()
        );
    }

    #[test]
    fn a_listing_without_an_address_rule_differs() {
        let listing = "block drop in quick on ! utun4 inet from any to 10.8.0.2\n\
             pass out quick on utun4 all flags S/SA keep state (if-bound)\n";
        let (_, without) = listing.split_once('\n').unwrap();
        assert_eq!(normalise(&format!("\n{listing}  \n")), normalise(listing));
        assert_ne!(normalise(without), normalise(listing));
    }

    #[test]
    fn endpoints_of_both_families_are_passed_with_their_ports() {
        let mut policy = policy(Scope::Full);
        policy.endpoints.push("[2001:db8::2]:443".parse().unwrap());
        let text = render(&policy, &[]);
        assert!(text.contains("pass out quick inet6 proto udp to 2001:db8::2 port 443"));
    }

    #[test]
    fn tcp_servers_and_gre_hosts_pass_before_the_block_and_only_when_listed() {
        let mut policy = policy(Scope::Full);
        policy.endpoints.clear();
        policy.tcp_endpoints = vec![
            "192.0.2.1:1723".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
        ];
        policy.gre = vec!["192.0.2.1".parse().unwrap()];
        let text = render(&policy, &[tunnel("utun4", &["10.8.0.2"])]);
        let at = |needle: &str| text.find(needle).unwrap();
        let block = at("block drop out quick all");
        assert!(at("pass out quick inet proto tcp to 192.0.2.1 port 1723") < block);
        assert!(at("pass out quick inet6 proto tcp to 2001:db8::1 port 443") < block);
        assert!(at("pass out quick inet proto gre to 192.0.2.1") < block);
        assert!(!text.contains("proto udp to 192.0.2"));

        let plain = render(&super::tests::policy(Scope::Full), &[]);
        assert!(!plain.contains("proto tcp to") && !plain.contains("proto gre"));
    }

    #[test]
    fn a_helpers_user_reaches_loopback_and_its_server_alone() {
        const LINK: &str =
            "scrub in on utun4 all fragment reassemble\npass quick on lo0 all no state\n";
        let passes = [
            "pass out quick inet proto tcp to 192.0.2.1 port 443",
            "pass out quick inet6 proto tcp to 2001:db8::1 port 443",
        ];
        let own = format!(
            "{} user _helper\n{} user _helper\n\
             block drop out quick proto {{ udp tcp }} all user _helper\n",
            passes[0], passes[1]
        );
        let split = Scope::Protected(vec!["10.8.0.0/24".parse().unwrap()]);
        for scope in [Scope::Full, split] {
            for sign_in in [false, true] {
                let mut policy = policy(scope.clone());
                policy.names = Some(Names { split: true });
                policy.tcp_endpoints = vec![
                    "192.0.2.1:443".parse().unwrap(),
                    "[2001:db8::1]:443".parse().unwrap(),
                ];
                let tunnels = [tunnel("utun4", &["10.8.0.2"])];
                let of = |user| {
                    super::render(Anchor {
                        policy: &policy,
                        user,
                        tunnels: &tunnels,
                        permitted: true,
                        sign_in,
                    })
                };
                let (anyone, helper) = (of(None), of(Some("_helper")));
                // Directly after loopback, so above every pass that names no
                // user: DHCP, the tunnel, local networks, a sign-in's sites.
                assert!(helper.starts_with(&format!("{LINK}{own}")), "{helper}");
                // For everyone else it is the same guard without the server.
                let mut others = anyone.clone();
                for pass in passes {
                    let line = format!("{pass}\n");
                    assert_eq!(anyone.matches(&line).count(), 1);
                    others = others.replace(&line, "");
                }
                assert_eq!(helper.replacen(&own, "", 1), others);
                assert_eq!(hosts_with_state(&helper), hosts_with_state(&anyone));
                // What a restarted daemon loads still holds the user.
                assert!(without_tunnels(&helper).0.contains(&own));
            }
        }
    }

    #[test]
    fn an_empty_listing_counts_only_when_pf_gave_one() {
        let notice = "No ALTQ support in kernel\nALTQ related functions disabled\n";
        let missing = format!("{notice}pfctl: DIOCGETRULES: Invalid argument\n");
        assert_eq!(
            holds_rules(true, "block drop out quick all\n", notice),
            Some(true)
        );
        assert_eq!(holds_rules(true, "\n", notice), Some(false));
        assert_eq!(holds_rules(true, "", ""), Some(false));
        for success in [true, false] {
            assert_eq!(holds_rules(success, "", &missing), Some(false));
            for refusal in [
                "pfctl: DIOCGETRULES: Operation not permitted",
                "pfctl: /dev/pf: Resource busy",
            ] {
                assert_eq!(holds_rules(success, "", refusal), None);
                assert_eq!(
                    holds_rules(success, "", &format!("{missing}{refusal}")),
                    None
                );
            }
        }
        assert_eq!(holds_rules(false, "", ""), None);
        assert_eq!(holds_rules(false, "", notice), None);
    }

    #[test]
    fn a_guard_without_its_text_passes_no_more_than_the_basics() {
        let text = block_everything();
        assert_eq!(text.lines().last(), Some("block drop out quick all"));
        assert!(passed_links(&text).is_empty() && hosts_with_state(&text).is_empty());
        for line in text.lines().filter(|line| line.starts_with("pass")) {
            assert!(line.ends_with(" no state"), "{line}");
        }
    }

    /// The text of the function that starts with `signature`.
    fn function<'a>(source: &'a str, signature: &str) -> &'a str {
        let (_, rest) = source.split_once(signature).expect(signature);
        rest.split_once("\n    }\n").expect(signature).0
    }

    #[test]
    fn every_attempt_reads_the_guard_before_it_creates_anything() {
        for (source, signature, check, first) in [
            (
                include_str!("macos/tunnel.rs"),
                "async fn start(&mut self, config",
                "self.guard_intact().await",
                "net::add_endpoint_route(",
            ),
            (
                include_str!("macos/remote.rs"),
                "async fn start(&mut self, config",
                "self.guard_intact().await",
                "match config.protocol()",
            ),
            (
                include_str!("macos/openvpn.rs"),
                "async fn start(&mut self)",
                "self.guard_intact().await",
                ".start()",
            ),
        ] {
            let source = source.replace("\r\n", "\n");
            let start = function(&source, signature);
            assert!(start.find(check).expect(check) < start.find(first).expect(first));
        }
    }

    #[test]
    fn a_listing_without_the_users_block_differs() {
        let listing = "pass out quick inet proto tcp from any to 192.0.2.1 port = 443 user = 450 flags S/SA keep state\n\
             block drop out quick proto udp all user = 450\n\
             block drop out quick proto tcp all user = 450\n";
        for line in listing.lines().skip(1) {
            let without = listing.replace(line, "");
            assert_ne!(normalise(&without), normalise(listing));
        }
    }
}

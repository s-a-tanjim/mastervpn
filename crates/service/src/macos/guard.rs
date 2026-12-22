//! The traffic guard: a pf anchor that blocks outbound traffic that is not the
//! tunnel's. UNVERIFIED on a real Mac: see the module root.
//!
//! Like the Linux nftables table and the Windows WFP sublayer it is armed
//! **before** the tunnel exists, survives a controller crash, and is removed
//! only by an explicit disconnect or "restore networking". pf has no owner
//! concept: the anchor name is ours and we touch nothing else. We turn pf on
//! with a reference-counted token (`pfctl -E`) and give the token back when the
//! guard is released, so a Mac that had pf off gets it off again.
//!
//! The anchor sits under `com.apple/`, which the system's default ruleset
//! already evaluates, so `/etc/pf.conf` is never edited.
//!
//! Lockdown ("Block traffic without VPN") is a second anchor after this one
//! ([`standing`]).
use super::{
    commands::{self, PFCTL, run},
    store::write_private,
};
use crate::names::{
    darwin::{DIRECT_TABLE, DNS_TABLE, TUNNEL_TABLE, parse_table, table_file},
    state::{DomainState, GuardSets, guard_sets},
};
use crate::other_vpns::OtherVpn;
use ipnet::IpNet;
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};

pub(super) mod standing;

/// Evaluated by the stock `anchor "com.apple/*"` rule in `/etc/pf.conf`.
pub(super) const ANCHOR: &str = "com.apple/250.mastervpn";
const RULES_FILE: &str = "guard.rules";
const TOKEN_FILE: &str = "pf-token";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Scope {
    /// Everything not carried by the tunnel is blocked.
    Full,
    /// Only the selected destinations are blocked off-tunnel.
    Protected(Vec<IpNet>),
}

#[derive(Clone, Debug)]
pub(super) struct Policy {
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
}

/// The forwarder's tables: tunnel-ruled addresses are blocked off the tunnel,
/// direct-ruled ones pass outside it, and with `split` root (the controller's
/// forwarder) may ask the DNS servers outside the tunnel: this computer's own
/// and those of resolvers the user added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Names {
    pub split: bool,
}

/// Classic DNS, DNS over TLS, multicast DNS and LLMNR, as on Linux and
/// Windows. Only Bonjour's own groups are passed, and only with local access.
const DNS_PORTS: &str = "{ 53 853 5353 5355 }";

/// Bonjour's link-local multicast groups (mDNS).
const MDNS_V4: &str = "224.0.0.251";
const MDNS_V6: &str = "ff02::fb";

#[derive(Debug)]
pub(super) enum GuardError {
    /// A guard from an earlier session is still loaded.
    Retained,
    Platform(io::Error),
}

impl From<io::Error> for GuardError {
    fn from(error: io::Error) -> Self {
        Self::Platform(error)
    }
}

fn family(network: &IpNet) -> &'static str {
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
                "pass out quick on {interface} {} to {network}",
                family(network)
            );
        }
        let _ = writeln!(rules, "block drop out quick on {interface} all");
    }
}

/// Loopback, DHCP and IPv6 neighbour discovery: always allowed.
fn write_basic_rules(rules: &mut String) {
    let _ = writeln!(rules, "pass quick on lo0 all no state");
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
fn write_bonjour_rules(rules: &mut String, local: &[IpNet]) {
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

/// The complete anchor text. Pure, so it is tested without a Mac.
///
/// `quick` rules decide at the first match, so order is the policy: what is
/// always allowed, then the tunnel, then the block.
pub(super) fn render(policy: &Policy, tunnels: &[String]) -> String {
    let mut rules = String::new();
    write_basic_rules(&mut rules);
    for endpoint in &policy.endpoints {
        let family = if endpoint.is_ipv4() { "inet" } else { "inet6" };
        let _ = writeln!(
            rules,
            "pass out quick {family} proto udp to {} port {}",
            endpoint.ip(),
            endpoint.port()
        );
    }
    for endpoint in &policy.tcp_endpoints {
        let family = if endpoint.is_ipv4() { "inet" } else { "inet6" };
        let _ = writeln!(
            rules,
            "pass out quick {family} proto tcp to {} port {}",
            endpoint.ip(),
            endpoint.port()
        );
    }
    for (protocol, hosts) in [("esp", &policy.esp), ("gre", &policy.gre)] {
        for host in hosts {
            let family = if host.is_ipv4() { "inet" } else { "inet6" };
            let _ = writeln!(rules, "pass out quick {family} proto {protocol} to {host}");
        }
    }
    for tunnel in tunnels {
        for server in &policy.dns_only {
            let on = format!("on {tunnel} {}", family_of(*server));
            let _ = writeln!(
                rules,
                "pass out quick {on} proto {{ udp tcp }} to {server} port 53"
            );
            let _ = writeln!(rules, "block drop out quick {on} to {server}");
        }
        let _ = writeln!(rules, "pass out quick on {tunnel} all");
    }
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
    // server's address for everything else.
    if policy.names.is_some_and(|names| names.split) {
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
    if policy.names.is_some() {
        let _ = writeln!(rules, "pass out quick to <{DIRECT_TABLE}>");
    }
    for network in &policy.local {
        let _ = writeln!(rules, "pass out quick {} to {network}", family(network));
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

/// pf is armed for us when the anchor holds rules.
pub(super) async fn retained() -> io::Result<bool> {
    let shown = run(PFCTL, &["-a", ANCHOR, "-sr"]).await?;
    Ok(shown.success && !shown.stdout.trim().is_empty())
}

/// The main ruleset still evaluates `com.apple/*`, and no earlier rule decides
/// with `quick`. Someone loading a `pf.conf` without that line would turn the
/// guard off while its own rules still list correctly.
pub(super) async fn anchor_evaluated() -> io::Result<bool> {
    let shown = run(PFCTL, &["-sr"]).await?;
    Ok(shown.success && evaluates_anchor(&shown.stdout))
}

fn evaluates_anchor(listing: &str) -> bool {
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

async fn pf_enabled() -> io::Result<bool> {
    let info = run(PFCTL, &["-s", "info"]).await?;
    Ok(info
        .stdout
        .lines()
        .any(|line| line.trim_start().starts_with("Status:") && line.contains("Enabled")))
}

pub(super) struct Guard {
    directory: PathBuf,
    policy: Policy,
    /// The links permitted: one utun or ppp link, or a utun per address
    /// family when charon's virtual addresses each have one.
    tunnels: Vec<String>,
    /// What pf reported for the anchor right after we loaded it. pf expands
    /// and normalises rules, so the listing is compared with itself, never with
    /// the text we wrote.
    loaded: String,
    /// The session's learned addresses, which the tables must hold.
    domains: Option<Arc<DomainState>>,
}

impl Guard {
    pub(super) async fn arm(policy: &Policy, directory: &Path) -> Result<Self, GuardError> {
        if retained().await? {
            return Err(GuardError::Retained);
        }
        let mut guard = Self {
            directory: directory.to_path_buf(),
            policy: policy.clone(),
            tunnels: Vec::new(),
            loaded: String::new(),
            domains: None,
        };
        if !anchor_evaluated().await? {
            return Err(GuardError::Platform(io::Error::other(
                "pf's main ruleset does not evaluate the com.apple anchors",
            )));
        }
        take_pf_reference(&guard.directory.join(TOKEN_FILE)).await?;
        if let Err(error) = guard.load().await {
            let _ = guard.release().await;
            return Err(error.into());
        }
        Ok(guard)
    }

    async fn load(&mut self) -> io::Result<()> {
        let path = self.directory.join(RULES_FILE);
        write_private(&path, &render(&self.policy, &self.tunnels))?;
        let path = path.to_string_lossy().into_owned();
        let loaded = run(PFCTL, &["-a", ANCHOR, "-f", &path]).await?;
        if !loaded.success {
            return Err(commands::failed("pfctl -f", &loaded));
        }
        let shown = run(PFCTL, &["-a", ANCHOR, "-sr"]).await?;
        if !shown.success || shown.stdout.trim().is_empty() {
            return Err(io::Error::other("pf did not report the rules it loaded"));
        }
        self.loaded = normalise(&shown.stdout);
        self.reassert().await
    }

    /// Ties the tables to the session's learned addresses and fills them.
    pub(super) async fn attach_domains(&mut self, state: Arc<DomainState>) -> io::Result<()> {
        if self.policy.names.is_none() {
            return Err(io::Error::other("the guard has no name-rule tables"));
        }
        self.domains = Some(state);
        self.reassert().await
    }

    /// Replaces each table's contents with the learned sets, holding the
    /// settled lock so no answer changes them meanwhile.
    async fn reassert(&self) -> io::Result<()> {
        let Some(state) = &self.domains else {
            return Ok(());
        };
        let learned = state.lock().await;
        let sets = guard_sets(&learned, state);
        for (table, addresses) in tables(&sets) {
            let path = self.directory.join(format!("table-{table}"));
            write_private(&path, &table_file(addresses))?;
            let file = path.to_string_lossy().into_owned();
            let replaced = run(
                PFCTL,
                &["-a", ANCHOR, "-t", table, "-T", "replace", "-f", &file],
            )
            .await;
            let _ = std::fs::remove_file(&path);
            let replaced = replaced?;
            if !replaced.success {
                return Err(commands::failed("pfctl -T replace", &replaced));
            }
        }
        Ok(())
    }

    /// Each table holds exactly the learned sets.
    async fn tables_match(&self, state: &DomainState) -> bool {
        state
            .read_consistent(|learned| {
                let sets = guard_sets(&learned, state);
                async move {
                    for (table, addresses) in tables(&sets) {
                        let shown = run(PFCTL, &["-a", ANCHOR, "-t", table, "-T", "show"]).await?;
                        let wanted: BTreeSet<IpAddr> = addresses.iter().copied().collect();
                        if !shown.success || parse_table(&shown.stdout) != Some(wanted) {
                            return Ok(false);
                        }
                    }
                    Ok::<_, io::Error>(true)
                }
            })
            .await
            .unwrap_or(false)
    }

    pub(super) async fn permit_tunnel(
        &mut self,
        interface: &str,
        dns_only: Vec<IpAddr>,
    ) -> io::Result<()> {
        self.permit_links(&[interface.to_owned()], dns_only).await
    }

    /// Passes everything out of `interfaces`, utuns or the ppp link of an
    /// L2TP service, but only DNS to the `dns_only` resolvers.
    pub(super) async fn permit_links(
        &mut self,
        interfaces: &[String],
        dns_only: Vec<IpAddr>,
    ) -> io::Result<()> {
        if interfaces.is_empty() || !interfaces.iter().all(|name| commands::is_link(name)) {
            return Err(io::Error::other("not a tunnel interface"));
        }
        self.tunnels = interfaces.to_vec();
        self.policy.dns_only = dns_only;
        self.load().await
    }

    /// Blocks other VPNs' tunnels that were not there at connect.
    pub(super) async fn block_new(&mut self, tunnels: Vec<OtherVpn>) -> io::Result<()> {
        let known = self.policy.others.len();
        for tunnel in tunnels {
            if !self
                .policy
                .others
                .iter()
                .any(|vpn| vpn.interface == tunnel.interface)
            {
                self.policy.others.push(OtherVpn {
                    reachable: None,
                    ..tunnel
                });
            }
        }
        if self.policy.others.len() == known {
            return Ok(());
        }
        self.load().await
    }

    pub(super) async fn revoke_tunnel(&mut self) -> io::Result<()> {
        if !std::mem::take(&mut self.tunnels).is_empty() {
            self.load().await?;
        }
        Ok(())
    }

    /// The anchor still lists exactly what pf reported when we loaded it, pf
    /// is enforcing it, and the main ruleset still reaches it.
    pub(super) async fn verify(&self) -> bool {
        let Ok(shown) = run(PFCTL, &["-a", ANCHOR, "-sr"]).await else {
            return false;
        };
        shown.success
            && !self.loaded.is_empty()
            && normalise(&shown.stdout) == self.loaded
            && pf_enabled().await.unwrap_or(false)
            && anchor_evaluated().await.unwrap_or(false)
            && match &self.domains {
                Some(state) => self.tables_match(state).await,
                None => true,
            }
    }

    pub(super) async fn release(self) -> io::Result<()> {
        remove_owned(&self.directory).await
    }
}

fn tables(sets: &GuardSets) -> [(&'static str, &[IpAddr]); 3] {
    [
        (TUNNEL_TABLE, &sets.tunnel),
        (DIRECT_TABLE, &sets.direct),
        (DNS_TABLE, &sets.resolvers),
    ]
}

/// Takes a pf reference (`pfctl -E`) and keeps its token at `token_path`
/// for [`return_pf_reference`].
async fn take_pf_reference(token_path: &Path) -> io::Result<()> {
    let enabled = run(PFCTL, &["-E"]).await?;
    // The token is printed on stderr as "Token : <number>".
    let text = format!("{}\n{}", enabled.stderr, enabled.stdout);
    let token = text
        .lines()
        .find_map(|line| line.split_once("Token").map(|(_, rest)| rest))
        .map(|rest| rest.trim_start_matches([' ', ':']).trim().to_owned())
        .filter(|token| !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()));
    match token {
        Some(token) => write_private(token_path, &token),
        // Already enabled by someone else: nothing of ours to give back.
        None if enabled.success => Ok(()),
        None => Err(commands::failed("pfctl -E", &enabled)),
    }
}

/// Gives back the pf reference whose token is at `token_path`, if any: pf
/// turns off when nobody else holds one.
async fn return_pf_reference(token_path: &Path) {
    if let Ok(token) = std::fs::read_to_string(token_path) {
        let token = token.trim();
        if !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()) {
            let _ = run(PFCTL, &["-X", token]).await;
        }
        let _ = std::fs::remove_file(token_path);
    }
}

/// A listing without blank lines or trailing space.
fn normalise(listing: &str) -> String {
    listing
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Flush the session anchor and return its pf reference. Touches nothing
/// else, lockdown's anchor included.
pub(super) async fn remove_owned(directory: &Path) -> io::Result<()> {
    let flushed = run(PFCTL, &["-a", ANCHOR, "-F", "all"]).await?;
    if !flushed.success {
        return Err(commands::failed("pfctl -F", &flushed));
    }
    return_pf_reference(&directory.join(TOKEN_FILE)).await;
    let _ = std::fs::remove_file(directory.join(RULES_FILE));
    for table in [TUNNEL_TABLE, DIRECT_TABLE, DNS_TABLE] {
        let _ = std::fs::remove_file(directory.join(format!("table-{table}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        }
    }

    #[test]
    fn name_tables_block_tunnel_addresses_and_pass_direct_ones_in_order() {
        let tunnel_block = "block drop out quick to <mvpn_tunnel>";
        let direct_pass = "pass out quick to <mvpn_direct>";
        let resolvers = "pass out quick proto { udp tcp } to <mvpn_dns> port 53 user 0";
        let dns_block = "block drop out quick proto { udp tcp } to any port { 53 853 5353 5355 }";

        // No name rules: no tables.
        let text = render(&policy(Scope::Full), &["utun4".to_owned()]);
        assert!(!text.contains('<'));

        let mut named = policy(Scope::Full);
        named.names = Some(Names { split: false });
        let text = render(&named, &["utun4".to_owned()]);
        let at = |needle: &str| text.find(needle).unwrap();
        assert!(at("pass out quick on utun4 all") < at(tunnel_block));
        assert!(at(tunnel_block) < at(dns_block));
        assert!(at(dns_block) < at(direct_pass));
        assert!(at(direct_pass) < at("pass out quick inet to 198.51.100.0/24"));
        assert!(at(direct_pass) < at("block drop out quick all"));
        assert!(!text.contains("mvpn_dns"));

        // Split DNS: root may ask this computer's servers, before the block.
        named.names = Some(Names { split: true });
        let text = render(&named, &["utun4".to_owned()]);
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
            interface: interface.into(),
            program: mastervpn_core::other_vpn::OtherVpnProgram::Unknown,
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
            let text = render(&policy, &["utun4".to_owned()]);
            let at = |needle: &str| {
                text.find(needle)
                    .unwrap_or_else(|| panic!("{needle}\n{text}"))
            };
            // The session's own resolver: DNS alone goes through the tunnel.
            let dns = at("pass out quick on utun4 inet proto { udp tcp } to 203.0.113.9 port 53\n");
            let rest = at("block drop out quick on utun4 inet to 203.0.113.9\n");
            assert!(dns < rest && rest < at("pass out quick on utun4 all"));
            // Its DNS server for root only, then no DNS, its networks, nothing.
            let order = [
                at("pass out quick on utun6 inet proto { udp tcp } to 203.0.113.53 port 53 user 0"),
                at("block drop out quick to <mvpn_tunnel>"),
                at("block drop out quick on utun6 proto { udp tcp } to any port { 53"),
                at("pass out quick on utun6 inet to 203.0.113.0/24"),
                at("block drop out quick on utun6 all"),
                at("pass out quick inet proto udp to 224.0.0.251"),
                at("pass out quick to <mvpn_direct>"),
            ];
            assert!(order.is_sorted(), "{text}");
            assert!(
                at("block drop out quick on utun7 all") < at("pass out quick to <mvpn_direct>")
            );
            assert!(!text.contains("pass out quick on utun7"));
        }
    }

    #[test]
    fn a_full_guard_passes_the_basics_then_blocks_everything() {
        let text = render(&policy(Scope::Full), &["utun4".to_owned()]);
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
        let text = render(&policy(Scope::Full), &["utun4".to_owned()]);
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
        let text = render(&policy(Scope::Full), &["utun4".to_owned()]);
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
        let text = render(&policy(scope), &["utun4".to_owned()]);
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
        let text = render(&policy, &["ppp0".to_owned()]);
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
        let links = ["utun4".to_owned(), "utun5".to_owned()];
        let text = render(&policy(Scope::Full), &links);
        let at = |needle: &str| text.find(needle).unwrap();
        assert!(at("pass out quick on utun4 all") < at("block drop out quick all"));
        assert!(at("pass out quick on utun5 all") < at("block drop out quick all"));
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
        let text = render(&policy, &["utun4".to_owned()]);
        let at = |needle: &str| text.find(needle).unwrap();
        let block = at("block drop out quick all");
        assert!(at("pass out quick inet proto tcp to 192.0.2.1 port 1723") < block);
        assert!(at("pass out quick inet6 proto tcp to 2001:db8::1 port 443") < block);
        assert!(at("pass out quick inet proto gre to 192.0.2.1") < block);
        assert!(!text.contains("proto udp to 192.0.2"));

        let plain = render(&super::tests::policy(Scope::Full), &[]);
        assert!(!plain.contains("proto tcp to") && !plain.contains("proto gre"));
    }
}

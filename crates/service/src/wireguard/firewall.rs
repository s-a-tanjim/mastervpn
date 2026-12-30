//! A persistent nftables guard, independent of interface and route lifetime.
use super::{EngineError, backend::trusted_program, process::run_helper_bounded, routing};
use crate::other_vpns::{MAX_FOUND, OtherVpn};
use ipnet::IpNet;
use mastervpn_core::app_rules::{
    APP_MARK, AppMode, AppRules, DIRECT_MARK, FLOW_BITS, TUNNEL_ONLY_MARK,
};
use mastervpn_core::domain::DomainRules;
use mastervpn_core::openvpn::remote::{TransportProtocol, TransportTarget};
use mastervpn_core::other_vpn::{
    LAN_KINDS, OtherVpnProgram, TAILSCALE_BYPASS_MARK, TAILSCALE_MARK_MASK,
};
use mastervpn_core::policy::{DnsPlan, MAX_DESTINATIONS, MAX_ROUTES, RoutePlan};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};
use tokio::sync::watch;
use uuid::Uuid;

/// Above the listing of the largest guard the validators allow (a test
/// renders it): one that could not be read back could not be released.
const MAX_DOCUMENT: usize = 2 * 1024 * 1024;
const MAX_OBJECTS: usize = 4096;
const CHAIN: &str = "egress";
/// Marks the packets of IKEv2/L2TP/PPTP helpers that cannot mark their own
/// sockets (xl2tpd, pptp), so they route off the tunnel (see `GuardRemote`).
const MARK_CHAIN: &str = "mark_helpers";
/// Notes the flows of apps that go direct (see `app_flows`).
const APP_CHAIN: &str = "app_flows";
/// The GRE protocol number, which PPTP's data channel uses.
const GRE: u8 = 47;
const TCP: u8 = 6;
const UDP: u8 = 17;
/// Answers this host's own off-tunnel DNS at once (see `reject_local_dns`).
const LOCAL_CHAIN: &str = "local_dns";
/// Count this computer's traffic outside the tunnel (see `accounting`).
const SENT_CHAIN: &str = "count_sent";
const RECEIVED_CHAIN: &str = "count_received";
/// Only the tunnel delivers to the tunnel's address (see `tunnel_address`).
const ADDRESS_CHAIN: &str = "tunnel_address";
const ARP_CHAIN: &str = "tunnel_address_arp";
/// Only the tunnel's address sends into the tunnel (see `tunnel_source`).
const SOURCE_CHAIN: &str = "tunnel_source";
/// The same where the route is final, and the tunnel's address leaves by no
/// other interface (see `tunnel_sent`).
const LEAVING_CHAIN: &str = "tunnel_sent";
/// Only answers arrive from the tunnel (see `tunnel_arrivals`).
const ARRIVING_CHAIN: &str = "tunnel_arrivals";
/// What begins beyond the tunnel ends at this computer (see `tunnel_forwarded`).
const FORWARDED_CHAIN: &str = "tunnel_forwarded";
const MAX_TUNNEL_ADDRESSES: usize = 64;
const INET: &str = "inet";
const ARP: &str = "arp";
/// A guard is one table of each family, of the same name: an `inet` table
/// sees no ARP.
const FAMILIES: [&str; 2] = [INET, ARP];
/// Named counters, so one short listing reads them all.
const DIRECT_SENT: &str = "direct_sent";
const DIRECT_RECEIVED: &str = "direct_received";
const TRANSPORT_SENT: &str = "transport_sent";
const TRANSPORT_RECEIVED: &str = "transport_received";
/// What the tunnel's address and source chains turned away, for diagnosis.
const ARRIVALS_DROPPED: &str = "arrivals_dropped";
const REQUESTS_DROPPED: &str = "requests_dropped";
const SOURCES_REFUSED: &str = "sources_refused";
const SOURCES_DROPPED: &str = "sources_dropped";
const ADDRESSES_DROPPED: &str = "addresses_dropped";
/// What arrived from the tunnel and answers nothing.
const UNASKED_DROPPED: &str = "unasked_dropped";
/// What the tunnel does not carry: refused to this computer's own programs,
/// dropped when forwarded.
const UNCARRIED_REFUSED: &str = "uncarried_refused";
const UNCARRIED_DROPPED: &str = "uncarried_dropped";
/// What openconnect's user tried to send elsewhere than to its server.
const HELPER_DROPPED: &str = "helper_dropped";
/// Where openconnect waits for the browser's answer, on `::1`.
const BROWSER_ANSWER_PORT: u16 = 29786;
/// The interval set of `GuardPolicy::uncarried`.
const UNCARRIED_SET: &str = "uncarried4";
const COUNTERS: [&str; 4] = [
    DIRECT_SENT,
    DIRECT_RECEIVED,
    TRANSPORT_SENT,
    TRANSPORT_RECEIVED,
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct GuardPolicy {
    destinations: Vec<IpNet>,
    // Never carried by the tunnel, so always dropped (see RoutePlan::blocked).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    blocked: Vec<IpNet>,
    endpoints: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dns: Option<DnsPlan>,
    // Absent in legacy WireGuard journals: UDP and DNS blocking only with a DNS plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transport: Option<TransportProtocol>,
    // Domain rules: the journal records the rules, never learned addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    domains: Option<GuardDomains>,
    /// The host's own blocked DNS is refused in the output hook instead of
    /// dropped in postrouting, so resolvers fail over at once instead of
    /// waiting out their timeouts. Absent in older journals, whose guards
    /// lack the chain.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    reject_local_dns: bool,
    /// Protected and blocked prefixes live in interval sets, one lookup per
    /// packet, instead of one rule per prefix. Absent in older journals,
    /// whose guards hold the rules.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    prefix_sets: bool,
    /// Counting chains measure this computer's traffic outside the tunnel,
    /// split into the VPN's transport and everything else. They only count:
    /// their one verdict, return, ends counting. Absent in older journals,
    /// whose guards lack them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    accounting: bool,
    /// IKEv2, L2TP or PPTP. Absent in WireGuard and OpenVPN journals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote: Option<GuardRemote>,
    /// Other VPN software found at Connect: what may leave through each
    /// tunnel, if anything. Absent in older journals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    other_vpns: Vec<OtherVpn>,
    /// The guard of an open sign-in window (see `sign_in`): the loopback
    /// address its resolver listens on. Never journaled: recovery always
    /// installs the guard without it.
    #[serde(skip)]
    sign_in: Option<IpAddr>,
    /// The user's apps set apart. Absent in older journals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_rules: Option<AppRules>,
    /// The tunnel's own addresses: WireGuard's from the profile, the others'
    /// once the server assigned them. Absent in older journals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tunnel_addresses: Vec<IpAddr>,
    /// IPv4 the session's table sends to the tunnel although the tunnel does
    /// not carry it (`routing::uncarried_ipv4`): WireGuard's from the profile,
    /// the others' once the server's offer is known. Absent in older journals,
    /// whose sessions had unreachable routes instead.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    uncarried: Vec<IpNet>,
    /// The user systemd-resolved runs as, whose own lookups reach the session's
    /// resolvers alone (see `resolver_rules`). Absent in older journals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resolver_user: Option<u32>,
    /// The WireGuard interface's name. Every retry has a new one, so the
    /// journal keeps it apart from the guard.
    #[serde(skip)]
    wireguard_link: Option<String>,
    /// Connections that begin at the other end of the tunnel reach this
    /// computer's own addresses on it. Absent when they do not.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    incoming: bool,
}

/// What a remote-access session adds to the guard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct GuardRemote {
    /// The tunnel link's name: `mvpi…` (xfrm) or `mvpp…` (ppp).
    pub link: String,
    /// The IPsec SA's request id: plaintext our SA will encrypt may leave
    /// through the physical interface, and nothing else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reqid: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub helpers: Vec<HelperTransport>,
}

/// Transports to the server beside the policy's endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", content = "address")]
pub(super) enum HelperTransport {
    /// xl2tpd's UDP to the server: marked only, and accepted only once
    /// encrypted (the `reqid` rule).
    L2tp(SocketAddrV4),
    /// pptp's control connection (TCP 1723): marked, and accepted from root.
    PptpControl(SocketAddrV4),
    /// pptp's GRE data channel: marked, and accepted from root.
    Gre(Ipv4Addr),
    /// This service's own SSTP connection, which marks its socket: accepted
    /// from root. No rule marks it, so other programs' connections to that
    /// address and port stay in the tunnel.
    Sstp(SocketAddrV4),
    /// openconnect's TLS connections, accepted from its own user alone. No
    /// rule marks them: a routing rule for that user keeps them out of the
    /// tunnel (`routing::HelperRoute`).
    OpenConnectTls(UserAddress),
    /// Its DTLS, on UDP.
    OpenConnectDtls(UserAddress),
}

/// Where one user's sockets may connect to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct UserAddress {
    /// Never root, whose sockets the other helpers' rules admit.
    pub uid: u32,
    pub address: SocketAddrV4,
}

impl HelperTransport {
    /// Whether a rule marks it, for a program that cannot mark its sockets.
    fn marked(&self) -> bool {
        !matches!(
            self,
            Self::Sstp(_) | Self::OpenConnectTls(_) | Self::OpenConnectDtls(_)
        )
    }
    /// The user whose sockets alone it is, when that is not root.
    fn user(&self) -> Option<u32> {
        match self {
            Self::OpenConnectTls(user) | Self::OpenConnectDtls(user) => Some(user.uid),
            _ => None,
        }
    }
    /// What its packets carry and other programs' do not: the session's
    /// mark, or its user.
    fn sender(&self, id: Uuid) -> Value {
        match self.user() {
            Some(uid) => equal(meta("skuid"), json!(uid)),
            None => equal(meta("mark"), json!(routing::table_id(id).get())),
        }
    }
    /// Matches on its own packets to the server, as they leave the program.
    fn packets(&self, id: Uuid) -> Vec<Value> {
        let mut matches = vec![
            self.sender(id),
            equal(payload("ip", "daddr"), json!(self.address().to_string())),
            self.protocol(),
        ];
        // The kernel sends L2TP's data, from no user's socket.
        if self.user().is_none() && !matches!(self, Self::L2tp(_)) {
            matches.push(equal(meta("skuid"), json!(0)));
        }
        matches
    }
    fn address(&self) -> Ipv4Addr {
        match self {
            Self::L2tp(address) | Self::PptpControl(address) | Self::Sstp(address) => *address.ip(),
            Self::OpenConnectTls(user) | Self::OpenConnectDtls(user) => *user.address.ip(),
            Self::Gre(address) => *address,
        }
    }
    fn port(&self) -> Option<u16> {
        match self {
            Self::L2tp(address) | Self::PptpControl(address) | Self::Sstp(address) => {
                Some(address.port())
            }
            Self::OpenConnectTls(user) | Self::OpenConnectDtls(user) => Some(user.address.port()),
            Self::Gre(_) => None,
        }
    }
    /// The match after the destination address: a port or GRE.
    fn protocol(&self) -> Value {
        match self {
            Self::L2tp(address) => equal(payload("udp", "dport"), json!(address.port())),
            Self::PptpControl(address) | Self::Sstp(address) => {
                equal(payload("tcp", "dport"), json!(address.port()))
            }
            Self::OpenConnectTls(user) => {
                equal(payload("tcp", "dport"), json!(user.address.port()))
            }
            Self::OpenConnectDtls(user) => {
                equal(payload("udp", "dport"), json!(user.address.port()))
            }
            Self::Gre(_) => equal(meta("l4proto"), json!(GRE)),
        }
    }
    fn reply(&self) -> Value {
        match self {
            Self::L2tp(address) => equal(payload("udp", "sport"), json!(address.port())),
            Self::PptpControl(address) | Self::Sstp(address) => {
                equal(payload("tcp", "sport"), json!(address.port()))
            }
            Self::OpenConnectTls(user) => {
                equal(payload("tcp", "sport"), json!(user.address.port()))
            }
            Self::OpenConnectDtls(user) => {
                equal(payload("udp", "sport"), json!(user.address.port()))
            }
            Self::Gre(_) => equal(meta("l4proto"), json!(GRE)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct GuardDomains {
    rules: DomainRules,
    /// The forwarder's address on the tunnel: the system resolver's only
    /// server for the tunnel link while domain rules are active.
    listen: IpAddr,
    /// The forwarder's own sockets may reach DNS servers outside the tunnel
    /// (this computer's under split DNS, and resolvers the user added),
    /// which the guard keeps in the `direct_dns` sets. Absent in older
    /// journals, whose guards lack the sets.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    split: bool,
    /// Those passes also require a socket of root's. Absent in older
    /// journals, whose rules match the mark alone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    root_only: bool,
}

impl GuardDomains {
    #[cfg(test)]
    pub fn rules(&self) -> &DomainRules {
        &self.rules
    }

    pub fn listen(&self) -> IpAddr {
        self.listen
    }

    pub fn split(&self) -> bool {
        self.split
    }
}

/// Addresses learned from DNS answers, as the guard's named sets hold them.
/// `tunnel` also holds addresses blocked because the tunnel cannot carry them.
/// `resolvers` are the DNS servers the forwarder asks around the tunnel.
pub(crate) type DomainElements = crate::names::state::GuardSets;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SetKind {
    Direct,
    Tunnel,
    Resolvers,
}

const DOMAIN_SETS: [(&str, SetKind, bool); 6] = [
    // (name, kind, ipv4)
    ("domain_direct4", SetKind::Direct, true),
    ("domain_direct6", SetKind::Direct, false),
    ("domain_tunnel4", SetKind::Tunnel, true),
    ("domain_tunnel6", SetKind::Tunnel, false),
    ("direct_dns4", SetKind::Resolvers, true),
    ("direct_dns6", SetKind::Resolvers, false),
];

impl DomainElements {
    fn of(&self, kind: SetKind, ipv4: bool) -> Vec<IpAddr> {
        let mut values: Vec<IpAddr> = match kind {
            SetKind::Direct => &self.direct,
            SetKind::Tunnel => &self.tunnel,
            SetKind::Resolvers => &self.resolvers,
        }
        .iter()
        .copied()
        .filter(|address| address.is_ipv4() == ipv4)
        .collect();
        values.sort();
        values.dedup();
        values
    }
}

impl GuardPolicy {
    pub fn compile(plan: &RoutePlan, endpoints: &[SocketAddr]) -> Result<Self, EngineError> {
        let mut endpoints = endpoints.to_vec();
        endpoints.sort();
        endpoints.dedup();
        let policy = Self {
            destinations: plan.destinations().to_vec(),
            blocked: plan.blocked().to_vec(),
            endpoints,
            dns: None,
            transport: None,
            domains: None,
            reject_local_dns: true,
            prefix_sets: true,
            accounting: true,
            remote: None,
            other_vpns: Vec::new(),
            sign_in: None,
            app_rules: None,
            tunnel_addresses: Vec::new(),
            uncarried: routing::uncarried_ipv4(plan),
            resolver_user: None,
            wireguard_link: None,
            incoming: plan.admits_incoming(),
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn openvpn(plan: &RoutePlan, target: &TransportTarget) -> Result<Self, EngineError> {
        let policy = Self {
            destinations: plan.destinations().to_vec(),
            blocked: plan.blocked().to_vec(),
            endpoints: vec![target.address()],
            dns: None,
            transport: Some(target.protocol()),
            domains: None,
            reject_local_dns: true,
            prefix_sets: true,
            accounting: true,
            remote: None,
            other_vpns: Vec::new(),
            sign_in: None,
            app_rules: None,
            tunnel_addresses: Vec::new(),
            uncarried: Vec::new(),
            resolver_user: None,
            wireguard_link: None,
            incoming: plan.admits_incoming(),
        };
        policy.validate()?;
        Ok(policy)
    }

    /// IKEv2, L2TP or PPTP. `endpoints` are UDP (IKE on 500 and 4500);
    /// `remote` names the link and the helper transports.
    pub fn remote_access(
        plan: &RoutePlan,
        endpoints: &[SocketAddr],
        remote: GuardRemote,
    ) -> Result<Self, EngineError> {
        let mut endpoints = endpoints.to_vec();
        endpoints.sort();
        endpoints.dedup();
        let policy = Self {
            destinations: plan.destinations().to_vec(),
            blocked: plan.blocked().to_vec(),
            endpoints,
            dns: None,
            transport: None,
            domains: None,
            reject_local_dns: true,
            prefix_sets: true,
            accounting: true,
            remote: Some(remote),
            other_vpns: Vec::new(),
            sign_in: None,
            app_rules: None,
            tunnel_addresses: Vec::new(),
            uncarried: Vec::new(),
            resolver_user: None,
            wireguard_link: None,
            incoming: plan.admits_incoming(),
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn is_openvpn(&self) -> bool {
        self.transport.is_some()
    }

    pub fn remote(&self) -> Option<&GuardRemote> {
        self.remote.as_ref()
    }

    /// How a helper that runs as its own user reaches its server.
    pub fn helper_route(&self) -> Option<routing::HelperRoute> {
        let helpers = &self.remote.as_ref()?.helpers;
        helpers.iter().find_map(|helper| {
            Some(routing::HelperRoute {
                uid: helper.user()?,
                server: helper.address(),
            })
        })
    }

    /// The user a helper runs as, when that is not root.
    fn helper_user(&self) -> Option<u32> {
        let helpers = self.remote.iter().flat_map(|remote| &remote.helpers);
        helpers.filter_map(HelperTransport::user).next()
    }

    /// The server assigns DNS after the guard is armed (OpenVPN and the
    /// remote-access protocols): off-tunnel DNS is blocked from the start.
    fn server_assigned(&self) -> bool {
        self.is_openvpn() || self.remote.is_some()
    }

    pub fn on_wireguard_link(mut self, name: &str) -> Self {
        self.wireguard_link = Some(name.to_owned());
        self
    }

    /// The tunnel's interface name. The guard matches it beside the index,
    /// which another link may take once the tunnel's is gone.
    fn link_name(&self, id: Uuid) -> Option<String> {
        if let Some(remote) = &self.remote {
            Some(remote.link.clone())
        } else if self.is_openvpn() {
            Some(super::openvpn::tun_name(id))
        } else {
            self.wireguard_link.clone()
        }
    }

    pub fn with_dns(mut self, dns: DnsPlan) -> Result<Self, EngineError> {
        self.dns = Some(dns);
        self.validate()?;
        Ok(self)
    }

    pub fn dns(&self) -> Option<&DnsPlan> {
        self.dns.as_ref()
    }

    /// Enforces `rules` with a forwarder listening on `listen`, a loopback
    /// address from `domains::forwarder_address`.
    pub fn with_domains(mut self, rules: DomainRules, listen: IpAddr) -> Result<Self, EngineError> {
        self.domains = Some(GuardDomains {
            rules,
            listen,
            split: false,
            root_only: true,
        });
        self.validate()?;
        Ok(self)
    }

    /// The other VPNs pinned at Connect (`Backend::pin_other_vpns`).
    pub fn with_other_vpns(mut self, pinned: Vec<OtherVpn>) -> Result<Self, EngineError> {
        self.other_vpns = pinned;
        self.validate()?;
        Ok(self)
    }

    /// Sets the user's apps apart; `None` for none.
    pub fn with_app_rules(mut self, rules: Option<AppRules>) -> Result<Self, EngineError> {
        self.app_rules = rules;
        self.validate()?;
        Ok(self)
    }

    /// Keeps the lookups of the system's resolver, which runs as `user`, to
    /// the session's resolvers.
    pub fn with_resolver_user(mut self, user: Option<u32>) -> Result<Self, EngineError> {
        self.resolver_user = user;
        self.validate()?;
        Ok(self)
    }

    pub fn app_rules(&self) -> Option<&AppRules> {
        self.app_rules.as_ref()
    }

    /// The addresses the tunnel's link carries. The guard cannot admit a
    /// tunnel without them, and holds them to it from the moment it has them.
    pub fn with_tunnel_addresses(mut self, addresses: &[IpNet]) -> Result<Self, EngineError> {
        self.tunnel_addresses = addresses.iter().map(IpNet::addr).collect();
        self.tunnel_addresses.sort();
        self.tunnel_addresses.dedup();
        self.validate()?;
        Ok(self)
    }

    /// What `plan`, the one the session routes, sends to the tunnel without the
    /// tunnel carrying it.
    pub fn with_uncarried(mut self, plan: &RoutePlan) -> Result<Self, EngineError> {
        self.uncarried = routing::uncarried_ipv4(plan);
        self.validate()?;
        Ok(self)
    }

    /// Let the forwarder reach DNS servers outside the tunnel.
    pub fn with_split_dns(mut self, split: bool) -> Result<Self, EngineError> {
        match &mut self.domains {
            Some(domains) => domains.split = split,
            None if !split => {}
            None => return Err(EngineError::InvalidConfiguration),
        }
        Ok(self)
    }

    /// The named sets this guard holds.
    fn element_sets(&self) -> impl Iterator<Item = &'static (&'static str, SetKind, bool)> + '_ {
        DOMAIN_SETS
            .iter()
            .filter(|(_, kind, _)| match &self.domains {
                None => false,
                Some(domains) => *kind != SetKind::Resolvers || domains.split,
            })
    }

    pub fn domains(&self) -> Option<&GuardDomains> {
        self.domains.as_ref()
    }

    /// What the tunnel link's resolver settings must be: the profile servers,
    /// or only the forwarder when domain rules are active.
    pub fn link_dns(&self) -> Option<DnsPlan> {
        let dns = self.dns.as_ref()?;
        Some(match &self.domains {
            Some(domains) => DnsPlan::local_forwarder(domains.listen),
            None => dns.clone(),
        })
    }

    /// The guard of the next attempt, whose server assigns DNS, addresses and
    /// what the tunnel carries again. It blocks as before: only the rules about
    /// the last link's addresses go, and that link is gone.
    pub fn transport_only(mut self) -> Result<Self, EngineError> {
        if !self.server_assigned() {
            return Err(EngineError::JournalInvalid);
        }
        self.dns = None;
        self.tunnel_addresses.clear();
        self.uncarried.clear();
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), EngineError> {
        // Only an OpenVPN map that sends names alone selects no networks:
        // its resolvers are routed after negotiation, outside the guard, and
        // WireGuard plans always route the profile's resolvers.
        let helpers = self
            .remote
            .as_ref()
            .map_or(0, |remote| remote.helpers.len());
        if (self.is_openvpn() && self.endpoints.len() != 1)
            || (self.is_openvpn() && self.remote.is_some())
            || (self.destinations.is_empty() && !self.server_assigned())
            || self.remote.as_ref().is_some_and(|remote| {
                !valid_link(&remote.link)
                    || remote.helpers.len() > 4
                    || remote.helpers.iter().any(|helper| {
                        let address = helper.address();
                        address.is_unspecified()
                            || address.is_multicast()
                            || address.is_broadcast()
                            || helper.port() == Some(0)
                            || helper.user() == Some(0)
                    })
            })
            || self.destinations.len() > MAX_ROUTES
            || self.destinations != IpNet::aggregate(&self.destinations)
            || self.blocked.len() > MAX_DESTINATIONS
            || self.blocked != IpNet::aggregate(&self.blocked)
            || (self.endpoints.is_empty() && helpers == 0)
            || self.endpoints.len() > 64
            || self.endpoints.iter().any(|endpoint| {
                endpoint.port() == 0 || endpoint.ip().is_unspecified()
                    || endpoint.ip().is_multicast()
                    || matches!(endpoint, SocketAddr::V6(value) if value.scope_id() != 0 || value.flowinfo() != 0)
            })
        {
            return Err(EngineError::InvalidConfiguration);
        }
        if let Some(dns) = &self.dns {
            // A server assigns OpenVPN resolvers after the guard is armed, so
            // they may lie outside its destinations: the session routes them
            // through the tunnel and the DNS drops keep them off the uplink.
            if self.server_assigned() {
                dns.usable()
            } else {
                dns.validate(&self.destinations)
            }
            .map_err(|_| EngineError::InvalidConfiguration)?;
        }
        if self.other_vpns.len() > MAX_FOUND
            || !self.other_vpns.iter().all(OtherVpn::valid)
            || self.other_vpns.iter().enumerate().any(|(position, vpn)| {
                self.other_vpns[..position]
                    .iter()
                    .any(|other| other.interface == vpn.interface || other.index == vpn.index)
            })
        {
            return Err(EngineError::InvalidConfiguration);
        }
        if self.tunnel_addresses.len() > MAX_TUNNEL_ADDRESSES {
            return Err(EngineError::InvalidConfiguration);
        }
        if self.uncarried.len() > MAX_DESTINATIONS
            || self.uncarried != IpNet::aggregate(&self.uncarried)
            || self
                .uncarried
                .iter()
                .any(|prefix| prefix.addr().is_ipv6() || prefix.prefix_len() == 0)
        {
            return Err(EngineError::InvalidConfiguration);
        }
        // The service's own sockets are root's.
        if self.resolver_user == Some(0) {
            return Err(EngineError::InvalidConfiguration);
        }
        if self.app_rules.as_ref().is_some_and(|rules| !rules.valid()) {
            return Err(EngineError::InvalidConfiguration);
        }
        if let Some(domains) = &self.domains
            && !super::domains::is_forwarder_address(domains.listen)
        {
            return Err(EngineError::InvalidConfiguration);
        }
        Ok(())
    }

    fn objects(&self, id: Uuid, index: Option<u32>) -> Vec<Value> {
        let table = table_name(id);
        let mut objects = vec![json!({"table": {"family": "inet", "name": table}})];
        // Sets precede the chain whose rules use them; verification ignores
        // the order nft lists declarations in (see `same_listing`).
        {
            for (name, _, ipv4) in self.element_sets() {
                let (name, ipv4) = (*name, *ipv4);
                objects.push(
                    json!({"set": {"family": "inet", "table": table, "name": name,
                    "type": if ipv4 { "ipv4_addr" } else { "ipv6_addr" }}}),
                );
            }
        }
        if self.prefix_sets {
            for (name, ipv4, prefixes) in self.prefix_sets() {
                objects.push(
                    json!({"set": {"family": "inet", "table": table, "name": name,
                    "type": if ipv4 { "ipv4_addr" } else { "ipv6_addr" },
                    "flags": ["interval"],
                    "elem": prefixes.iter().map(|prefix| element(*prefix)).collect::<Vec<_>>()}}),
                );
            }
        }
        for (name, ipv4, prefixes) in self.other_vpn_sets() {
            objects.push(
                json!({"set": {"family": "inet", "table": table, "name": name,
                "type": if ipv4 { "ipv4_addr" } else { "ipv6_addr" },
                "flags": ["interval"],
                "elem": prefixes.iter().map(|prefix| element(*prefix)).collect::<Vec<_>>()}}),
            );
        }
        if self.sign_in.is_some() {
            objects.extend(sign_in::sets(&table));
        }
        if index.is_some() && !self.uncarried.is_empty() {
            objects.push(
                json!({"set": {"family": INET, "table": table, "name": UNCARRIED_SET,
                "type": "ipv4_addr", "flags": ["interval"],
                "elem": self.uncarried.iter().map(|prefix| element(*prefix)).collect::<Vec<_>>()}}),
            );
            for name in [UNCARRIED_REFUSED, UNCARRIED_DROPPED] {
                objects.push(json!({"counter": {"family": INET, "table": table, "name": name}}));
            }
        }
        if self.helper_user().is_some() {
            objects
                .push(json!({"counter": {"family": INET, "table": table, "name": HELPER_DROPPED}}));
        }
        objects.push(
            json!({"chain": {"family": "inet", "table": table, "name": CHAIN,
                "type": "filter", "hook": "postrouting", "prio": 300, "policy": "accept"}}),
        );
        let mut rule = |tag: &str, expr: Vec<Value>| {
            objects.push(json!({"rule": {
                "family": "inet", "table": table, "chain": CHAIN,
                "comment": format!("mastervpn:{id}:{tag}"), "expr": expr
            }}))
        };
        // pppd raises its link, with a route to whatever address the server
        // named, before the session adopts it: until then nothing leaves by it,
        // the transports included, which go to the server by the uplink.
        if let (None, Some(remote)) = (index, &self.remote) {
            rule(
                "unadopted",
                vec![
                    equal(meta("oifname"), json!(remote.link)),
                    json!({"drop": null}),
                ],
            );
        }
        // Never use a general established/related or mark-only bypass.
        for mut packets in self.transports(id) {
            packets.push(json!({"accept": null}));
            rule("transport", packets);
        }
        for expressions in self.helper_confinement() {
            rule("helper", expressions);
        }
        if let Some(remote) = &self.remote {
            if let Some(reqid) = remote.reqid {
                rule("ipsec", vec![our_sa(reqid), json!({"accept": null})]);
            }
            // L2TP to the server that our SA did not take (SA or policy gone)
            // never leaves in cleartext, whatever accepts the address later.
            for helper in self.l2tp() {
                rule(
                    "l2tp-clear",
                    vec![
                        equal(payload("ip", "daddr"), json!(helper.address().to_string())),
                        helper.protocol(),
                        json!({"drop": null}),
                    ],
                );
            }
        }
        // Link maintenance only: no general ICMPv6, LAN, or DNS exception.
        for kind in [133, 135, 136] {
            rule(
                "neighbor",
                vec![
                    equal(payload("ip6", "hoplimit"), json!(255)),
                    equal(payload("icmpv6", "type"), json!(kind)),
                    json!({"accept": null}),
                ],
            );
        }
        for (refused, mut expressions) in self.resolver_rules(id, index) {
            expressions.push(match refused {
                Some(_) => json!({"drop": null}),
                None => json!({"accept": null}),
            });
            rule("resolver", expressions);
        }
        rule(
            "loopback",
            vec![equal(meta("oifname"), json!("lo")), json!({"accept": null})],
        );
        if let Some(index) = index {
            if self.app_mode() == Some(AppMode::Direct) {
                rule(
                    "app-direct",
                    vec![
                        equal(meta("mark"), json!(DIRECT_MARK)),
                        equal(meta("oif"), json!(index)),
                        json!({"drop": null}),
                    ],
                );
            }
            // Forwarded packets only: this computer's own were refused in
            // output (see `tunnel_source`).
            if !self.uncarried.is_empty() {
                let mut dropped = to_uncarried(index);
                dropped.extend([json!({"counter": UNCARRIED_DROPPED}), json!({"drop": null})]);
                rule("uncarried", dropped);
            }
            let mut expressions = self.on_tunnel(id, index);
            for server in self.resolvers_in_other_vpns() {
                let mut to_server = expressions.clone();
                to_server.push(equal(
                    payload(if server.is_ipv4() { "ip" } else { "ip6" }, "daddr"),
                    json!(server.to_string()),
                ));
                for protocol in ["udp", "tcp"] {
                    let mut lookup = to_server.clone();
                    lookup.push(equal(payload(protocol, "dport"), json!(53)));
                    lookup.push(json!({"accept": null}));
                    rule("tunnel-dns", lookup);
                }
                to_server.push(json!({"drop": null}));
                rule("tunnel-dns", to_server);
            }
            expressions.push(json!({"accept": null}));
            rule("tunnel", expressions);
        }
        let blocks_dns = self.dns.is_some() || self.server_assigned();
        if blocks_dns {
            for expressions in self.direct_dns_rules(id) {
                rule("direct-dns", expressions);
            }
            for expressions in self.other_vpn_dns_rules(id) {
                rule("other-vpn-dns", expressions);
            }
            if self.sign_in.is_some() {
                for expressions in sign_in::lookups(id) {
                    rule("sign-in-dns", expressions);
                }
            }
            for (protocol, port) in DNS_PORTS {
                rule(
                    "dns",
                    vec![
                        equal(payload(protocol, "dport"), json!(port)),
                        json!({"drop": null}),
                    ],
                );
            }
        }
        // Before the other VPNs' passes, whichever of them the route chose.
        if self.app_mode() == Some(AppMode::TunnelOnly) {
            for vpn in &self.other_vpns {
                for link in other_vpn_links(vpn) {
                    rule(
                        "app-other-vpn",
                        vec![
                            equal(meta("mark"), json!(TUNNEL_ONLY_MARK)),
                            link,
                            json!({"drop": null}),
                        ],
                    );
                }
            }
        }
        for (tag, expressions) in self.other_vpn_rules() {
            rule(tag, expressions);
        }
        for (tag, expressions) in self.app_mark_rules(id, index) {
            rule(tag, expressions);
        }
        // After the apps' rules: a tunnel-only app does not use the window.
        if self.sign_in.is_some() {
            for expressions in sign_in::pages() {
                rule("sign-in", expressions);
            }
        }
        // Learned direct addresses leave the protected set; DNS stays blocked.
        let by_set = |name: &str, ipv4: bool| {
            equal(
                payload(if ipv4 { "ip" } else { "ip6" }, "daddr"),
                json!(format!("@{name}")),
            )
        };
        if self.domains.is_some() {
            for (name, kind, ipv4) in DOMAIN_SETS {
                if kind == SetKind::Direct {
                    rule(
                        "domain-direct",
                        vec![by_set(name, ipv4), json!({"accept": null})],
                    );
                }
            }
        }
        let sets = if self.prefix_sets {
            self.prefix_sets()
        } else {
            Vec::new()
        };
        let in_set = |kind: &str, ipv4: bool| {
            sets.iter()
                .find(|(name, family, _)| name.starts_with(kind) && *family == ipv4)
                .map(|(name, _, _)| by_set(name, ipv4))
        };
        let whole = |ipv4: bool| {
            self.destinations
                .iter()
                .any(|prefix| prefix.prefix_len() == 0 && prefix.addr().is_ipv4() == ipv4)
        };
        if self.prefix_sets {
            for ipv4 in [true, false] {
                let destination = if whole(ipv4) {
                    Some(equal(meta("nfproto"), json!(if ipv4 { 2 } else { 10 })))
                } else {
                    in_set("protected", ipv4)
                };
                if let Some(destination) = destination {
                    rule("protected", vec![destination, json!({"drop": null})]);
                }
            }
        }
        for prefix in self.destinations.iter().filter(|_| !self.prefix_sets) {
            let family = if prefix.addr().is_ipv4() { "ip" } else { "ip6" };
            let destination = if prefix.prefix_len() == 0 {
                equal(
                    meta("nfproto"),
                    json!(if prefix.addr().is_ipv4() { 2 } else { 10 }),
                )
            } else if prefix.prefix_len() == if prefix.addr().is_ipv4() { 32 } else { 128 } {
                equal(payload(family, "daddr"), json!(prefix.addr().to_string()))
            } else {
                equal(
                    payload(family, "daddr"),
                    json!({"prefix": {
                        "addr": prefix.addr().to_string(), "len": prefix.prefix_len()
                    }}),
                )
            };
            rule("protected", vec![destination, json!({"drop": null})]);
        }
        if self.domains.is_some() {
            for (name, kind, ipv4) in DOMAIN_SETS {
                if kind == SetKind::Tunnel {
                    rule(
                        "domain-protected",
                        vec![by_set(name, ipv4), json!({"drop": null})],
                    );
                }
            }
        }
        if self.prefix_sets {
            for ipv4 in [true, false] {
                if let Some(blocked) = in_set("blocked", ipv4) {
                    rule("blocked", vec![blocked, json!({"drop": null})]);
                }
            }
        }
        for prefix in self.blocked.iter().filter(|_| !self.prefix_sets) {
            let family = if prefix.addr().is_ipv4() { "ip" } else { "ip6" };
            rule(
                "blocked",
                vec![
                    equal(
                        payload(family, "daddr"),
                        json!({"prefix": {
                            "addr": prefix.addr().to_string(), "len": prefix.prefix_len()
                        }}),
                    ),
                    json!({"drop": null}),
                ],
            );
        }
        if blocks_dns && self.reject_local_dns {
            self.local_dns(&mut objects, id, index);
        }
        if self.accounting {
            self.accounting(&mut objects, id, index);
        }
        self.mark_helpers(&mut objects, id);
        self.app_flows(&mut objects, id);
        // In every state, so a system without this family is refused before
        // any tunnel exists.
        objects.push(json!({"table": {"family": ARP, "name": table_name(id)}}));
        self.tunnel_address(&mut objects, id, index);
        self.tunnel_arrivals(&mut objects, id, index);
        if let Some(index) = index.filter(|_| self.incoming) {
            self.tunnel_forwarded(&mut objects, id, index);
        }
        if let Some(index) = index {
            self.tunnel_source(&mut objects, id, index);
        }
        self.tunnel_sent(&mut objects, id, index);
        objects
    }

    /// Matches on the session's own packets to its server, one list per
    /// transport. L2TP is not among them: it leaves only encrypted.
    fn transports(&self, id: Uuid) -> impl Iterator<Item = Vec<Value>> {
        let protocol = if self.transport == Some(TransportProtocol::Tcp) {
            "tcp"
        } else {
            "udp"
        };
        let endpoints = self.endpoints.iter().map(move |endpoint| {
            let family = if endpoint.is_ipv4() { "ip" } else { "ip6" };
            vec![
                equal(meta("mark"), json!(routing::table_id(id).get())),
                equal(payload(family, "daddr"), json!(endpoint.ip().to_string())),
                equal(payload(protocol, "dport"), json!(endpoint.port())),
            ]
        });
        let helpers = self.remote.iter().flat_map(|remote| &remote.helpers);
        endpoints.chain(
            helpers
                .filter(|helper| !matches!(helper, HelperTransport::L2tp(_)))
                .map(move |helper| helper.packets(id)),
        )
    }

    /// openconnect's user sends to its server, by the transports before these
    /// rules, and nothing else: whatever the map leaves outside the tunnel,
    /// inside it, by any protocol, and on loopback. What passes no network
    /// interface is its filter's to refuse (`process::Role::User`). It may
    /// only answer the browser that brings it the result of a sign-in; by the
    /// flow's direction, since a port alone would let it connect from there.
    fn helper_confinement(&self) -> Vec<Vec<Value>> {
        let Some(uid) = self.helper_user() else {
            return Vec::new();
        };
        let helper = || equal(meta("skuid"), json!(uid));
        vec![
            vec![
                helper(),
                equal(meta("oifname"), json!("lo")),
                equal(payload("ip6", "daddr"), json!("::1")),
                equal(payload("tcp", "sport"), json!(BROWSER_ANSWER_PORT)),
                answers(),
                json!({"accept": null}),
            ],
            vec![
                helper(),
                json!({"counter": HELPER_DROPPED}),
                json!({"drop": null}),
            ],
        ]
    }

    /// Matches on the tunnel's link.
    fn on_tunnel(&self, id: Uuid, index: u32) -> Vec<Value> {
        let mut matches = vec![equal(meta("oif"), json!(index))];
        if let Some(link) = self.link_name(id) {
            matches.push(equal(meta("oifname"), json!(link)));
        }
        matches
    }

    fn l2tp(&self) -> impl Iterator<Item = &HelperTransport> {
        let helpers = self.remote.iter().flat_map(|remote| &remote.helpers);
        helpers.filter(|helper| matches!(helper, HelperTransport::L2tp(_)))
    }

    fn app_mode(&self) -> Option<AppMode> {
        self.app_rules.as_ref().map(|rules| rules.mode)
    }

    /// Apps set apart, after the DNS drops and the other VPNs' rules, which
    /// hold for them too. A mark alone passes nothing (CAP_NET_RAW is enough
    /// to set one): a direct app's packet must belong to a flow `app_flows`
    /// noted, and passes only while the session has its tunnel: until then, a
    /// sign-in window included, the app is blocked like everything else. A
    /// tunnel-only app's packet that did not leave through the tunnel goes
    /// nowhere but to the local networks left reachable, on a link that is one:
    /// the VPNs found at Connect were dropped before, and one started later may
    /// have taken a part of such a network.
    fn app_mark_rules(&self, id: Uuid, index: Option<u32>) -> Vec<(&'static str, Vec<Value>)> {
        let Some(apps) = &self.app_rules else {
            return Vec::new();
        };
        match apps.mode {
            AppMode::Direct if index.is_none() => Vec::new(),
            AppMode::Direct => vec![(
                "app-direct",
                vec![
                    equal(meta("mark"), json!(DIRECT_MARK)),
                    equal(connection_mark(), json!(flow_mark(id))),
                    json!({"accept": null}),
                ],
            )],
            AppMode::TunnelOnly => {
                let marked = || equal(meta("mark"), json!(TUNNEL_ONLY_MARK));
                let elsewhere = off_local_links()
                    .into_iter()
                    .filter(|_| !apps.local.is_empty())
                    .map(|link| {
                        let mut dropped = vec![marked()];
                        dropped.extend(link);
                        dropped.push(json!({"drop": null}));
                        ("app-other-link", dropped)
                    });
                let local = apps.local.iter().map(|network| {
                    let family = if network.addr().is_ipv4() {
                        "ip"
                    } else {
                        "ip6"
                    };
                    (
                        "app-local",
                        vec![
                            marked(),
                            equal(payload(family, "daddr"), element(*network)),
                            json!({"accept": null}),
                        ],
                    )
                });
                let mut rules: Vec<_> = elsewhere.chain(local).collect();
                rules.push(("app-tunnel-only", vec![marked(), json!({"drop": null})]));
                rules
            }
        }
    }

    /// Notes each flow in which a socket of the session's user sends with the
    /// direct mark. The egress chain goes by that note rather than by the
    /// socket's user, because the kernel still sends what an app wrote after
    /// the app has closed its socket, and by then the packet has no user.
    fn app_flows(&self, objects: &mut Vec<Value>, id: Uuid) {
        let Some(apps) = self
            .app_rules
            .as_ref()
            .filter(|apps| apps.mode == AppMode::Direct)
        else {
            return;
        };
        let table = table_name(id);
        objects.push(
            json!({"chain": {"family": "inet", "table": table, "name": APP_CHAIN,
                "type": "filter", "hook": "output", "prio": -150, "policy": "accept"}}),
        );
        objects.push(json!({"rule": {
            "family": "inet", "table": table, "chain": APP_CHAIN,
            "comment": format!("mastervpn:{id}:app-flow"),
            "expr": [
                equal(meta("mark"), json!(DIRECT_MARK)),
                equal(meta("skuid"), json!(apps.user)),
                {"mangle": {"key": connection_mark(), "value": flow_mark(id)}},
            ]
        }}));
    }

    /// Drops packets for the tunnel's address that another interface brings: a
    /// neighbour could otherwise learn that address and probe the connections
    /// inside the tunnel (CVE-2019-14899). Before connection tracking, so such
    /// a packet touches no flow. This computer's own traffic to the address
    /// arrives on loopback; a source address proves nothing, since IPv6
    /// accepts this computer's own from outside.
    ///
    /// Linux also answers ARP for any of its addresses on every interface, so
    /// a second chain drops what asks for one of these. IPv6 needs none: a
    /// neighbour solicitation is answered only for the receiving interface's
    /// own addresses.
    ///
    /// The rules stand from before the link has its addresses until it is gone.
    /// Without an `index` the tunnel is not admitted, and the link itself
    /// brings nothing either.
    fn tunnel_address(&self, objects: &mut Vec<Value>, id: Uuid, index: Option<u32>) {
        let sign_in = self
            .sign_in
            .map(|_| IpAddr::V4(sign_in::LINK_ADDRESS))
            .into_iter();
        let addresses: Vec<IpAddr> = sign_in.chain(self.tunnel_addresses.clone()).collect();
        let table = table_name(id);
        let mut protect = |family, chain, hook, priority, counter, destinations: Vec<Value>| {
            if destinations.is_empty() {
                return;
            }
            objects.push(json!({"counter": {"family": family, "table": table, "name": counter}}));
            objects.push(
                json!({"chain": {"family": family, "table": table, "name": chain,
                    "type": "filter", "hook": hook, "prio": priority, "policy": "accept"}}),
            );
            for destination in destinations {
                let mut expressions = vec![differs(meta("iifname"), json!("lo"))];
                expressions.extend(index.map(|index| differs(meta("iif"), json!(index))));
                expressions.push(destination);
                expressions.push(json!({"counter": counter}));
                expressions.push(json!({"drop": null}));
                objects.push(json!({"rule": {
                    "family": family, "table": table, "chain": chain,
                    "comment": format!("mastervpn:{id}:tunnel-address"),
                    "expr": expressions
                }}));
            }
        };
        let to = |field: Value, address: &IpAddr| equal(field, json!(address.to_string()));
        let packets = addresses.iter().map(|address| {
            let family = if address.is_ipv4() { "ip" } else { "ip6" };
            to(payload(family, "daddr"), address)
        });
        let requests = addresses
            .iter()
            .filter(|address| address.is_ipv4())
            .map(|address| to(payload("arp", "daddr ip"), address));
        // Before connection tracking, which is at -200.
        protect(
            INET,
            ADDRESS_CHAIN,
            "prerouting",
            -300,
            ARRIVALS_DROPPED,
            packets.collect(),
        );
        protect(
            ARP,
            ARP_CHAIN,
            "input",
            0,
            REQUESTS_DROPPED,
            requests.collect(),
        );
    }

    /// Lets nothing in from the tunnel but answers to what this computer, or a
    /// container or virtual machine behind it, sent into it, and errors about
    /// that: the server reaches no service here and, since this hook comes
    /// before the routes, no network beyond.
    ///
    /// By the flow's direction. An ICMP error has that of the packet it is
    /// about, so path MTU discovery works, and a redirect too, which would
    /// change a route and is dropped first. Router advertisements and IPv6
    /// redirects belong to no flow, as does whatever other software keeps from
    /// being tracked. No link of ours needs neighbour discovery.
    ///
    /// With `incoming`, what begins there comes in as well if it is TCP, UDP or
    /// a ping for one of the tunnel's own addresses. So do the ICMP errors about
    /// the answers, which have the direction of whoever began the flow; one
    /// that is about no known flow is not tracked and has none.
    ///
    /// By the link's name, which is known before the link exists: the server
    /// can send as soon as it is up, and until the session has an `index`
    /// nothing is let in at all.
    fn tunnel_arrivals(&self, objects: &mut Vec<Value>, id: Uuid, index: Option<u32>) {
        const REDIRECT: u8 = 5;
        let from_tunnel = match (self.link_name(id), index) {
            (Some(link), _) => equal(meta("iifname"), json!(link)),
            (None, Some(index)) => equal(meta("iif"), json!(index)),
            (None, None) => return,
        };
        let table = table_name(id);
        objects.push(json!({"counter": {"family": INET, "table": table, "name": UNASKED_DROPPED}}));
        // After connection tracking, which is at -200.
        objects.push(
            json!({"chain": {"family": INET, "table": table, "name": ARRIVING_CHAIN,
                "type": "filter", "hook": "prerouting", "prio": -150, "policy": "accept"}}),
        );
        let mut rule = |expressions: Vec<Value>| {
            let mut expr = vec![from_tunnel.clone()];
            expr.extend(expressions);
            objects.push(json!({"rule": {
                "family": INET, "table": table, "chain": ARRIVING_CHAIN,
                "comment": format!("mastervpn:{id}:tunnel-arrival"), "expr": expr
            }}));
        };
        let dropped = || vec![json!({"counter": UNASKED_DROPPED}), json!({"drop": null})];
        if index.is_some() {
            let mut redirect = vec![equal(payload("icmp", "type"), json!(REDIRECT))];
            redirect.extend(dropped());
            rule(redirect);
            rule(vec![answers(), json!({"accept": null})]);
        }
        if let Some(index) = index.filter(|_| self.incoming) {
            for (to_address, messages) in self.own_destinations() {
                let transports = [TCP, UDP].map(|protocol| equal(meta("l4proto"), json!(protocol)));
                for kind in transports.into_iter().chain(messages) {
                    rule(vec![
                        equal(meta("iif"), json!(index)),
                        to_address.clone(),
                        begun_beyond(),
                        kind,
                        json!({"accept": null}),
                    ]);
                }
            }
        }
        rule(dropped());
    }

    /// A match on each of the tunnel's addresses as the destination, with those
    /// on its family's echo request and errors: unreachable, time exceeded and
    /// parameter problem, and IPv6's packet too big.
    fn own_destinations(&self) -> impl Iterator<Item = (Value, Vec<Value>)> {
        const MESSAGES: &[u8] = &[8, 3, 11, 12];
        const MESSAGES_V6: &[u8] = &[128, 1, 2, 3, 4];
        self.tunnel_addresses.iter().map(|address| {
            let (family, icmp, types) = if address.is_ipv4() {
                ("ip", "icmp", MESSAGES)
            } else {
                ("ip6", "icmpv6", MESSAGES_V6)
            };
            (
                equal(payload(family, "daddr"), json!(address.to_string())),
                types
                    .iter()
                    .map(|kind| equal(payload(icmp, "type"), json!(kind)))
                    .collect(),
            )
        })
    }

    /// Keeps what `incoming` let in on this computer. A container's published
    /// port is reached at the tunnel's address too, but NAT gives such a packet
    /// its real destination only after `tunnel_arrivals`.
    fn tunnel_forwarded(&self, objects: &mut Vec<Value>, id: Uuid, index: u32) {
        let table = table_name(id);
        objects.push(
            json!({"chain": {"family": INET, "table": table, "name": FORWARDED_CHAIN,
                "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}),
        );
        objects.push(json!({"rule": {
            "family": INET, "table": table, "chain": FORWARDED_CHAIN,
            "comment": format!("mastervpn:{id}:tunnel-forwarded"),
            "expr": [
                equal(meta("iif"), json!(index)),
                begun_beyond(),
                {"counter": UNASKED_DROPPED},
                {"drop": null},
            ]
        }}));
    }

    /// Refuses what this computer sends into the tunnel from another address
    /// than the tunnel's. A socket bound to the uplink's address, or connected
    /// before the tunnel was up, follows the routes into it and would tell the
    /// VPN server that address; the answers could not come back anyway. The
    /// refusal ends such a connection at once, and its program makes a new one.
    ///
    /// The session's own transports come first, by the egress chain's matches.
    /// This hook names the interface chosen before `mark_helpers` sent xl2tpd's
    /// and pptp's packets back to the uplink, which is the tunnel once it has
    /// the default route. Nothing leaves by this pass: the egress chain and
    /// `tunnel_sent` see the final interface.
    ///
    /// Then, whatever the source, IPv4 the tunnel does not carry: a tunnel may
    /// have an IPv4 address and still lead nowhere, and a program refused at
    /// once goes on to IPv6.
    ///
    /// A refusal goes to the packet's source. A program can give an IPv6 packet
    /// one that is not this computer's (`IPV6_FREEBIND`), so such a packet is
    /// dropped without a word: this computer would send that address a packet
    /// in the name of another.
    ///
    /// In output, where a packet can be refused and not only dropped, and which
    /// no forwarded packet passes: those of containers and virtual machines get
    /// their source later, or keep their own.
    fn tunnel_source(&self, objects: &mut Vec<Value>, id: Uuid, index: u32) {
        let table = table_name(id);
        objects.push(json!({"counter": {"family": INET, "table": table, "name": SOURCES_REFUSED}}));
        objects.push(
            json!({"chain": {"family": INET, "table": table, "name": SOURCE_CHAIN,
                "type": "filter", "hook": "output", "prio": 300, "policy": "accept"}}),
        );
        let counted = |counter: &str| json!({"counter": counter});
        let refused = |counter: &str| {
            [
                vec![
                    local_source(),
                    equal(meta("l4proto"), json!(TCP)),
                    counted(counter),
                    tcp_reset(),
                ],
                vec![local_source(), counted(counter), port_unreachable()],
            ]
        };
        let mut rule = |tag: &str, mut expr: Vec<Value>, expressions: Vec<Value>| {
            expr.extend(expressions);
            objects.push(json!({"rule": {
                "family": INET, "table": table, "chain": SOURCE_CHAIN,
                "comment": format!("mastervpn:{id}:{tag}"), "expr": expr
            }}));
        };
        for packets in self
            .transports(id)
            .chain(self.l2tp().map(|helper| helper.packets(id)))
        {
            rule("transport", packets, vec![json!({"accept": null})]);
        }
        if !self.uncarried.is_empty() {
            for expressions in refused(UNCARRIED_REFUSED) {
                rule("uncarried", to_uncarried(index), expressions);
            }
        }
        let on_tunnel = || vec![equal(meta("oif"), json!(index))];
        for source in self.own_sources() {
            let accept = vec![source, json!({"accept": null})];
            rule("tunnel-source", on_tunnel(), accept);
        }
        for expressions in refused(SOURCES_REFUSED) {
            rule("tunnel-source", on_tunnel(), expressions);
        }
        let dropped = vec![counted(SOURCES_REFUSED), json!({"drop": null})];
        rule("tunnel-source", on_tunnel(), dropped);
    }

    /// A match on each of the tunnel's addresses as the source.
    fn own_sources(&self) -> impl Iterator<Item = Value> {
        self.tunnel_addresses.iter().map(|address| {
            let family = if address.is_ipv4() { "ip" } else { "ip6" };
            equal(payload(family, "saddr"), json!(address.to_string()))
        })
    }

    /// Holds the tunnel's link and its addresses together, in postrouting,
    /// where the interface is the one a packet leaves by, and after source
    /// NAT, so masqueraded packets have their final address.
    ///
    /// The tunnel's address leaves by no other interface: it would show the
    /// local network who this computer is to the VPN. Not for a socket bound to
    /// it and routed elsewhere, nor for a container's answer to a peer of the
    /// tunnel. Loopback stays, and what IKEv2's SA is about to encrypt, which
    /// already names the uplink.
    ///
    /// Then nothing of this computer's own leaves by the tunnel from another
    /// address: a packet rerouted after `tunnel_source` saw it is caught here.
    /// Nor does a published container's answer, forwarded but given back by NAT
    /// the address it was asked at, which this computer may have lost since.
    ///
    /// No transport of the session's needs a pass: each leaves by the uplink,
    /// from the uplink's address.
    ///
    /// Without an `index` the first part alone stands, from before the link has
    /// its addresses until it is gone.
    fn tunnel_sent(&self, objects: &mut Vec<Value>, id: Uuid, index: Option<u32>) {
        if index.is_none() && self.tunnel_addresses.is_empty() {
            return;
        }
        let table = table_name(id);
        for name in [SOURCES_DROPPED, ADDRESSES_DROPPED] {
            objects.push(json!({"counter": {"family": INET, "table": table, "name": name}}));
        }
        objects.push(
            json!({"chain": {"family": INET, "table": table, "name": LEAVING_CHAIN,
                "type": "filter", "hook": "postrouting", "prio": 300, "policy": "accept"}}),
        );
        let mut rule = |tag: &str, expr: Vec<Value>| {
            objects.push(json!({"rule": {
                "family": INET, "table": table, "chain": LEAVING_CHAIN,
                "comment": format!("mastervpn:{id}:{tag}"), "expr": expr
            }}));
        };
        let accept = || json!({"accept": null});
        let dropped = |counter: &str| [json!({"counter": counter}), json!({"drop": null})];
        let on_tunnel = index.map(|index| equal(meta("oif"), json!(index)));
        rule(
            "loopback",
            vec![equal(meta("oifname"), json!("lo")), accept()],
        );
        // Not L2TP's SA, which would leave the source as it is.
        let reqid = self.remote.as_ref().and_then(|remote| remote.reqid);
        if let Some(reqid) = reqid.filter(|_| self.l2tp().next().is_none()) {
            rule("ipsec", vec![our_sa(reqid), accept()]);
        }
        if let Some(on_tunnel) = &on_tunnel {
            for source in self.own_sources() {
                rule("tunnel-sent", vec![on_tunnel.clone(), source, accept()]);
            }
        }
        for source in self.own_sources() {
            let mut expr = vec![source];
            expr.extend(dropped(ADDRESSES_DROPPED));
            rule("tunnel-address", expr);
        }
        let Some(on_tunnel) = on_tunnel else {
            return;
        };
        let mut expr = vec![on_tunnel.clone(), local_source()];
        expr.extend(dropped(SOURCES_DROPPED));
        rule("tunnel-sent", expr);
        let mut expr = vec![on_tunnel.clone()];
        expr.extend(published_answer());
        expr.extend(dropped(SOURCES_DROPPED));
        rule("tunnel-sent", expr);
        // Forwarded packets, which alone have an input interface, may keep
        // their own address.
        rule(
            "tunnel-sent",
            vec![on_tunnel.clone(), differs(meta("iif"), json!(0)), accept()],
        );
        let mut expr = vec![on_tunnel];
        expr.extend(dropped(SOURCES_DROPPED));
        rule("tunnel-sent", expr);
    }

    /// Mark helper transports early in output, so routing sends them off
    /// the tunnel table to the physical path. Marking alone accepts
    /// nothing: the egress chain decides.
    fn mark_helpers(&self, objects: &mut Vec<Value>, id: Uuid) {
        let Some(remote) = self
            .remote
            .as_ref()
            .filter(|remote| remote.helpers.iter().any(HelperTransport::marked))
        else {
            return;
        };
        let table = table_name(id);
        objects.push(
            json!({"chain": {"family": "inet", "table": table, "name": MARK_CHAIN,
                "type": "route", "hook": "output", "prio": -150, "policy": "accept"}}),
        );
        for helper in remote.helpers.iter().filter(|helper| helper.marked()) {
            objects.push(json!({"rule": {
                "family": "inet", "table": table, "chain": MARK_CHAIN,
                "comment": format!("mastervpn:{id}:mark"),
                "expr": [
                    equal(payload("ip", "daddr"), json!(helper.address().to_string())),
                    helper.protocol(),
                    {"mangle": {"key": meta("mark"), "value": routing::table_id(id).get()}},
                ]
            }}));
        }
    }

    /// Counters of this computer's own traffic on every interface but the
    /// tunnel and loopback, split into the VPN's transport and the rest.
    ///
    /// Sent traffic is counted in postrouting after the egress chain (a later
    /// priority), so a packet the guard drops is never counted: only what
    /// leaves. Forwarded packets carry their input interface there and are
    /// left out, as received ones are by counting in the input hook: a routed
    /// packet would otherwise count once on each side. Received traffic is
    /// counted early in input, before any filter: it crossed the link either
    /// way. The transport rules come first: WireGuard's encrypted packets
    /// still name the tunnel as their input interface.
    fn accounting(&self, objects: &mut Vec<Value>, id: Uuid, index: Option<u32>) {
        let table = table_name(id);
        for name in COUNTERS {
            objects.push(json!({"counter": {"family": "inet", "table": table, "name": name}}));
        }
        let transport = if self.transport == Some(TransportProtocol::Tcp) {
            "tcp"
        } else {
            "udp"
        };
        for (chain, hook, prio, sent) in [
            (SENT_CHAIN, "postrouting", 301, true),
            (RECEIVED_CHAIN, "input", -300, false),
        ] {
            objects.push(
                json!({"chain": {"family": "inet", "table": table, "name": chain,
                    "type": "filter", "hook": hook, "prio": prio, "policy": "accept"}}),
            );
            let mut rule = |tag: &str, expr: Vec<Value>| {
                objects.push(json!({"rule": {
                    "family": "inet", "table": table, "chain": chain,
                    "comment": format!("mastervpn:{id}:{tag}"), "expr": expr
                }}))
            };
            let (interface, name, address, port) = if sent {
                ("oif", "oifname", "daddr", "dport")
            } else {
                ("iif", "iifname", "saddr", "sport")
            };
            rule(
                "loopback",
                vec![equal(meta(name), json!("lo")), json!({"return": null})],
            );
            if let Some(index) = index {
                rule(
                    "tunnel",
                    vec![
                        equal(meta(interface), json!(index)),
                        json!({"return": null}),
                    ],
                );
            }
            for endpoint in &self.endpoints {
                let family = if endpoint.is_ipv4() { "ip" } else { "ip6" };
                let mut expressions = Vec::new();
                if sent {
                    // Only the session's own sockets carry its mark.
                    expressions.push(equal(meta("mark"), json!(routing::table_id(id).get())));
                }
                expressions.extend([
                    equal(payload(family, address), json!(endpoint.ip().to_string())),
                    equal(payload(transport, port), json!(endpoint.port())),
                    json!({"counter": if sent { TRANSPORT_SENT } else { TRANSPORT_RECEIVED }}),
                    json!({"return": null}),
                ]);
                rule("transport", expressions);
            }
            for helper in self.remote.iter().flat_map(|remote| &remote.helpers) {
                let mut expressions = Vec::new();
                if sent {
                    expressions.push(helper.sender(id));
                }
                expressions.extend([
                    equal(payload("ip", address), json!(helper.address().to_string())),
                    if sent {
                        helper.protocol()
                    } else {
                        helper.reply()
                    },
                    json!({"counter": if sent { TRANSPORT_SENT } else { TRANSPORT_RECEIVED }}),
                    json!({"return": null}),
                ]);
                rule("transport", expressions);
            }
            if sent {
                // Locally made packets have no input interface, so the match
                // fails for them; 0 is never an interface's index.
                rule(
                    "forwarded",
                    vec![differs(meta("iif"), json!(0)), json!({"return": null})],
                );
            }
            rule(
                "direct",
                vec![json!({"counter": if sent { DIRECT_SENT } else { DIRECT_RECEIVED }})],
            );
        }
    }

    /// What tells the forwarder's own sockets apart: the session's routing
    /// mark, and root's ownership, because a mark alone proves nothing
    /// (CAP_NET_RAW is enough to set one).
    fn forwarder_socket(&self, id: Uuid) -> Vec<Value> {
        let mut matches = vec![equal(meta("mark"), json!(routing::table_id(id).get()))];
        if self
            .domains
            .as_ref()
            .is_some_and(|domains| domains.root_only)
        {
            matches.push(equal(meta("skuid"), json!(0)));
        }
        matches
    }

    /// The forwarder's sockets, each bound to the interface that leads to its
    /// server, alone may reach the DNS servers it asks around the tunnel, on
    /// port 53, ahead of the DNS drops.
    fn direct_dns_rules(&self, id: Uuid) -> Vec<Vec<Value>> {
        if !self.domains.as_ref().is_some_and(|domains| domains.split) {
            return Vec::new();
        }
        let mut rules = Vec::new();
        for (name, ipv4) in [("direct_dns4", true), ("direct_dns6", false)] {
            for protocol in ["udp", "tcp"] {
                let mut rule = self.forwarder_socket(id);
                rule.extend([
                    equal(
                        payload(if ipv4 { "ip" } else { "ip6" }, "daddr"),
                        json!(format!("@{name}")),
                    ),
                    equal(payload(protocol, "dport"), json!(53)),
                    json!({"accept": null}),
                ]);
                rules.push(rule);
            }
        }
        rules
    }

    /// The session's DNS servers inside a reachable VPN's networks. Each has
    /// a route into our tunnel, for lookups alone: the server that assigned
    /// it must not receive what the other VPN's host at that address is sent.
    fn resolvers_in_other_vpns(&self) -> impl Iterator<Item = &IpAddr> {
        self.dns.iter().flat_map(DnsPlan::servers).filter(|server| {
            self.other_vpns
                .iter()
                .filter_map(|vpn| vpn.reachable.as_ref())
                .any(|open| open.contains(**server))
        })
    }

    /// (name, ipv4, networks) for each family a reachable VPN was pinned with.
    fn other_vpn_sets(&self) -> Vec<(String, bool, Vec<IpNet>)> {
        let mut sets = Vec::new();
        for (position, vpn) in self.other_vpns.iter().enumerate() {
            for ipv4 in [true, false] {
                let networks: Vec<IpNet> = vpn
                    .reachable
                    .iter()
                    .flat_map(|open| &open.networks)
                    .copied()
                    .filter(|network| network.addr().is_ipv4() == ipv4)
                    .collect();
                if !networks.is_empty() {
                    sets.push((other_vpn_set(position, ipv4), ipv4, networks));
                }
            }
        }
        sets
    }

    /// Other VPNs, after the DNS drops: a reachable one takes what it routed
    /// at Connect, on the interface it had then; nothing else leaves through
    /// any of them, whatever a later rule accepts.
    ///
    /// Tailscale's own encrypted packets leave outside the tunnel. A mark
    /// proves nothing (CAP_NET_RAW is enough to set one), so the socket must
    /// be root's as well, as tailscaled's are. They are TCP or UDP only, and
    /// never DNS: that was dropped above. The daemon's cgroup is not matched:
    /// nft pins a cgroup by number, which a restart of tailscaled changes.
    fn other_vpn_rules(&self) -> Vec<(&'static str, Vec<Value>)> {
        let mut rules = Vec::new();
        let sets = self.other_vpn_sets();
        for (position, vpn) in self.other_vpns.iter().enumerate() {
            for ipv4 in [true, false] {
                let name = other_vpn_set(position, ipv4);
                if sets.iter().any(|(set, _, _)| *set == name) {
                    rules.push((
                        "other-vpn",
                        vec![
                            equal(meta("oif"), json!(vpn.index)),
                            equal(meta("oifname"), json!(vpn.interface)),
                            equal(
                                payload(if ipv4 { "ip" } else { "ip6" }, "daddr"),
                                json!(format!("@{name}")),
                            ),
                            json!({"accept": null}),
                        ],
                    ));
                }
            }
            for link in other_vpn_links(vpn) {
                rules.push(("other-vpn-blocked", vec![link, json!({"drop": null})]));
            }
        }
        if self.tailscale_reachable() {
            for protocol in [libc::IPPROTO_UDP, libc::IPPROTO_TCP] {
                rules.push((
                    "tailscale-transport",
                    vec![
                        equal(meta("l4proto"), json!(protocol)),
                        equal(
                            json!({"&": [meta("mark"), TAILSCALE_MARK_MASK]}),
                            json!(TAILSCALE_BYPASS_MARK),
                        ),
                        equal(meta("skuid"), json!(0)),
                        json!({"accept": null}),
                    ],
                ));
            }
        }
        rules
    }

    fn tailscale_reachable(&self) -> bool {
        self.other_vpns
            .iter()
            .any(|vpn| vpn.program == OtherVpnProgram::Tailscale && vpn.reachable.is_some())
    }

    /// The forwarder's own marked sockets may ask a reachable VPN's DNS
    /// servers on that VPN's interface. tailscaled, which answers for its
    /// tailnet, passes some names on to servers inside it: root's queries to
    /// the pinned networks.
    fn other_vpn_dns_rules(&self, id: Uuid) -> Vec<Vec<Value>> {
        let mut rules = Vec::new();
        let sets = self.other_vpn_sets();
        for (position, vpn) in self.other_vpns.iter().enumerate() {
            let on_link = || {
                [
                    equal(meta("oif"), json!(vpn.index)),
                    equal(meta("oifname"), json!(vpn.interface)),
                ]
            };
            for server in vpn.reachable.iter().flat_map(|open| &open.resolvers) {
                for protocol in ["udp", "tcp"] {
                    let mut rule = self.forwarder_socket(id);
                    rule.extend(on_link());
                    rule.extend([
                        equal(
                            payload(if server.is_ipv4() { "ip" } else { "ip6" }, "daddr"),
                            json!(server.to_string()),
                        ),
                        equal(payload(protocol, "dport"), json!(53)),
                        json!({"accept": null}),
                    ]);
                    rules.push(rule);
                }
            }
            if vpn.program != OtherVpnProgram::Tailscale {
                continue;
            }
            for ipv4 in [true, false] {
                let name = other_vpn_set(position, ipv4);
                if !sets.iter().any(|(set, _, _)| *set == name) {
                    continue;
                }
                for protocol in ["udp", "tcp"] {
                    let mut rule = on_link().to_vec();
                    rule.extend([
                        equal(
                            payload(if ipv4 { "ip" } else { "ip6" }, "daddr"),
                            json!(format!("@{name}")),
                        ),
                        equal(payload(protocol, "dport"), json!(53)),
                        equal(meta("skuid"), json!(0)),
                        json!({"accept": null}),
                    ]);
                    rules.push(rule);
                }
            }
        }
        rules
    }

    /// (name, ipv4, prefixes) for each non-empty interval set. A family whose
    /// whole space is protected needs no set: one rule matches the family.
    fn prefix_sets(&self) -> Vec<(&'static str, bool, Vec<IpNet>)> {
        let mut sets = Vec::new();
        for (kind, prefixes) in [
            ("protected", &self.destinations),
            ("blocked", &self.blocked),
        ] {
            for ipv4 in [true, false] {
                let family: Vec<IpNet> = prefixes
                    .iter()
                    .copied()
                    .filter(|prefix| prefix.addr().is_ipv4() == ipv4)
                    .collect();
                if family.is_empty() || family.iter().any(|prefix| prefix.prefix_len() == 0) {
                    continue;
                }
                let name = match (kind, ipv4) {
                    ("protected", true) => "protected4",
                    ("protected", false) => "protected6",
                    (_, true) => "blocked4",
                    (_, false) => "blocked6",
                };
                sets.push((name, ipv4, family));
            }
        }
        sets
    }

    /// systemd-resolved also asks the resolvers that other links and its own
    /// configuration name, and over TCP it lets the routes choose the link: a
    /// local network could name one that is reached through the tunnel, learn
    /// what is looked up and answer first. So its lookups pass only to the
    /// tunnel's resolvers, or only to the forwarder on loopback when that is
    /// the one its link has. Whatever the port, which a network can choose
    /// too (RFC 9463), and before loopback is let through: an address of this
    /// computer can be named as well, and a program there might pass lookups
    /// on.
    ///
    /// Matches for the rules of the egress chain and of `local_dns`: without a
    /// protocol what passes, then with one what does not. The transports pass
    /// before: a packet that encrypts another can still name its socket.
    fn resolver_rules(&self, id: Uuid, index: Option<u32>) -> Vec<(Option<&str>, Vec<Value>)> {
        let Some(user) = self.resolver_user else {
            return Vec::new();
        };
        let resolver = || equal(meta("skuid"), json!(user));
        let mut rules = Vec::new();
        let forwarder = self.domains.as_ref().map(GuardDomains::listen);
        for listen in forwarder.into_iter().chain(self.sign_in) {
            let family = if listen.is_ipv4() { "ip" } else { "ip6" };
            for protocol in ["udp", "tcp"] {
                let lookup = vec![
                    resolver(),
                    equal(meta("oifname"), json!("lo")),
                    equal(payload(family, "daddr"), json!(listen.to_string())),
                    equal(payload(protocol, "dport"), json!(53)),
                ];
                rules.push((None, lookup));
            }
        }
        if let (Some(index), Some(dns), None) = (index, &self.dns, &self.domains) {
            for server in dns.servers() {
                let family = if server.is_ipv4() { "ip" } else { "ip6" };
                for protocol in ["udp", "tcp"] {
                    let mut lookup = vec![resolver()];
                    lookup.extend(self.on_tunnel(id, index));
                    lookup.push(equal(payload(family, "daddr"), json!(server.to_string())));
                    lookup.push(equal(payload(protocol, "dport"), json!(53)));
                    rules.push((None, lookup));
                }
            }
        }
        for protocol in ["udp", "tcp"] {
            let mut rest = vec![resolver()];
            // Its answers to others, which `DNS_PORTS` still bounds.
            for port in [53, 5353, 5355] {
                rest.push(differs(payload(protocol, "sport"), json!(port)));
            }
            rules.push((Some(protocol), rest));
        }
        rules
    }

    /// The same exceptions as the egress chain, then a refusal for every DNS
    /// port that chain drops. It only answers sooner: whatever it refuses,
    /// postrouting would drop, and does when the source is not this computer's
    /// (see `tunnel_source`).
    fn local_dns(&self, objects: &mut Vec<Value>, id: Uuid, index: Option<u32>) {
        let table = table_name(id);
        objects.push(
            json!({"chain": {"family": "inet", "table": table, "name": LOCAL_CHAIN,
                "type": "filter", "hook": "output", "prio": 300, "policy": "accept"}}),
        );
        let mut rule = |tag: &str, expr: Vec<Value>| {
            objects.push(json!({"rule": {
                "family": "inet", "table": table, "chain": LOCAL_CHAIN,
                "comment": format!("mastervpn:{id}:{tag}"), "expr": expr
            }}))
        };
        if self.resolver_user.is_some() {
            let l2tp = self.l2tp().map(|helper| helper.packets(id));
            for mut packets in self.transports(id).chain(l2tp) {
                packets.push(json!({"accept": null}));
                rule("transport", packets);
            }
        }
        for (refused, mut expressions) in self.resolver_rules(id, index) {
            match refused {
                Some(protocol) => {
                    expressions.insert(0, local_source());
                    expressions.push(refusal(protocol, 53));
                }
                None => expressions.push(json!({"accept": null})),
            }
            rule("resolver", expressions);
        }
        rule(
            "loopback",
            vec![equal(meta("oifname"), json!("lo")), json!({"accept": null})],
        );
        let endpoints = self.endpoints.iter().map(|endpoint| {
            let mark = equal(meta("mark"), json!(routing::table_id(id).get()));
            (mark, endpoint.ip(), endpoint.port())
        });
        // SSTP and openconnect are the helpers whose port the user chooses.
        let helpers = self.remote.iter().flat_map(|remote| &remote.helpers);
        let helpers = helpers.filter_map(|helper| match helper {
            HelperTransport::Sstp(_) | HelperTransport::OpenConnectTls(_) => {
                Some((helper.sender(id), helper.address().into(), helper.port()?))
            }
            _ => None,
        });
        for (sender, address, port) in endpoints.chain(helpers) {
            if !DNS_PORTS.iter().any(|(_, dns)| *dns == port) {
                continue;
            }
            let family = if address.is_ipv4() { "ip" } else { "ip6" };
            rule(
                "transport",
                vec![
                    sender,
                    equal(payload(family, "daddr"), json!(address.to_string())),
                    json!({"accept": null}),
                ],
            );
        }
        if let Some(index) = index {
            let mut expressions = self.on_tunnel(id, index);
            expressions.push(json!({"accept": null}));
            rule("tunnel", expressions);
        }
        for expressions in self.direct_dns_rules(id) {
            rule("direct-dns", expressions);
        }
        for expressions in self.other_vpn_dns_rules(id) {
            rule("other-vpn-dns", expressions);
        }
        if self.sign_in.is_some() {
            for expressions in sign_in::lookups(id) {
                rule("sign-in-dns", expressions);
            }
        }
        for (protocol, port) in DNS_PORTS {
            rule(
                "dns",
                vec![
                    local_source(),
                    // The port's protocol match implies the l4proto one, and
                    // nft lists it without.
                    equal(payload(protocol, "dport"), json!(port)),
                    refusal(protocol, port),
                ],
            );
        }
    }
}

const OTHER_VPN_SET: &str = "other_vpn";

/// Matches on another VPN's interface: by name, which holds for one made anew,
/// and by index, which holds for one renamed.
fn other_vpn_links(vpn: &OtherVpn) -> [Value; 2] {
    [
        equal(meta("oifname"), json!(vpn.interface)),
        equal(meta("oif"), json!(vpn.index)),
    ]
}

/// Matches on what leaves by no local network's link: a link of another kind,
/// such as a tunnel, or IPsec, which leaves by the uplink. A match on the kind
/// fails for a link without one, so a real adapter is never matched.
fn off_local_links() -> [Vec<Value>; 2] {
    let kinds = LAN_KINDS.map(|kind| differs(meta("oifkind"), json!(kind)));
    // Any IPsec: a match on a value of its SA would miss one without that value.
    let ipsec = equal(json!({"rt": {"key": "ipsec"}}), json!(true));
    [kinds.to_vec(), vec![ipsec]]
}

/// The set of one VPN's pinned networks, by its place in the policy: an
/// interface name may hold bytes a set name may not.
fn other_vpn_set(position: usize, ipv4: bool) -> String {
    format!("{OTHER_VPN_SET}{position}_{}", if ipv4 { 4 } else { 6 })
}

/// A set element for one prefix: a single address is listed bare.
fn element(prefix: IpNet) -> Value {
    if prefix.prefix_len() == prefix.max_prefix_len() {
        json!(prefix.addr().to_string())
    } else {
        json!({"prefix": {"addr": prefix.addr().to_string(), "len": prefix.prefix_len()}})
    }
}

const PREFIX_SETS: [&str; 5] = [
    "protected4",
    "protected6",
    "blocked4",
    "blocked6",
    UNCARRIED_SET,
];

fn is_prefix_set(name: &Value) -> bool {
    name.as_str()
        .is_some_and(|name| PREFIX_SETS.contains(&name) || name.starts_with(OTHER_VPN_SET))
}

/// Matches plaintext that the session's SA is about to encrypt.
fn our_sa(reqid: u32) -> Value {
    equal(
        json!({"ipsec": {"key": "reqid", "dir": "out"}}),
        json!(reqid),
    )
}

/// Matches any of this computer's addresses as the source, whichever interface
/// has it. By number, as nft lists the type with `-n`.
fn local_source() -> Value {
    equal(
        json!({"fib": {"result": "type", "flags": ["saddr"]}}),
        json!(libc::RTN_LOCAL),
    )
}

/// Matches what goes back to whoever began the flow. By number, as nft lists it
/// with `-n`.
fn answers() -> Value {
    const REPLY: u8 = 1;
    equal(json!({"ct": {"key": "direction"}}), json!(REPLY))
}

/// Matches what comes from whoever began the flow, by number as `answers`.
/// What is not tracked, such as neighbour discovery, matches neither.
fn begun_beyond() -> Value {
    const ORIGINAL: u8 = 0;
    equal(json!({"ct": {"key": "direction"}}), json!(ORIGINAL))
}

/// Matches an answer from behind a published port, whose source NAT restores.
/// By number, as nft lists both with `-n`.
fn published_answer() -> [Value; 2] {
    const DESTINATION_NAT: u32 = 1 << 5;
    [
        answers(),
        json!({"match": {"op": "in", "left": {"ct": {"key": "status"}}, "right": DESTINATION_NAT}}),
    ]
}

/// Matches on IPv4 sent into the tunnel that does not carry it.
fn to_uncarried(index: u32) -> Vec<Value> {
    vec![
        equal(meta("oif"), json!(index)),
        equal(payload("ip", "daddr"), json!(format!("@{UNCARRIED_SET}"))),
    ]
}

/// The addresses an interval set's listing covers, as merged inclusive
/// ranges. nft may list the same contents as prefixes, ranges or single
/// addresses, merged or not; only what they cover is compared.
fn covered(elements: &Value, ipv4: bool) -> Result<Vec<(u128, u128)>, EngineError> {
    let address = |value: &Value| -> Result<u128, EngineError> {
        match value.as_str().and_then(|text| text.parse::<IpAddr>().ok()) {
            Some(IpAddr::V4(address)) if ipv4 => Ok(u32::from(address).into()),
            Some(IpAddr::V6(address)) if !ipv4 => Ok(u128::from(address)),
            _ => Err(EngineError::FirewallVerification),
        }
    };
    let mut ranges = elements
        .as_array()
        .ok_or(EngineError::FirewallVerification)?
        .iter()
        .map(|element| {
            // Element statements (timeouts, counters) wrap the value.
            let element = element.get("elem").map_or(element, |inner| &inner["val"]);
            if let Some(prefix) = element.get("prefix") {
                let net: IpNet = format!(
                    "{}/{}",
                    prefix["addr"]
                        .as_str()
                        .ok_or(EngineError::FirewallVerification)?,
                    prefix["len"]
                        .as_u64()
                        .ok_or(EngineError::FirewallVerification)?
                )
                .parse()
                .map_err(|_| EngineError::FirewallVerification)?;
                let start = address(&json!(net.network().to_string()))?;
                let end = address(&json!(net.broadcast().to_string()))?;
                Ok((start, end))
            } else if let Some(range) = element.get("range").and_then(Value::as_array) {
                match range.as_slice() {
                    [start, end] => Ok((address(start)?, address(end)?)),
                    _ => Err(EngineError::FirewallVerification),
                }
            } else {
                let value = address(element)?;
                Ok((value, value))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    ranges.sort();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (start, end) in ranges {
        if start > end {
            return Err(EngineError::FirewallVerification);
        }
        match merged.last_mut() {
            Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    Ok(merged)
}

/// `covered` in a comparable form (JSON numbers cannot hold IPv6 addresses).
fn coverage(elements: &Value, ipv4: bool) -> Result<Value, EngineError> {
    Ok(json!(
        covered(elements, ipv4)?
            .iter()
            .map(|(start, end)| format!("{start:x}-{end:x}"))
            .collect::<Vec<_>>()
    ))
}

/// NFT_REJECT_ICMPX_PORT_UNREACH.
const PORT_UNREACHABLE: u8 = 1;

/// How a local program learns that its DNS is refused. An ICMP error reaches
/// a connecting TCP socket only with its second SYN, a second later, and
/// systemd-resolved tries 24 times over TCP. A reset ends each try at once.
fn refusal(protocol: &str, port: u16) -> Value {
    match (protocol, port) {
        ("tcp", 53 | 853) => tcp_reset(),
        _ => port_unreachable(),
    }
}

fn tcp_reset() -> Value {
    json!({"reject": {"type": "tcp reset"}})
}

fn port_unreachable() -> Value {
    json!({"reject": {"type": "icmpx", "expr": PORT_UNREACHABLE}})
}

/// Resolver traffic the guard keeps off the uplink: classic DNS, DNS over TLS,
/// multicast DNS and LLMNR.
const DNS_PORTS: [(&str, u16); 8] = [
    ("udp", 53),
    ("udp", 853),
    ("udp", 5353),
    ("udp", 5355),
    ("tcp", 53),
    ("tcp", 853),
    ("tcp", 5353),
    ("tcp", 5355),
];

pub(super) fn table_name(id: Uuid) -> String {
    format!("mvpn_{}", id.simple())
}

fn meta(key: &str) -> Value {
    json!({"meta": {"key": key}})
}
fn connection_mark() -> Value {
    json!({"ct": {"key": "mark"}})
}
/// The connection mark of this session's direct apps.
fn flow_mark(id: Uuid) -> u32 {
    APP_MARK | (routing::table_id(id).get() & FLOW_BITS)
}
fn payload(protocol: &str, field: &str) -> Value {
    json!({"payload": {"protocol": protocol, "field": field}})
}
fn equal(left: Value, right: Value) -> Value {
    json!({"match": {"op": "==", "left": left, "right": right}})
}
fn differs(left: Value, right: Value) -> Value {
    json!({"match": {"op": "!=", "left": left, "right": right}})
}

/// What one listing covers. The guard never reads the whole ruleset: other
/// software's tables can be large, and none of them matter except flowtables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Listing<'a> {
    /// Every table's header, without contents.
    Tables,
    /// Every flowtable: offloaded flows would bypass the guard's chain.
    Flowtables,
    /// One table of this family and name with everything in it.
    Table(&'static str, &'a str),
    /// The named counters of one inet table, and nothing else.
    Counters(&'a str),
}

pub(super) trait Nft {
    /// Applies `commands` as one transaction.
    async fn run(&self, commands: Value, cancellable: bool) -> Result<Vec<u8>, EngineError>;
    /// Whether the kernel would apply `commands`, without applying them.
    async fn check(&self, commands: Value) -> Result<(), EngineError>;
    async fn list(&self, listing: Listing<'_>, cancellable: bool) -> Result<Vec<u8>, EngineError>;
}

pub(super) struct LinuxNft {
    cancellation: watch::Receiver<bool>,
}

impl LinuxNft {
    pub fn new(cancellation: watch::Receiver<bool>) -> Self {
        Self { cancellation }
    }
}

impl LinuxNft {
    async fn helper(
        &self,
        args: &[&str],
        input: Option<&[u8]>,
        cancellable: bool,
    ) -> Result<Vec<u8>, EngineError> {
        let program = trusted_program(&["/usr/sbin/nft", "/usr/bin/nft"])
            .map_err(|_| EngineError::FirewallHelperUnavailable)?;
        let (_sender, cleanup) = watch::channel(false);
        run_helper_bounded(
            &program,
            args,
            input,
            if cancellable {
                self.cancellation.clone()
            } else {
                cleanup
            },
            Duration::from_secs(5),
            MAX_DOCUMENT,
        )
        .await
        .map(|output| output.to_vec())
        .map_err(|error| {
            if error == EngineError::HelperFailed {
                EngineError::FirewallVerification
            } else {
                error
            }
        })
    }
}

impl Nft for LinuxNft {
    async fn check(&self, commands: Value) -> Result<(), EngineError> {
        let bytes = serde_json::to_vec(&commands).map_err(|_| EngineError::InvalidConfiguration)?;
        self.helper(&["-c", "-j", "-n", "-f", "-"], Some(&bytes), true)
            .await
            .map(|_| ())
    }

    async fn run(&self, commands: Value, cancellable: bool) -> Result<Vec<u8>, EngineError> {
        let bytes = serde_json::to_vec(&commands).map_err(|_| EngineError::InvalidConfiguration)?;
        if bytes.len() > MAX_DOCUMENT {
            return Err(EngineError::InvalidConfiguration);
        }
        self.helper(&["-j", "-n", "-f", "-"], Some(&bytes), cancellable)
            .await
    }

    async fn list(&self, listing: Listing<'_>, cancellable: bool) -> Result<Vec<u8>, EngineError> {
        let args: &[&str] = match listing {
            Listing::Tables => &["-j", "-n", "list", "tables"],
            Listing::Flowtables => &["-j", "-n", "list", "flowtables"],
            Listing::Table(family, name) => &["-j", "-n", "list", "table", family, name],
            Listing::Counters(name) => &["-j", "-n", "list", "counters", "table", "inet", name],
        };
        self.helper(args, None, cancellable).await
    }
}

pub(super) struct Firewall<N = LinuxNft> {
    nft: N,
    /// The live session's learned addresses: installs restore them and checks
    /// require exactly them. `None` (recovery without the session) installs
    /// empty sets and accepts any addresses already in them.
    elements: Option<DomainElements>,
}

impl Firewall<LinuxNft> {
    pub fn new(cancellation: watch::Receiver<bool>) -> Self {
        Self {
            nft: LinuxNft::new(cancellation),
            elements: None,
        }
    }
}

impl<N> Firewall<N> {
    pub fn with_elements(mut self, elements: Option<DomainElements>) -> Self {
        self.elements = elements;
        self
    }
}

impl<N: Nft> Firewall<N> {
    /// Flowtables plus this session's own tables, as far as they exist.
    async fn snapshot(&self, id: Uuid, cancellable: bool) -> Result<Snapshot, EngineError> {
        let name = table_name(id);
        let mut objects = Snapshot::read(&self.nft.list(Listing::Flowtables, cancellable).await?)?
            .objects
            .into_iter()
            .filter(|object| object.get("flowtable").is_some())
            .collect::<Vec<_>>();
        let mut links = Vec::new();
        for family in self.existing(&name, cancellable).await? {
            match self.table(family, &name, cancellable).await {
                Ok(table) => {
                    objects.extend(table.objects);
                    links.extend(table.links);
                }
                // Deleted between the two reads: absent, unless it still exists.
                Err(error) => {
                    if self.existing(&name, cancellable).await?.contains(&family) {
                        return Err(error);
                    }
                }
            }
        }
        Ok(Snapshot { objects, links })
    }

    /// One table, with the interfaces nft names turned into the indices its
    /// rules hold. The names are looked up after nft listed them. When a link
    /// has gone in between, the table is listed again, now with that link's
    /// number: a tunnel that ends is no change to the guard. A name still
    /// unknown stays, and matches no rule of ours.
    async fn table(
        &self,
        family: &'static str,
        name: &str,
        cancellable: bool,
    ) -> Result<Snapshot, EngineError> {
        let mut table = Snapshot::read(
            &self
                .nft
                .list(Listing::Table(family, name), cancellable)
                .await?,
        )?;
        if table.index_interfaces().is_err() {
            table = Snapshot::read(
                &self
                    .nft
                    .list(Listing::Table(family, name), cancellable)
                    .await?,
            )?;
            let _ = table.index_interfaces();
        }
        Ok(table)
    }

    /// The families that have a table `name`.
    async fn existing(
        &self,
        name: &str,
        cancellable: bool,
    ) -> Result<Vec<&'static str>, EngineError> {
        let tables = Snapshot::read(&self.nft.list(Listing::Tables, cancellable).await?)?;
        let mut families = Vec::new();
        for family in FAMILIES {
            if tables.handle_of(family, name)?.is_some() {
                families.push(family);
            }
        }
        Ok(families)
    }

    pub async fn available(&self, id: Uuid) -> Result<(), EngineError> {
        let snapshot = self.snapshot(id, true).await?;
        if snapshot.has_flowtable() || !snapshot.owned(id)?.is_empty() {
            return Err(EngineError::FirewallConflict);
        }
        Ok(())
    }

    /// Whether the kernel and nft have what not every system has and some
    /// guards use only once the tunnel is up: the `arp` family, and `fib` and
    /// `ct` matches. The kernel checks one rule and discards it.
    pub async fn supported(&self, id: Uuid) -> Result<(), EngineError> {
        let table = table_name(id);
        let [direction, status] = published_answer();
        let commands = [
            json!({"create": {"table": {"family": ARP, "name": table}}}),
            json!({"create": {"table": {"family": INET, "name": table}}}),
            json!({"add": {"chain": {"family": INET, "table": table, "name": LEAVING_CHAIN,
                "type": "filter", "hook": "postrouting", "prio": 300, "policy": "accept"}}}),
            json!({"add": {"rule": {"family": INET, "table": table, "chain": LEAVING_CHAIN,
                "expr": [local_source(), direction, status, {"drop": null}]}}}),
        ];
        self.nft
            .check(json!({"nftables": commands}))
            .await
            .map_err(|error| match error {
                EngineError::FirewallVerification => EngineError::FirewallUnsupported,
                error => error,
            })
    }

    /// This computer's traffic outside the tunnel since the guard was
    /// installed, (received, sent) bytes, from one short listing. `None` for
    /// a guard without counters. Never part of a verification.
    pub async fn direct_counters(&self, id: Uuid) -> Result<Option<(u64, u64)>, EngineError> {
        let name = table_name(id);
        let snapshot = Snapshot::read(&self.nft.list(Listing::Counters(&name), true).await?)?;
        let bytes = |counter: &str| -> Result<Option<u64>, EngineError> {
            let mut found = snapshot.objects.iter().filter_map(|object| {
                object.get("counter").filter(|value| {
                    value["family"] == "inet" && value["table"] == name && value["name"] == counter
                })
            });
            let Some(value) = found.next() else {
                return Ok(None);
            };
            if found.next().is_some() {
                return Err(EngineError::FirewallVerification);
            }
            value["bytes"]
                .as_u64()
                .map(Some)
                .ok_or(EngineError::FirewallVerification)
        };
        Ok(match (bytes(DIRECT_RECEIVED)?, bytes(DIRECT_SENT)?) {
            (Some(received), Some(sent)) => Some((received, sent)),
            _ => None,
        })
    }

    pub async fn arm(&self, id: Uuid, policy: &GuardPolicy) -> Result<(), EngineError> {
        self.available(id).await?;
        policy.validate()?;
        self.install(id, policy, None, &[], true).await
    }

    pub async fn permit(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        index: u32,
    ) -> Result<(), EngineError> {
        if index == 0 || policy.tunnel_addresses.is_empty() {
            return Err(EngineError::InvalidConfiguration);
        }
        let snapshot = self.snapshot(id, true).await?;
        let tables = snapshot.verify(id, policy, None, self.elements.as_ref())?;
        self.install(id, policy, Some(index), &tables, true).await
    }

    /// Adds addresses the forwarder learned to the live guard. The caller
    /// installs them before relaying the answer that named them.
    pub async fn add_elements(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        added: &DomainElements,
    ) -> Result<(), EngineError> {
        self.change_elements("add", id, policy, added).await
    }

    /// Removes learned addresses from the live guard, all in one transaction.
    /// The caller has already taken their routes away.
    pub async fn remove_elements(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        removed: &DomainElements,
    ) -> Result<(), EngineError> {
        self.change_elements("delete", id, policy, removed).await
    }

    async fn change_elements(
        &self,
        verb: &str,
        id: Uuid,
        policy: &GuardPolicy,
        elements: &DomainElements,
    ) -> Result<(), EngineError> {
        match element_commands(verb, id, policy, elements)? {
            Some(commands) => self.nft.run(commands, false).await.map(|_| ()),
            None => Ok(()),
        }
    }

    pub async fn verify(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        index: Option<u32>,
    ) -> Result<(), EngineError> {
        self.snapshot(id, true)
            .await?
            .verify(id, policy, index, self.elements.as_ref())
            .map(|_| ())
    }

    pub async fn block(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        old_index: Option<u32>,
    ) -> Result<(), EngineError> {
        let snapshot = self.snapshot(id, false).await?;
        let tables = snapshot.tables(id)?;
        if tables.is_empty() {
            // Restore a missing guard before any device/routing cleanup.
            return self.install(id, policy, None, &[], false).await;
        }
        if snapshot
            .verify(id, policy, None, self.elements.as_ref())
            .is_ok()
        {
            return Ok(());
        }
        // The tunnel exception goes, or tables someone changed are replaced
        // whatever they now hold: their name is this session's alone. Deletion
        // and the fresh guard are one transaction, so nothing leaks between.
        let tables = snapshot
            .verify(id, policy, old_index, self.elements.as_ref())
            .unwrap_or(tables);
        self.install(id, policy, None, &tables, false).await
    }

    pub async fn release(&self, id: Uuid) -> Result<(), EngineError> {
        let snapshot = self.snapshot(id, false).await?;
        // Release removes the whole tables, whatever they hold now: any learned
        // addresses go with them, and so does anything someone added.
        let tables = snapshot.tables(id)?;
        if tables.is_empty() {
            return Ok(());
        }
        let commands: Vec<_> = tables.into_iter().map(delete_table).collect();
        let result = self.nft.run(json!({"nftables": commands}), false).await;
        if self.snapshot(id, false).await?.tables(id)?.is_empty() {
            Ok(())
        } else {
            Err(result.err().unwrap_or(EngineError::CleanupIncomplete))
        }
    }

    async fn install(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        index: Option<u32>,
        previous: &[Table],
        cancellable: bool,
    ) -> Result<(), EngineError> {
        let mut commands: Vec<_> = previous.iter().copied().map(delete_table).collect();
        for mut object in policy.objects(id, index) {
            if let (Some(set), Some(elements)) = (object.get_mut("set"), &self.elements)
                && let Some((_, kind, ipv4)) =
                    DOMAIN_SETS.iter().find(|(name, _, _)| set["name"] == *name)
            {
                let values = elements.of(*kind, *ipv4);
                if !values.is_empty() {
                    set["elem"] = json!(values.iter().map(ToString::to_string).collect::<Vec<_>>());
                }
            }
            // Exclusive creation and replacement happen in one nft transaction.
            commands.push(if object.get("table").is_some() {
                json!({"create": object})
            } else {
                json!({"add": object})
            });
        }
        let result = self
            .nft
            .run(json!({"nftables": commands}), cancellable)
            .await;
        // Inspect after a lost ACK too; do not infer installation from exit status.
        let verified = self
            .snapshot(id, false)
            .await?
            .verify(id, policy, index, self.elements.as_ref())
            .map(|_| ());
        if verified.is_ok() {
            result.map(|_| ())
        } else {
            verified
        }
    }
}

/// One `verb` ("add" or "delete") per non-empty domain set; `None` for none.
fn element_commands(
    verb: &str,
    id: Uuid,
    policy: &GuardPolicy,
    elements: &DomainElements,
) -> Result<Option<Value>, EngineError> {
    if policy.domains.is_none() {
        return Err(EngineError::InvalidConfiguration);
    }
    let table = table_name(id);
    let sets: Vec<_> = policy.element_sets().collect();
    if DOMAIN_SETS
        .iter()
        .any(|set| !sets.contains(&set) && !elements.of(set.1, set.2).is_empty())
    {
        return Err(EngineError::InvalidConfiguration);
    }
    let commands: Vec<Value> = sets
        .into_iter()
        .filter_map(|(name, kind, ipv4)| {
            let values = elements.of(*kind, *ipv4);
            (!values.is_empty()).then(|| {
                json!({verb: {"element": {"family": "inet", "table": table, "name": name,
                    "elem": values.iter().map(ToString::to_string).collect::<Vec<_>>()}}})
            })
        })
        .collect();
    Ok((!commands.is_empty()).then(|| json!({"nftables": commands})))
}

/// A table's family and kernel handle.
type Table = (&'static str, u64);

fn delete_table((family, handle): Table) -> Value {
    json!({"delete": {"table": {"family": family, "handle": handle}}})
}

struct Snapshot {
    objects: Vec<Value>,
    /// The interfaces the rules name: index and name.
    links: Vec<(u32, String)>,
}

impl Snapshot {
    fn read(bytes: &[u8]) -> Result<Self, EngineError> {
        if bytes.len() > MAX_DOCUMENT {
            return Err(EngineError::OutputLimit);
        }
        let value: Value =
            serde_json::from_slice(bytes).map_err(|_| EngineError::FirewallVerification)?;
        let root = value.as_object().ok_or(EngineError::FirewallVerification)?;
        if root.len() != 1 {
            return Err(EngineError::FirewallVerification);
        }
        let objects = root
            .get("nftables")
            .and_then(Value::as_array)
            .ok_or(EngineError::FirewallVerification)?;
        if objects.len() > MAX_OBJECTS
            || objects.iter().any(|value| {
                let Some(object) = value.as_object() else {
                    return true;
                };
                if object.len() != 1 {
                    return true;
                }
                let (kind, value) = object.iter().next().unwrap();
                if !value.is_object() {
                    return true;
                }
                if kind == "metainfo" {
                    return value["json_schema_version"] != 1;
                }
                !matches!(
                    kind.as_str(),
                    "table"
                        | "chain"
                        | "rule"
                        | "set"
                        | "map"
                        | "element"
                        | "flowtable"
                        | "counter"
                        | "quota"
                        | "ct helper"
                        | "ct timeout"
                        | "ct expectation"
                        | "limit"
                        | "synproxy"
                        | "secmark"
                )
            })
        {
            return Err(EngineError::FirewallVerification);
        }
        Ok(Self {
            objects: objects.clone(),
            links: Vec::new(),
        })
    }

    /// Turns the interface names nft 1.0.x lists for oif/iif, even with -n,
    /// into indices. An error leaves the unknown name in place.
    fn index_interfaces(&mut self) -> Result<(), EngineError> {
        for object in &mut self.objects {
            let Some(expressions) = object
                .get_mut("rule")
                .and_then(|rule| rule.get_mut("expr"))
                .and_then(Value::as_array_mut)
            else {
                continue;
            };
            for expression in expressions {
                normalize_interface_index(expression, |name| {
                    let index = interface_index(name)?;
                    self.links.push((index, name.to_owned()));
                    Some(index)
                })?;
            }
        }
        Ok(())
    }

    fn has_flowtable(&self) -> bool {
        self.objects
            .iter()
            .any(|object| object.get("flowtable").is_some())
    }

    /// Those of this session's tables that exist, whatever they contain.
    fn tables(&self, id: Uuid) -> Result<Vec<Table>, EngineError> {
        let name = table_name(id);
        let mut tables = Vec::new();
        for family in FAMILIES {
            if let Some(handle) = self.handle_of(family, &name)? {
                tables.push((family, handle));
            }
        }
        Ok(tables)
    }

    /// The kernel handle of this family's table `name`, whatever it contains.
    fn handle_of(&self, family: &str, name: &str) -> Result<Option<u64>, EngineError> {
        let mut tables = self.objects.iter().filter_map(|object| {
            object
                .get("table")
                .filter(|table| table["family"] == family && table["name"] == name)
        });
        let Some(table) = tables.next() else {
            return Ok(None);
        };
        if tables.next().is_some() {
            return Err(EngineError::FirewallVerification);
        }
        table["handle"]
            .as_u64()
            .filter(|handle| *handle > 0)
            .map(Some)
            .ok_or(EngineError::FirewallVerification)
    }

    /// Everything in this session's tables.
    fn owned(&self, id: Uuid) -> Result<Vec<Value>, EngineError> {
        let name = table_name(id);
        let mut objects = Vec::new();
        for family in FAMILIES {
            objects.extend(self.owned_by(family, &name)?);
        }
        Ok(objects)
    }

    /// Everything in this family's table `name`; another kind of object than
    /// the guards create there is a conflict.
    fn owned_by(&self, family: &str, name: &str) -> Result<Vec<Value>, EngineError> {
        let mut result = Vec::new();
        for object in &self.objects {
            let (kind, value) = object.as_object().unwrap().iter().next().unwrap();
            if value.get("family") != Some(&json!(family)) {
                continue;
            }
            if value.get(if kind == "table" { "name" } else { "table" }) != Some(&json!(name)) {
                continue;
            }
            if !matches!(
                kind.as_str(),
                "table" | "chain" | "rule" | "set" | "counter"
            ) {
                return Err(EngineError::FirewallConflict);
            }
            result.push(object.clone());
        }
        Ok(result)
    }

    /// Whether the inet table `name` holds exactly `expected` (as nft lists
    /// it, interval sets by coverage), and nothing else.
    fn holds(&self, name: &str, expected: &[Value]) -> Result<bool, EngineError> {
        let mut actual = match self.owned_by(INET, name) {
            Ok(actual) => actual,
            Err(EngineError::FirewallConflict) => return Ok(false),
            Err(error) => return Err(error),
        };
        for object in &mut actual {
            let is_set = object.get("set").is_some();
            let value = object
                .as_object_mut()
                .unwrap()
                .values_mut()
                .next()
                .unwrap()
                .as_object_mut()
                .ok_or(EngineError::FirewallVerification)?;
            value.remove("handle");
            if value.get("flags") == Some(&json!([])) {
                value.remove("flags");
            }
            if is_set {
                let ipv4 = value["type"] == "ipv4_addr";
                let listed = value.remove("elem").unwrap_or(json!([]));
                value.insert("elem".into(), coverage(&listed, ipv4)?);
            }
        }
        Ok(same_listing(actual, expected.to_vec()))
    }

    fn verify(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        index: Option<u32>,
        elements: Option<&DomainElements>,
    ) -> Result<Vec<Table>, EngineError> {
        if self.has_flowtable() {
            return Err(EngineError::FirewallConflict);
        }
        self.verify_owned(id, policy, index, elements)
    }

    fn verify_owned(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        index: Option<u32>,
        elements: Option<&DomainElements>,
    ) -> Result<Vec<Table>, EngineError> {
        // Another link has taken the tunnel's index: its traffic would pass
        // for the tunnel's.
        if let (Some(index), Some(link)) = (index, policy.link_name(id))
            && self
                .links
                .iter()
                .any(|(found, name)| *found == index && *name != link)
        {
            return Err(EngineError::FirewallVerification);
        }
        let mut actual = self.owned(id)?;
        let tables = self.tables(id)?;
        for object in &mut actual {
            let is_set = object.get("set").is_some();
            let is_counter = object.get("counter").is_some();
            let value = object
                .as_object_mut()
                .unwrap()
                .values_mut()
                .next()
                .unwrap()
                .as_object_mut()
                .ok_or(EngineError::FirewallVerification)?;
            value.remove("handle");
            if value.get("flags") == Some(&json!([])) {
                value.remove("flags");
            }
            // A counter's values change with every packet; only its presence
            // and identity are compared.
            if is_counter {
                for field in ["packets", "bytes"] {
                    value
                        .remove(field)
                        .as_ref()
                        .and_then(Value::as_u64)
                        .ok_or(EngineError::FirewallVerification)?;
                }
            }
            if is_set && self::sign_in::is_set(&value["name"]) {
                // What these hold is checked against the window's own list
                // (`Firewall::verify_sign_in`).
                value.remove("elem");
                if let Some(flags) = value.get_mut("flags").filter(|flags| flags.is_string()) {
                    // nft 1.1 lists a single flag bare.
                    *flags = json!([flags.take()]);
                }
            } else if is_set && is_prefix_set(&value["name"]) {
                let ipv4 = value["type"] == "ipv4_addr";
                let listed = value.remove("elem").unwrap_or(json!([]));
                value.insert("elem".into(), coverage(&listed, ipv4)?);
            } else if is_set {
                let listed = value.remove("elem").unwrap_or(json!([]));
                let (_, kind, ipv4) = DOMAIN_SETS
                    .iter()
                    .find(|(name, _, _)| value["name"] == *name)
                    .ok_or(EngineError::FirewallVerification)?;
                let mut actual = listed
                    .as_array()
                    .ok_or(EngineError::FirewallVerification)?
                    .iter()
                    .map(|element| {
                        element
                            .as_str()
                            .and_then(|text| text.parse::<IpAddr>().ok())
                            .filter(|address| address.is_ipv4() == *ipv4)
                            .ok_or(EngineError::FirewallVerification)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                actual.sort();
                if elements.is_some_and(|expected| expected.of(*kind, *ipv4) != actual) {
                    return Err(EngineError::FirewallVerification);
                }
            }
            if let Some(expressions) = value.get_mut("expr").and_then(Value::as_array_mut) {
                for expression in expressions {
                    // nft 1.0.9 lists the ICMPX code as a number even without
                    // -n; other versions may print its name.
                    if let Some(code) = expression
                        .get_mut("reject")
                        .and_then(|reject| reject.get_mut("expr"))
                        .filter(|code| *code == "port-unreachable")
                    {
                        *code = json!(PORT_UNREACHABLE);
                    }
                    normalize_ipsec_policy_number(expression);
                }
            }
        }
        let mut expected = policy.objects(id, index);
        for object in &mut expected {
            if let Some(set) = object.get_mut("set")
                && is_prefix_set(&set["name"])
            {
                let ipv4 = set["type"] == "ipv4_addr";
                set["elem"] = coverage(&set["elem"], ipv4)?;
            }
        }
        if !same_listing(actual, expected) {
            return Err(EngineError::FirewallVerification);
        }
        Ok(tables)
    }
}

/// nft orders a table's sets and chains differently across versions (1.0.9
/// lists sets first, 1.1.6 the chain first). Only rule order has meaning, so
/// declarations match in any order and rules must match exactly.
fn same_listing(actual: Vec<Value>, expected: Vec<Value>) -> bool {
    let split = |objects: Vec<Value>| -> (Vec<Value>, Vec<Value>) {
        objects
            .into_iter()
            .partition(|object| object.get("rule").is_some())
    };
    let (mut rules, mut declarations) = split(actual);
    let (mut expected_rules, expected_declarations) = split(expected);
    // Order matters within a chain only; nft may list the chains either way.
    // The sort is stable, so each chain keeps its rules' order.
    let chain = |rule: &Value| {
        rule["rule"]["chain"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    rules.sort_by_key(chain);
    expected_rules.sort_by_key(chain);
    rules == expected_rules
        && declarations.len() == expected_declarations.len()
        && expected_declarations.iter().all(|wanted| {
            declarations
                .iter()
                .position(|found| found == wanted)
                .map(|at| declarations.swap_remove(at))
                .is_some()
        })
}

/// nft 1.0.9 lists `ipsec out reqid N` with the default policy number
/// (`"spnum": 0`) that the rule was written without. Other numbers are kept,
/// so a changed rule still fails verification.
fn normalize_ipsec_policy_number(expression: &mut Value) {
    if let Some(ipsec) = expression
        .get_mut("match")
        .and_then(|condition| condition.get_mut("left"))
        .and_then(|left| left.get_mut("ipsec"))
        .and_then(Value::as_object_mut)
        && ipsec.get("spnum") == Some(&json!(0))
    {
        ipsec.remove("spnum");
    }
}

fn interface_index(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    // SAFETY: the CString is live and NUL terminated.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

fn normalize_interface_index(
    expression: &mut Value,
    resolve: impl FnOnce(&str) -> Option<u32>,
) -> Result<(), EngineError> {
    let Some(condition) = expression.get_mut("match") else {
        return Ok(());
    };
    if condition["left"] != meta("oif") && condition["left"] != meta("iif") {
        return Ok(());
    }
    // nft 1.0.9 lists `iif != 0`, which no interface's index can equal, as
    // "0": the one place an index of 0 is expected.
    let unset = condition["left"] == meta("iif") && condition["op"] == "!=";
    if let Some(name) = condition["right"].as_str() {
        let index = resolve(name)
            .or_else(|| name.parse::<u32>().ok())
            .filter(|index| *index > 0 || unset)
            .ok_or(EngineError::FirewallVerification)?;
        condition["right"] = json!(index);
    }
    Ok(())
}

pub(super) mod sign_in;
pub(crate) mod standing;
#[cfg(test)]
pub(super) mod tests;

/// `mvpi`/`mvpp` and 11 lowercase hex digits, as the remote-access engine names links.
fn valid_link(name: &str) -> bool {
    name.len() == 15
        && (name.starts_with("mvpi") || name.starts_with("mvpp"))
        && name[4..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

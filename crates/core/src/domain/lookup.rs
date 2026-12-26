//! Which DNS servers answer each name: resolvers the user adds, and the
//! names of the routing map wired to one of them, to the VPN's DNS, to this
//! computer's own, or to nobody (blocked).
//!
//! A resolver only answers lookups. Where the answered addresses go is the
//! traffic rules' decision alone ([`super::DomainRules`]).
use super::{DomainExit, DomainPattern, DomainRules, MAX_PATTERNS, holds};
use crate::model::DnsChoice;
use crate::policy::{RoutePlan, usable_unicast};
use ipnet::IpNet;
use std::net::IpAddr;
use thiserror::Error;

/// Resolvers one map may add.
pub const MAX_RESOLVERS: usize = 8;
/// Servers of one such resolver.
pub const MAX_RESOLVER_SERVERS: usize = 16;
/// Longest resolver id accepted; the desktop uses UUIDs.
const MAX_ID: usize = 64;

/// The ids of the resolvers every session has.
pub const TUNNEL_ID: &str = "tunnel";
pub const NETWORK_ID: &str = "network";
pub const BLOCKED_ID: &str = "blocked";

/// Who answers a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LookupTarget {
    /// The VPN's DNS servers.
    Tunnel,
    /// This computer's own DNS servers.
    Network,
    /// Nobody: the name does not exist.
    Blocked,
    /// The resolver at this position of [`LookupRoutes::resolvers`].
    Custom(usize),
}

/// A resolver the user added: plain DNS on port 53 at literal addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomResolver {
    pub id: String,
    pub addresses: Vec<IpAddr>,
    /// Asked through the tunnel, or around it.
    pub exit: DomainExit,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum LookupError {
    #[error("Use at most {max} resolvers.", max = MAX_RESOLVERS)]
    ResolverLimit,
    #[error("A resolver's id is empty, too long, reserved or used twice.")]
    ResolverId,
    #[error("Give each resolver between one and {max} servers.", max = MAX_RESOLVER_SERVERS)]
    ServerLimit,
    #[error("Each resolver's server must be a usable unicast IP address.")]
    InvalidServer,
    #[error("A name is wired to a resolver that does not exist.")]
    UnknownResolver,
    #[error("Names use this network's DNS, which the request leaves unused.")]
    NetworkUnused,
    #[error("Wire at most {max} valid names to resolvers.", max = MAX_PATTERNS)]
    InvalidPattern,
    #[error("The same name is wired to two resolvers.")]
    Conflict,
    #[error("The same server is reached both through the tunnel and directly.")]
    ServerConflict,
    #[error("A tunnel resolver's server is not an address the tunnel carries.")]
    OutsideTunnel,
    #[error("A direct resolver's server lies in a network wired to the tunnel.")]
    InsideTunnel,
}

/// The lookup side of the routing map, validated on construction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LookupRoutes {
    resolvers: Vec<CustomResolver>,
    /// One sorted pattern list per target (see [`holds`]).
    assigned: Vec<(LookupTarget, Vec<DomainPattern>)>,
    /// Who answers every other name; `None` follows its traffic.
    fallback: Option<LookupTarget>,
}

impl LookupRoutes {
    pub fn compile(choice: &DnsChoice) -> Result<Self, LookupError> {
        if choice.resolvers.len() > MAX_RESOLVERS {
            return Err(LookupError::ResolverLimit);
        }
        let mut resolvers: Vec<CustomResolver> = Vec::with_capacity(choice.resolvers.len());
        for input in &choice.resolvers {
            if input.id.is_empty()
                || input.id.len() > MAX_ID
                || !input
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                || [TUNNEL_ID, NETWORK_ID, BLOCKED_ID].contains(&input.id.as_str())
                || resolvers.iter().any(|known| known.id == input.id)
            {
                return Err(LookupError::ResolverId);
            }
            if input.addresses.is_empty() || input.addresses.len() > MAX_RESOLVER_SERVERS {
                return Err(LookupError::ServerLimit);
            }
            let mut addresses = Vec::with_capacity(input.addresses.len());
            for text in &input.addresses {
                let address: IpAddr = text.parse().map_err(|_| LookupError::InvalidServer)?;
                if !usable_unicast(address) {
                    return Err(LookupError::InvalidServer);
                }
                if !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
            resolvers.push(CustomResolver {
                id: input.id.clone(),
                addresses,
                exit: input.exit,
            });
        }
        let mut routes = Self {
            resolvers,
            assigned: Vec::new(),
            fallback: None,
        };
        let both_ways = routes
            .servers(DomainExit::Tunnel)
            .any(|server| routes.servers(DomainExit::Direct).any(|one| one == server));
        if both_ways {
            return Err(LookupError::ServerConflict);
        }
        let target = |id: &str| match routes.target(id) {
            Some(LookupTarget::Network) if !choice.split => Err(LookupError::NetworkUnused),
            Some(target) => Ok(target),
            None => Err(LookupError::UnknownResolver),
        };
        if choice
            .assignments
            .iter()
            .map(|assignment| assignment.patterns.len())
            .sum::<usize>()
            > MAX_PATTERNS
        {
            return Err(LookupError::InvalidPattern);
        }
        let mut assigned: Vec<(LookupTarget, Vec<DomainPattern>)> = Vec::new();
        for assignment in &choice.assignments {
            let target = target(&assignment.resolver)?;
            if assigned.iter().any(|(known, _)| *known == target) {
                return Err(LookupError::Conflict);
            }
            let mut patterns = assignment
                .patterns
                .iter()
                .map(|text| DomainPattern::parse_rule(text))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| LookupError::InvalidPattern)?;
            patterns.sort();
            patterns.dedup();
            if assigned
                .iter()
                .any(|(_, known)| super::share_a_name(known, &patterns))
            {
                return Err(LookupError::Conflict);
            }
            assigned.push((target, patterns));
        }
        let fallback = choice.fallback.as_deref().map(target).transpose()?;
        routes.assigned = assigned;
        routes.fallback = fallback;
        Ok(routes)
    }

    fn target(&self, id: &str) -> Option<LookupTarget> {
        match id {
            TUNNEL_ID => Some(LookupTarget::Tunnel),
            NETWORK_ID => Some(LookupTarget::Network),
            BLOCKED_ID => Some(LookupTarget::Blocked),
            id => self
                .resolvers
                .iter()
                .position(|resolver| resolver.id == id)
                .map(LookupTarget::Custom),
        }
    }

    /// The names wired to any resolver but this network's.
    pub fn wired_elsewhere(&self) -> impl Iterator<Item = &DomainPattern> {
        self.assigned
            .iter()
            .filter(|(target, _)| *target != LookupTarget::Network)
            .flat_map(|(_, names)| names)
    }

    /// Every name wired to a resolver, this network's included.
    pub fn wired_names(&self) -> impl Iterator<Item = &DomainPattern> {
        self.assigned.iter().flat_map(|(_, names)| names)
    }

    /// Every lookup follows its traffic.
    pub fn is_empty(&self) -> bool {
        self.fallback.is_none() && self.assigned.iter().all(|(_, names)| names.is_empty())
    }

    pub fn resolvers(&self) -> &[CustomResolver] {
        &self.resolvers
    }

    pub fn fallback(&self) -> Option<LookupTarget> {
        self.fallback
    }

    /// The servers of the added resolvers asked through `exit`.
    pub fn servers(&self, exit: DomainExit) -> impl Iterator<Item = IpAddr> + '_ {
        self.resolvers
            .iter()
            .filter(move |resolver| resolver.exit == exit)
            .flat_map(|resolver| resolver.addresses.iter().copied())
    }

    /// Who `name` is wired to. A longer name of `rules` that follows its
    /// traffic comes before a shorter wired one; `Some(None)` is that case,
    /// `None` a name nothing on the map holds. `name` is lowercase, and may
    /// hold labels no hostname has (`_ldap._tcp.example.com`): only the
    /// suffixes a pattern can name decide.
    pub fn wired(&self, rules: &DomainRules, name: &str) -> Option<Option<LookupTarget>> {
        let whole = name.contains('.').then_some((name, false));
        let suffixes = whole.into_iter().chain(
            name.match_indices('.')
                .map(|(dot, _)| (&name[dot + 1..], true)),
        );
        for (suffix, shorter) in suffixes {
            let covers = |patterns: &[DomainPattern]| {
                holds(patterns, suffix, false) || shorter && holds(patterns, suffix, true)
            };
            if let Some((target, _)) = self.assigned.iter().find(|(_, names)| covers(names)) {
                return Some(Some(*target));
            }
            if covers(rules.tunnel()) || covers(rules.direct()) {
                return Some(None);
            }
        }
        None
    }

    /// The plan with every tunnel resolver routed into the tunnel, once
    /// nothing contradicts the map: a tunnel resolver outside what the tunnel
    /// carries (`carried`) or in a network wired direct by hand could never
    /// answer, and a direct one in a network wired to the tunnel by hand
    /// would send that network's lookups around it. `vpn` lists the VPN's own
    /// servers, where they are known. `fixed` are the networks wired by hand;
    /// `local` those left off the tunnel, where a host route still takes a
    /// tunnel resolver, as it does the VPN's own.
    pub fn route(
        &self,
        plan: RoutePlan,
        fixed: &[IpNet],
        local: &[IpNet],
        vpn: &[IpAddr],
        carried: impl Fn(IpAddr) -> bool,
    ) -> Result<RoutePlan, LookupError> {
        let within = |networks: &[IpNet], address: IpAddr| {
            networks.iter().any(|network| network.contains(&address))
        };
        for server in self.servers(DomainExit::Direct) {
            if vpn.contains(&server) {
                return Err(LookupError::ServerConflict);
            }
            if within(fixed, server) && within(plan.destinations(), server) {
                return Err(LookupError::InsideTunnel);
            }
        }
        let tunnel: Vec<IpAddr> = self.servers(DomainExit::Tunnel).collect();
        for server in &tunnel {
            let wired_direct = within(fixed, *server)
                && !within(local, *server)
                && !within(plan.destinations(), *server);
            if wired_direct || !carried(*server) {
                return Err(LookupError::OutsideTunnel);
            }
        }
        plan.with_resolvers(&tunnel)
            .map_err(|_| LookupError::ServerLimit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DnsAssignment, DnsResolver};

    fn resolver(id: &str, addresses: &[&str], exit: DomainExit) -> DnsResolver {
        DnsResolver {
            id: id.into(),
            addresses: addresses.iter().map(|text| text.to_string()).collect(),
            exit,
        }
    }

    fn wire(resolver: &str, patterns: &[&str]) -> DnsAssignment {
        DnsAssignment {
            resolver: resolver.into(),
            patterns: patterns.iter().map(|text| text.to_string()).collect(),
        }
    }

    fn choice() -> DnsChoice {
        DnsChoice {
            split: true,
            resolvers: vec![
                resolver("office", &["10.8.0.53"], DomainExit::Tunnel),
                resolver("home", &["192.0.2.53", "2001:db8::53"], DomainExit::Direct),
            ],
            assignments: vec![
                wire("office", &["corp.example"]),
                wire("blocked", &["*.ads.example"]),
            ],
            fallback: Some("home".into()),
            ..Default::default()
        }
    }

    #[test]
    fn every_malformed_choice_is_refused() {
        assert!(LookupRoutes::compile(&choice()).is_ok());
        let refused = |change: &dyn Fn(&mut DnsChoice), expected: LookupError| {
            let mut value = choice();
            change(&mut value);
            assert_eq!(LookupRoutes::compile(&value), Err(expected));
        };
        refused(
            &|c| {
                c.resolvers = (0..9)
                    .map(|n| resolver(&format!("r{n}"), &["192.0.2.1"], DomainExit::Direct))
                    .collect()
            },
            LookupError::ResolverLimit,
        );
        for id in ["", "tunnel", "network", "blocked", "home", "a b"] {
            refused(&|c| c.resolvers[0].id = id.into(), LookupError::ResolverId);
        }
        refused(
            &|c| c.resolvers[0].id = "x".repeat(65),
            LookupError::ResolverId,
        );
        refused(
            &|c| c.resolvers[0].addresses.clear(),
            LookupError::ServerLimit,
        );
        refused(
            &|c| c.resolvers[0].addresses = (0..17).map(|n| format!("192.0.2.{n}")).collect(),
            LookupError::ServerLimit,
        );
        for address in [
            "dns.example",
            "192.0.2.53:53",
            "0.0.0.0",
            "127.0.0.53",
            "169.254.1.1",
            "224.0.0.251",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "ff02::fb",
            "::ffff:192.0.2.1",
        ] {
            refused(
                &|c| c.resolvers[0].addresses = vec![address.into()],
                LookupError::InvalidServer,
            );
        }
        refused(
            &|c| c.resolvers[0].addresses = vec!["192.0.2.53".into()],
            LookupError::ServerConflict,
        );
        refused(
            &|c| c.assignments[0].resolver = "gone".into(),
            LookupError::UnknownResolver,
        );
        refused(
            &|c| c.fallback = Some("gone".into()),
            LookupError::UnknownResolver,
        );
        refused(
            &|c| {
                c.split = false;
                c.fallback = Some("network".into());
            },
            LookupError::NetworkUnused,
        );
        refused(
            &|c| c.assignments[0].patterns = vec!["com".into()],
            LookupError::InvalidPattern,
        );
        refused(
            &|c| {
                c.assignments[0].patterns = (0..=MAX_PATTERNS)
                    .map(|n| format!("h{n}.example"))
                    .collect()
            },
            LookupError::InvalidPattern,
        );
        refused(
            &|c| c.assignments[1].patterns = vec!["*.corp.example".into()],
            LookupError::Conflict,
        );
        refused(
            &|c| c.assignments[1].resolver = "office".into(),
            LookupError::Conflict,
        );
    }

    #[test]
    fn the_longest_name_decides_wired_or_not() {
        let routes = LookupRoutes::compile(&choice()).unwrap();
        let rules = DomainRules::compile(
            &["corp.example".into(), "api.corp.example".into()],
            &[],
            &[],
        )
        .unwrap();
        let office = Some(Some(LookupTarget::Custom(0)));
        assert_eq!(routes.wired(&rules, "corp.example"), office);
        assert_eq!(routes.wired(&rules, "www.corp.example"), office);
        assert_eq!(routes.wired(&rules, "_ldap._tcp.corp.example"), office);
        // Longer, and follows its traffic.
        assert_eq!(routes.wired(&rules, "v1.api.corp.example"), Some(None));
        assert_eq!(
            routes.wired(&rules, "x.ads.example"),
            Some(Some(LookupTarget::Blocked))
        );
        assert_eq!(routes.wired(&rules, "ads.example"), None);
        assert_eq!(routes.wired(&rules, "example"), None);
        assert_eq!(routes.fallback(), Some(LookupTarget::Custom(1)));
    }

    #[test]
    fn resolvers_are_routed_unless_they_contradict_the_map() {
        let routes = LookupRoutes::compile(&choice()).unwrap();
        let nets = |values: &[&str]| -> Vec<IpNet> {
            values.iter().map(|value| value.parse().unwrap()).collect()
        };
        let plan = |values: &[&str]| RoutePlan::from_destinations(&nets(values)).unwrap();
        let routed = routes
            .route(plan(&["198.51.100.0/24"]), &[], &[], &[], |_| true)
            .unwrap();
        assert_eq!(
            routed.destinations(),
            nets(&["10.8.0.53/32", "198.51.100.0/24"])
        );
        // A full tunnel does not make a direct resolver a contradiction.
        assert!(
            routes
                .route(plan(&["0.0.0.0/0", "::/0"]), &[], &[], &[], |_| true)
                .is_ok()
        );
        assert_eq!(
            routes
                .route(
                    plan(&["192.0.2.0/24"]),
                    &nets(&["192.0.2.0/24"]),
                    &[],
                    &[],
                    |_| true
                )
                .unwrap_err(),
            LookupError::InsideTunnel
        );
        assert_eq!(
            routes
                .route(
                    plan(&["198.51.100.0/24"]),
                    &nets(&["10.8.0.0/24"]),
                    &[],
                    &[],
                    |_| true
                )
                .unwrap_err(),
            LookupError::OutsideTunnel
        );
        assert_eq!(
            routes
                .route(plan(&["198.51.100.0/24"]), &[], &[], &[], |_| false)
                .unwrap_err(),
            LookupError::OutsideTunnel
        );
        assert_eq!(
            routes
                .route(
                    plan(&["198.51.100.0/24"]),
                    &[],
                    &[],
                    &["192.0.2.53".parse().unwrap()],
                    |_| true
                )
                .unwrap_err(),
            LookupError::ServerConflict
        );
    }
}

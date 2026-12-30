//! Owned policy routing only. DNS and traffic filtering are separate requirements.
use super::domains::LearnedRoutes;
use super::{EngineError, backend::cancelled};
use crate::other_vpns::Yield;
use futures_util::{Stream, StreamExt};
use ipnet::IpNet;
use mastervpn_core::{
    app_rules::{APP_RULE_PROTOCOL, AppMode, TUNNEL_ONLY_MARK},
    other_vpn::{
        self, Detected, LinkRoute, MULLVAD_MARK, PolicyRule, RuleSet, SESSION_PRIORITY,
        SESSION_PROTOCOL, SESSION_TABLE, SESSION_TABLE_MASK, STRONGSWAN_TABLE,
        TAILSCALE_BYPASS_MARK, TAILSCALE_MARK_MASK, TAILSCALE_SUBNET_MARK,
    },
    policy::RoutePlan,
};
use rtnetlink::{
    Handle, IpVersion, RouteMessageBuilder,
    packet_core::{
        NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_MULTIPART, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
    },
    packet_route::{
        AddressFamily, RouteNetlinkMessage,
        address::{AddressAttribute, AddressFlags, AddressMessage},
        link::{InfoKind, LinkAttribute, LinkInfo, LinkLayerType, LinkMessage},
        route::{
            RouteAddress, RouteAttribute, RouteFlags, RouteMessage, RouteProtocol, RouteScope,
            RouteType,
        },
        rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage, RuleUidRange},
    },
};
use std::{
    collections::HashSet,
    fs,
    future::Future,
    mem::discriminant,
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU32,
    path::Path,
    time::Duration,
};
use tokio::sync::watch;
use uuid::Uuid;

// These identifiers are part of journal schema 2. Do not change their derivation
// without retaining the ability to recover records written by that schema.
const PRIORITY: u32 = SESSION_PRIORITY;
/// Before the session's rule, which would send the helper's packets into the
/// tunnel they carry.
const HELPER_PRIORITY: u32 = PRIORITY - 1;
const METRIC: u32 = 100;
const MAIN_TABLE: u32 = 254;
/// Where the kernel notes this computer's own addresses.
const LOCAL_TABLE: u32 = 255;
const PROTOCOL: RouteProtocol = RouteProtocol::Other(SESSION_PROTOCOL);
/// What one dump may hold of the messages it is asked to keep. More refuses a
/// session or ends it; cleanup keeps only the session's own.
const MAX_INSPECTED: usize = 8192;
const DEADLINE: Duration = Duration::from_secs(5);
/// The routing table of tunnel-only apps, and the metric of the unreachable
/// default there: last, and still in place when the tunnel's link is gone.
const APP_TABLE: u32 = TUNNEL_ONLY_MARK;
const LAST_METRIC: u32 = u32::MAX;
const APP_PROTOCOL: RouteProtocol = RouteProtocol::Other(APP_RULE_PROTOCOL);

pub(super) fn table_id(id: Uuid) -> NonZeroU32 {
    NonZeroU32::new(SESSION_TABLE | (id.as_u128() as u32 & !SESSION_TABLE_MASK)).unwrap()
}

/// A new session's identity. Its mark never carries one of Tailscale's, which
/// would take our transport for tailscaled's own packets, and is not
/// Mullvad's.
pub(super) fn session_id() -> Uuid {
    loop {
        let id = Uuid::new_v4();
        if !taken(table_id(id).get()) {
            return id;
        }
    }
}

fn taken(mark: u32) -> bool {
    mark == MULLVAD_MARK
        || [TAILSCALE_BYPASS_MARK, TAILSCALE_SUBNET_MARK].contains(&(mark & TAILSCALE_MARK_MASK))
}

/// How the packets of apps set apart are routed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AppRoutes {
    pub mode: AppMode,
    /// The families the tunnel has an address in; a tunnel-only app has no
    /// other way out.
    pub ipv4: bool,
    pub ipv6: bool,
    /// What a tunnel-only app reaches as every other app does: the local
    /// networks. Those of other VPNs left reachable go to the tunnel.
    pub thrown: Vec<IpNet>,
}

impl AppRoutes {
    fn carries(&self, family: AddressFamily) -> bool {
        if family == AddressFamily::Inet {
            self.ipv4
        } else {
            self.ipv6
        }
    }

    /// One family's networks that leave the table of tunnel-only apps.
    fn thrown(&self, family: AddressFamily) -> impl Iterator<Item = &IpNet> {
        self.thrown
            .iter()
            .filter(move |network| address_family(network.addr()) == family)
    }
}

/// The way to the server for a helper that runs as its own user and cannot
/// mark its sockets: this user's packets to that one address use the main
/// table, so a connection made while the tunnel is up starts from the
/// physical link's address. Everyone else's stay in the tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HelperRoute {
    pub uid: u32,
    pub server: Ipv4Addr,
}

impl HelperRoute {
    fn message(&self) -> RuleMessage {
        let mut message = RuleMessage::default();
        message.header.family = AddressFamily::Inet;
        message.header.action = RuleAction::ToTable;
        message.header.dst_len = 32;
        message.attributes = vec![
            RuleAttribute::Destination(self.server.into()),
            RuleAttribute::Table(MAIN_TABLE),
            RuleAttribute::Priority(HELPER_PRIORITY),
            RuleAttribute::UidRange(RuleUidRange {
                start: self.uid,
                end: self.uid,
            }),
            RuleAttribute::Protocol(PROTOCOL),
        ];
        message
    }

    /// Whether `rule` is exactly this helper's route.
    fn owns(self, rule: &RuleMessage) -> bool {
        Self::read(rule) == Some(self)
    }

    /// The helper's route a rule is; `None` for a rule that says anything
    /// else or more.
    fn read(rule: &RuleMessage) -> Option<Self> {
        if rule.header.family != AddressFamily::Inet
            || rule.header.action != RuleAction::ToTable
            || !rule.header.flags.is_empty()
            || (
                rule.header.src_len,
                rule.header.dst_len,
                rule.header.tos,
                rule_table(rule),
            ) != (0, 32, 0, MAIN_TABLE)
        {
            return None;
        }
        let (mut uid, mut server) = (None, None);
        let (mut placed, mut ours) = (false, false);
        for attribute in &rule.attributes {
            match attribute {
                RuleAttribute::UidRange(range) if range.start == range.end => {
                    uid = Some(range.start);
                }
                RuleAttribute::Destination(IpAddr::V4(address)) => server = Some(*address),
                RuleAttribute::Priority(HELPER_PRIORITY) => placed = true,
                RuleAttribute::Protocol(PROTOCOL) => ours = true,
                RuleAttribute::Table(_)
                | RuleAttribute::SuppressPrefixLen(u32::MAX)
                | RuleAttribute::SuppressIfGroup(u32::MAX) => {}
                _ => return None,
            }
        }
        (placed && ours).then_some(Self {
            uid: uid?,
            server: server?,
        })
    }
}

/// Every rule and route the kernel listed for one check, per family.
#[derive(Default)]
pub(super) struct Inventory {
    rules: Vec<RuleMessage>,
    routes: Vec<RouteMessage>,
}

pub(super) struct LinuxRoutes {
    handle: Handle,
    cancellation: watch::Receiver<bool>,
    /// The session's own helper's route. Every other one is a foreign rule.
    helper: Option<HelperRoute>,
}

impl LinuxRoutes {
    pub fn new(handle: Handle, cancellation: watch::Receiver<bool>) -> Self {
        Self {
            handle,
            cancellation,
            helper: None,
        }
    }

    pub fn with_helper(mut self, helper: Option<HelperRoute>) -> Self {
        self.helper = helper;
        self
    }

    async fn bounded<T>(
        &self,
        operation: impl Future<Output = Result<T, EngineError>>,
        cancellable: bool,
    ) -> Result<T, EngineError> {
        tokio::select! {
            result = tokio::time::timeout(DEADLINE, operation) => result.map_err(|_| EngineError::Timeout)?,
            _ = cancelled(self.cancellation.clone()), if cancellable => Err(EngineError::Cancelled),
        }
    }

    async fn rules(
        &self,
        family: IpVersion,
        cancellable: bool,
    ) -> Result<Vec<RuleMessage>, EngineError> {
        self.rules_where(family, cancellable, |_| true).await
    }

    async fn rules_where(
        &self,
        family: IpVersion,
        cancellable: bool,
        keep: impl Fn(&RuleMessage) -> bool,
    ) -> Result<Vec<RuleMessage>, EngineError> {
        let mut message = RuleMessage::default();
        message.header.family = match family {
            IpVersion::V4 => AddressFamily::Inet,
            IpVersion::V6 => AddressFamily::Inet6,
        };
        self.dump(
            RouteNetlinkMessage::GetRule(message),
            |message| {
                if let RouteNetlinkMessage::NewRule(rule) = message {
                    Some(rule)
                } else {
                    None
                }
            },
            keep,
            cancellable,
        )
        .await
    }

    async fn routes(
        &self,
        family: AddressFamily,
        cancellable: bool,
    ) -> Result<Vec<RouteMessage>, EngineError> {
        self.routes_where(family, cancellable, |_| true).await
    }

    async fn routes_where(
        &self,
        family: AddressFamily,
        cancellable: bool,
        keep: impl Fn(&RouteMessage) -> bool,
    ) -> Result<Vec<RouteMessage>, EngineError> {
        let mut message = RouteMessage::default();
        message.header.address_family = family;
        self.dump(
            RouteNetlinkMessage::GetRoute(message),
            |message| {
                if let RouteNetlinkMessage::NewRoute(route) = message {
                    Some(route)
                } else {
                    None
                }
            },
            |route| configured(route) && keep(route),
            cancellable,
        )
        .await
    }

    async fn dump<T>(
        &self,
        message: RouteNetlinkMessage,
        decode: fn(RouteNetlinkMessage) -> Option<T>,
        keep: impl Fn(&T) -> bool,
        cancellable: bool,
    ) -> Result<Vec<T>, EngineError> {
        let mut request = NetlinkMessage::from(message);
        request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
        let stream = self
            .handle
            .clone()
            .request(request)
            .map_err(|_| EngineError::Netlink)?;
        self.bounded(collect_dump(stream, decode, keep), cancellable)
            .await
    }

    /// Whether a session may start, or wait for its server, beside the rules
    /// and routes in place. `apps`: whether it sets apps apart.
    pub async fn available(
        &self,
        table: u32,
        plan: &RoutePlan,
        apps: bool,
    ) -> Result<(), EngineError> {
        if apps || routes_ipv4(plan) {
            check_reverse_path_filtering()?;
        }
        let mut inventory = Inventory::default();
        for (version, family) in families() {
            let routes = self.routes(family, true).await?;
            let rules = self.rules(version, true).await?;
            let foreign = foreign_rules(
                rules
                    .iter()
                    .filter(|rule| !self.helper.is_some_and(|helper| helper.owns(rule))),
                ipsec_idle(&routes),
            )
            .ok_or(EngineError::RoutingConflict)?;
            // All of Tailscale's rules or none: a part is not its set.
            if foreign.iter().any(|(set, _)| *set == RuleSet::Tailscale)
                && !holds_tailscale(&foreign)
            {
                return Err(EngineError::RoutingConflict);
            }
            if routes.iter().any(|route| in_session_tables(route, table)) {
                return Err(EngineError::RoutingConflict);
            }
            inventory.add(rules, routes);
        }
        inventory.exit_node()
    }

    /// The rules and routes in place, unjudged.
    pub async fn inventory(&self) -> Result<Inventory, EngineError> {
        let mut inventory = Inventory::default();
        for (version, family) in families() {
            inventory.add(
                self.rules(version, true).await?,
                self.routes(family, true).await?,
            );
        }
        Ok(inventory)
    }

    /// The physical link the main table sends each of `addresses` through,
    /// never one of `excluded`. An address without one is left out.
    pub async fn physical_links(
        &self,
        addresses: &[IpAddr],
        excluded: &[u32],
    ) -> Result<Vec<(IpAddr, u32)>, EngineError> {
        let mut found = Vec::with_capacity(addresses.len());
        for (_, family) in families() {
            let wanted: Vec<IpAddr> = addresses
                .iter()
                .copied()
                .filter(|address| address_family(*address) == family)
                .collect();
            if wanted.is_empty() {
                continue;
            }
            let routes = self.routes(family, true).await?;
            found.extend(wanted.into_iter().filter_map(|address| {
                physical_link(&routes, address, excluded).map(|index| (address, index))
            }));
        }
        Ok(found)
    }

    /// The links other VPN software could use.
    pub async fn links(&self) -> Result<Vec<other_vpn::Link>, EngineError> {
        Ok(self.dump_links().await?.iter().map(link_view).collect())
    }

    /// The links to local networks (see [`other_vpn::lan_link`]), by index.
    pub async fn lan_links(&self) -> Result<Vec<u32>, EngineError> {
        let links = self.dump_links().await?;
        Ok(links
            .iter()
            .filter(|link| is_lan(link))
            .map(|link| link.header.index)
            .collect())
    }

    async fn dump_links(&self) -> Result<Vec<LinkMessage>, EngineError> {
        self.dump(
            RouteNetlinkMessage::GetLink(LinkMessage::default()),
            |message| {
                if let RouteNetlinkMessage::NewLink(link) = message {
                    Some(link)
                } else {
                    None
                }
            },
            |_| true,
            true,
        )
        .await
    }

    async fn add_route(&self, message: RouteMessage, cancellable: bool) -> Result<(), EngineError> {
        self.bounded(
            async {
                self.handle
                    .route()
                    .add(message)
                    .execute()
                    .await
                    .map_err(|_| EngineError::Netlink)
            },
            cancellable,
        )
        .await
    }

    /// `learned` is present while domain rules are active: their host routes
    /// join the table, and both families' policy rules exist so an answer of
    /// either family can be routed.
    pub async fn apply(
        &self,
        index: u32,
        table: u32,
        plan: &RoutePlan,
        learned: Option<&LearnedRoutes>,
        yielded: &Yield,
        apps: Option<&AppRoutes>,
    ) -> Result<(), EngineError> {
        // Populate the table before making it reachable from policy rules.
        for network in yielded.thrown() {
            let message = throw_route_message(table, network)?;
            self.add_route(message, true).await?;
        }
        for prefix in tunnel_routes(plan, yielded) {
            let message = route_message(index, table, prefix.addr(), prefix.prefix_len())?;
            self.add_route(message, true).await?;
        }
        if let Some(learned) = learned {
            self.add_learned(index, table, learned, true).await?;
        }
        for prefix in unreachable_routes(plan, yielded) {
            let message = blocked_route_message(table, prefix.addr(), prefix.prefix_len())?;
            self.add_route(message, true).await?;
        }
        if let Some(apps) = apps {
            self.apply_apps(index, apps).await?;
        }
        for (_, family) in families() {
            if needs_rule(plan, learned.is_some(), family) {
                self.add_rule(rule_message(family, table)).await?;
            }
        }
        self.verify(Some(index), table, plan, learned, yielded, apps)
            .await
            .map(|_| ())
    }

    async fn add_rule(&self, message: RuleMessage) -> Result<(), EngineError> {
        let mut request = self.handle.rule().add();
        *request.message_mut() = message;
        self.bounded(
            async { request.execute().await.map_err(|_| EngineError::Netlink) },
            true,
        )
        .await
    }

    /// The marked packets' rules, and the table of tunnel-only apps first.
    async fn apply_apps(&self, index: u32, apps: &AppRoutes) -> Result<(), EngineError> {
        for (_, family) in families() {
            if apps.mode == AppMode::TunnelOnly {
                let default = default_network(family);
                self.add_route(last_route_message(default)?, true).await?;
                for network in apps.thrown(family) {
                    self.add_route(throw_route_message(APP_TABLE, *network)?, true)
                        .await?;
                }
                if apps.carries(family) {
                    let message = route_message(index, APP_TABLE, default.addr(), 0)?;
                    self.add_route(message, true).await?;
                }
            }
            for rule in apps.mode.rules() {
                self.add_rule(app_rule_message(family, rule)).await?;
            }
        }
        Ok(())
    }

    pub async fn add_helper(&self, route: HelperRoute) -> Result<(), EngineError> {
        self.add_rule(route.message()).await?;
        self.verify_helper(route).await
    }

    /// Whether `expected` is the one helper's route in place.
    pub async fn verify_helper(&self, expected: HelperRoute) -> Result<(), EngineError> {
        let rules = self.rules(IpVersion::V4, true).await?;
        if rules.iter().filter_map(HelperRoute::read).eq([expected]) {
            Ok(())
        } else {
            Err(EngineError::RoutingVerification)
        }
    }

    /// Host routes for addresses the forwarder learned: through the tunnel,
    /// or `throw` so the lookup continues in the main table.
    pub async fn add_learned(
        &self,
        index: u32,
        table: u32,
        learned: &LearnedRoutes,
        cancellable: bool,
    ) -> Result<(), EngineError> {
        for address in &learned.tunnel {
            let message = route_message(index, table, *address, host_length(*address))?;
            self.add_route(message, cancellable).await?;
        }
        for address in &learned.direct {
            let message = throw_route_message(table, IpNet::from(*address))?;
            self.add_route(message, cancellable).await?;
        }
        Ok(())
    }

    /// Without an `index` the tunnel's link is gone, and with it the routes
    /// through it: then the rest must be there, and nothing more.
    pub async fn verify(
        &self,
        index: Option<u32>,
        table: u32,
        plan: &RoutePlan,
        learned: Option<&LearnedRoutes>,
        yielded: &Yield,
        apps: Option<&AppRoutes>,
    ) -> Result<Inventory, EngineError> {
        if apps.is_some() || routes_ipv4(plan) {
            check_reverse_path_filtering()?;
        }
        let mut inventory = Inventory::default();
        let (destinations, unreachable, thrown) = (
            tunnel_routes(plan, yielded),
            unreachable_routes(plan, yielded),
            yielded.thrown(),
        );
        for (version, family) in families() {
            let of_family = |prefixes: &'_ [IpNet]| -> Vec<IpNet> {
                prefixes
                    .iter()
                    .filter(|prefix| address_family(prefix.addr()) == family)
                    .copied()
                    .collect()
            };
            let mut expected = of_family(&destinations);
            let blocked = of_family(&unreachable);
            let handed_back = of_family(&thrown);
            let empty = LearnedRoutes::default();
            let learned_routes = learned.unwrap_or(&empty);
            let mut tunnel: Vec<_> = learned_routes
                .tunnel
                .iter()
                .filter(|address| address_family(**address) == family)
                .collect();
            if index.is_none() {
                expected.clear();
                tunnel.clear();
            }
            let direct: Vec<_> = learned_routes
                .direct
                .iter()
                .filter(|address| address_family(**address) == family)
                .collect();
            let all_routes = self.routes(family, true).await?;
            let rules = self.rules(version, true).await?;
            // Tailscale's own rules may come and go: whatever they divert, the
            // guard lets out only what it pinned.
            if foreign_rules(
                rules
                    .iter()
                    .filter(|rule| !session_rule(rule, table, self.helper, apps)),
                ipsec_idle(&all_routes),
            )
            .is_none()
            {
                return Err(EngineError::RoutingVerification);
            }
            if !apps_match(&rules, &all_routes, index, family, apps) {
                return Err(EngineError::RoutingVerification);
            }
            // Those in the session's tables are compared one by one.
            if let Some(index) = index
                && all_routes.iter().any(|route| {
                    leaves_by(route, index)
                        && !in_session_tables(route, table)
                        && !follows_an_address(route)
                })
            {
                crate::log_error!(
                    "engine",
                    "The tunnel's link has a route of another program."
                );
                return Err(EngineError::RoutingVerification);
            }
            let relevant: Vec<_> = rules
                .iter()
                .filter(|rule| rule_table(rule) == table)
                .collect();
            if relevant.len() != usize::from(needs_rule(plan, learned.is_some(), family))
                || relevant.iter().any(|rule| !owns_rule(rule, table))
            {
                return Err(EngineError::RoutingVerification);
            }
            let routes: Vec<_> = all_routes
                .iter()
                .filter(|route| route_table(route) == table)
                .collect();
            let wanted = Wanted {
                expected: &expected,
                blocked: &blocked,
                tunnel: &tunnel,
                direct: &direct,
                handed_back: &handed_back,
            };
            if !table_matches(&routes, index, table, &wanted) {
                return Err(EngineError::RoutingVerification);
            }
            inventory.add(rules, all_routes);
        }
        inventory.exit_node()?;
        Ok(inventory)
    }

    /// Removes learned host routes. Callers order this against the guard: a
    /// direct (`throw`) route goes before its guard element, so the address
    /// falls back into the tunnel; a tunnel route goes alone, so the address
    /// stays blocked.
    pub async fn remove_learned(
        &self,
        index: u32,
        table: u32,
        learned: &LearnedRoutes,
        cancellable: bool,
    ) -> Result<(), EngineError> {
        let mut messages = Vec::with_capacity(learned.tunnel.len() + learned.direct.len());
        for address in &learned.direct {
            messages.push(throw_route_message(table, IpNet::from(*address))?);
        }
        for address in &learned.tunnel {
            messages.push(route_message(
                index,
                table,
                *address,
                host_length(*address),
            )?);
        }
        for message in messages {
            self.bounded(
                async {
                    self.handle
                        .route()
                        .del(message)
                        .execute()
                        .await
                        .map_err(|_| EngineError::Netlink)
                },
                cancellable,
            )
            .await?;
        }
        Ok(())
    }

    /// See [`check_addresses`].
    pub async fn verify_addresses(
        &self,
        index: u32,
        expected: &[ipnet::IpNet],
        alone: bool,
    ) -> Result<(), EngineError> {
        let addresses = self
            .dump(
                RouteNetlinkMessage::GetAddress(AddressMessage::default()),
                |message| {
                    if let RouteNetlinkMessage::NewAddress(address) = message {
                        Some(address)
                    } else {
                        None
                    }
                },
                |_| true,
                true,
            )
            .await?;
        check_addresses(&addresses, index, expected, alone)
    }

    /// Removes the owned policy rules, then the owned unreachable and throw
    /// routes, which are not tied to a link, those for apps included. Tunnel
    /// routes disappear with their link instead. However many rules and routes
    /// others added, they do not get in the way.
    pub async fn remove_rules(&self, table: u32) -> Result<(), EngineError> {
        self.remove_policy_rules(table).await?;
        for (_, family) in families() {
            let owned = |route: &RouteMessage| outlives_link(route, table);
            for route in self.routes_where(family, false, owned).await? {
                let result = self
                    .bounded(
                        async {
                            self.handle
                                .route()
                                .del(route)
                                .execute()
                                .await
                                .map_err(|_| EngineError::Netlink)
                        },
                        false,
                    )
                    .await;
                if result.is_err() {
                    return Err(EngineError::CleanupIncomplete);
                }
            }
            if !self.routes_where(family, false, owned).await?.is_empty() {
                return Err(EngineError::CleanupIncomplete);
            }
        }
        Ok(())
    }

    async fn remove_policy_rules(&self, table: u32) -> Result<(), EngineError> {
        let relevant_rule = |rule: &RuleMessage| of_session(rule, table);
        for (version, _) in families() {
            let relevant = self
                .rules_where(version.clone(), false, relevant_rule)
                .await?;
            if relevant.iter().any(|rule| {
                rule_table(rule) == table
                    && !owns_rule(rule, table)
                    && HelperRoute::read(rule).is_none()
            }) {
                return Err(EngineError::OwnershipChanged);
            }
            for rule in relevant {
                let result = self
                    .bounded(
                        async {
                            self.handle
                                .rule()
                                .del(rule)
                                .execute()
                                .await
                                .map_err(|_| EngineError::Netlink)
                        },
                        false,
                    )
                    .await;
                if result.is_err()
                    && !self
                        .rules_where(version.clone(), false, relevant_rule)
                        .await?
                        .is_empty()
                {
                    return result;
                }
            }
            if !self
                .rules_where(version, false, relevant_rule)
                .await?
                .is_empty()
            {
                return Err(EngineError::CleanupIncomplete);
            }
        }
        Ok(())
    }

    pub async fn verify_removed(&self, table: u32) -> Result<(), EngineError> {
        for (version, family) in families() {
            let rules = self
                .rules_where(version, false, |rule| of_session(rule, table))
                .await?;
            let routes = self
                .routes_where(family, false, |route| in_session_tables(route, table))
                .await?;
            if !rules.is_empty() || !routes.is_empty() {
                // Routes attached to our link disappear with that link. Anything
                // remaining is an unexpected object; preserve it for inspection.
                return Err(EngineError::CleanupIncomplete);
            }
        }
        Ok(())
    }
}

/// The whole dump, or an error. Of its messages only those to `keep` are
/// stored and count towards the limit.
async fn collect_dump<T>(
    stream: impl Stream<Item = NetlinkMessage<RouteNetlinkMessage>>,
    decode: fn(RouteNetlinkMessage) -> Option<T>,
    keep: impl Fn(&T) -> bool,
) -> Result<Vec<T>, EngineError> {
    futures_util::pin_mut!(stream);
    let mut values = Vec::new();
    let mut complete = false;
    while let Some(message) = stream.next().await {
        if complete || message.header.flags & NLM_F_DUMP_INTR != 0 {
            return Err(EngineError::Netlink);
        }
        match message.payload {
            NetlinkPayload::InnerMessage(value) if message.header.flags & NLM_F_MULTIPART != 0 => {
                let value = decode(value).ok_or(EngineError::Netlink)?;
                if !keep(&value) {
                    continue;
                }
                if values.len() == MAX_INSPECTED {
                    return Err(EngineError::RoutingConflict);
                }
                values.push(value);
            }
            NetlinkPayload::Done(done) if done.code == 0 => complete = true,
            _ => return Err(EngineError::Netlink),
        }
    }
    if complete {
        Ok(values)
    } else {
        Err(EngineError::Netlink)
    }
}

fn families() -> [(IpVersion, AddressFamily); 2] {
    [
        (IpVersion::V4, AddressFamily::Inet),
        (IpVersion::V6, AddressFamily::Inet6),
    ]
}

fn address_family(address: IpAddr) -> AddressFamily {
    if address.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    }
}

fn rule_message(family: AddressFamily, table: u32) -> RuleMessage {
    let mut message = RuleMessage::default();
    message.header.family = family;
    message.header.action = RuleAction::ToTable;
    message.header.flags = RuleFlags::Invert;
    message.attributes = vec![
        RuleAttribute::Table(table),
        RuleAttribute::Priority(PRIORITY),
        RuleAttribute::FwMark(table),
        RuleAttribute::FwMask(u32::MAX),
        RuleAttribute::Protocol(PROTOCOL),
    ];
    message
}

fn app_rule_message(family: AddressFamily, rule: &PolicyRule) -> RuleMessage {
    let mut message = RuleMessage::default();
    message.header.family = family;
    message.attributes = vec![
        RuleAttribute::Priority(rule.priority),
        RuleAttribute::Protocol(APP_PROTOCOL),
    ];
    if let Some((mark, mask)) = rule.mark {
        message.attributes.push(RuleAttribute::FwMark(mark));
        message.attributes.push(RuleAttribute::FwMask(mask));
    }
    match rule.action {
        other_vpn::RuleAction::Lookup(table) => {
            message.header.action = RuleAction::ToTable;
            message.attributes.push(RuleAttribute::Table(table));
        }
        other_vpn::RuleAction::Unreachable => message.header.action = RuleAction::Unreachable,
    }
    message
}

/// One of the rules `mode` adds.
fn owns_app_rule(rule: &RuleMessage, mode: AppMode) -> bool {
    app_policy(rule).is_some_and(|policy| mode.rules().contains(&policy))
}

fn app_policy(rule: &RuleMessage) -> Option<PolicyRule> {
    let view = RuleView::parse(rule)?;
    if view.protocol != Some(APP_PROTOCOL) {
        return None;
    }
    view.policy(rule)
}

/// A rule cleanup takes away: the session's own, or one for apps, whichever
/// kind an earlier run set apart.
fn of_session(rule: &RuleMessage, table: u32) -> bool {
    rule_table(rule) == table
        || HelperRoute::read(rule).is_some()
        || owns_app_rule(rule, AppMode::Direct)
        || owns_app_rule(rule, AppMode::TunnelOnly)
}

/// One family's rules and table for apps are exactly what `apps` asks for.
fn apps_match(
    rules: &[RuleMessage],
    routes: &[RouteMessage],
    index: Option<u32>,
    family: AddressFamily,
    apps: Option<&AppRoutes>,
) -> bool {
    let routes: Vec<_> = routes
        .iter()
        .filter(|route| route_table(route) == APP_TABLE)
        .collect();
    let Some(apps) = apps else {
        return routes.is_empty();
    };
    let present: Vec<PolicyRule> = rules
        .iter()
        .filter_map(app_policy)
        .filter(|rule| apps.mode.rules().contains(rule))
        .collect();
    if present.len() != apps.mode.rules().len()
        || !apps.mode.rules().iter().all(|rule| present.contains(rule))
    {
        return false;
    }
    if apps.mode == AppMode::Direct {
        return routes.is_empty();
    }
    let default = default_network(family);
    let ipv4 = default.addr().is_ipv4();
    let is_default = |identity: Option<(Option<IpAddr>, bool, u8)>| {
        identity.is_some_and(|(destination, of_ipv4, length)| {
            of_ipv4 == ipv4
                && length == 0
                && destination.is_none_or(|address| address == default.addr())
        })
    };
    let (last, rest): (Vec<&RouteMessage>, Vec<&RouteMessage>) =
        routes.into_iter().partition(|route| {
            route.header.kind == RouteType::Unreachable
                && is_default(detached_route_identity(route, APP_TABLE, LAST_METRIC))
        });
    let thrown: Vec<IpNet> = apps.thrown(family).copied().collect();
    let tunnel: &[IpNet] = if index.is_some() && apps.carries(family) {
        &[default]
    } else {
        &[]
    };
    last.len() == 1
        && table_matches(
            &rest,
            index,
            APP_TABLE,
            &Wanted {
                expected: tunnel,
                blocked: &[],
                tunnel: &[],
                direct: &[],
                handed_back: &thrown,
            },
        )
}

fn default_network(family: AddressFamily) -> IpNet {
    let address: IpAddr = if family == AddressFamily::Inet {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    };
    IpNet::new(address, 0).expect("a zero-length prefix")
}

/// The end of the table of tunnel-only apps.
fn last_route_message(default: IpNet) -> Result<RouteMessage, EngineError> {
    let mut message = blocked_route_message(APP_TABLE, default.addr(), 0)?;
    for attribute in &mut message.attributes {
        if let RouteAttribute::Priority(metric) = attribute {
            *metric = LAST_METRIC;
        }
    }
    Ok(message)
}

fn route_message(
    index: u32,
    table: u32,
    address: IpAddr,
    prefix: u8,
) -> Result<RouteMessage, EngineError> {
    Ok(RouteMessageBuilder::<IpAddr>::new()
        .destination_prefix(address, prefix)
        .map_err(|_| EngineError::InvalidConfiguration)?
        .table_id(table)
        .output_interface(index)
        .protocol(PROTOCOL)
        .priority(METRIC)
        .scope(if address.is_ipv4() {
            RouteScope::Link
        } else {
            RouteScope::Universe
        })
        .build())
}

fn blocked_route_message(
    table: u32,
    address: IpAddr,
    prefix: u8,
) -> Result<RouteMessage, EngineError> {
    Ok(RouteMessageBuilder::<IpAddr>::new()
        .destination_prefix(address, prefix)
        .map_err(|_| EngineError::InvalidConfiguration)?
        .table_id(table)
        .kind(RouteType::Unreachable)
        .protocol(PROTOCOL)
        .priority(METRIC)
        .scope(RouteScope::Universe)
        .build())
}

/// Any unreachable or throw route this adapter's protocol placed in the
/// session table: the routes that outlive the tunnel link.
fn owns_blocked_route(route: &RouteMessage, table: u32) -> bool {
    route_table(route) == table
        && matches!(route.header.kind, RouteType::Unreachable | RouteType::Throw)
        && route.header.protocol == PROTOCOL
}

/// Whether `route` uses the interface at `index`, alone or beside others.
fn leaves_by(route: &RouteMessage, index: u32) -> bool {
    route.attributes.iter().any(|attribute| match attribute {
        RouteAttribute::Oif(output) => *output == index,
        RouteAttribute::MultiPath(hops) => hops.iter().any(|hop| hop.interface_index == index),
        _ => false,
    })
}

/// Whether the kernel keeps `route` of its own accord, with an address or for
/// multicast on any IPv6 link. `check_addresses` answers for the addresses.
fn follows_an_address(route: &RouteMessage) -> bool {
    let multicast = || {
        route.header.destination_prefix_length == 8
            && route.attributes.iter().any(|attribute| {
                matches!(attribute, RouteAttribute::Destination(RouteAddress::Inet6(network))
                    if network.is_multicast())
            })
    };
    route_table(route) == LOCAL_TABLE
        && (multicast()
            || (route.header.protocol == RouteProtocol::Kernel
                && matches!(
                    route.header.kind,
                    RouteType::Local | RouteType::Broadcast | RouteType::Anycast
                )))
}

fn in_session_tables(route: &RouteMessage, table: u32) -> bool {
    [table, APP_TABLE].contains(&route_table(route))
}

/// Such a route in the session's table or in that of tunnel-only apps.
fn outlives_link(route: &RouteMessage, table: u32) -> bool {
    owns_blocked_route(route, table) || owns_blocked_route(route, APP_TABLE)
}

/// The blocked IPv4 prefixes. Their routes lead to the tunnel, where the guard
/// refuses them, and are not unreachable like those of IPv6: with
/// `rp_filter=2` the kernel looks up the sender of every IPv4 packet it
/// receives, and an unreachable route drops the packet, the VPN server's and
/// the gateway's included.
pub(super) fn uncarried_ipv4(plan: &RoutePlan) -> Vec<IpNet> {
    plan.blocked()
        .iter()
        .filter(|prefix| prefix.addr().is_ipv4())
        .copied()
        .collect()
}

/// The networks the session's table sends to the tunnel's link.
fn tunnel_routes(plan: &RoutePlan, yielded: &Yield) -> Vec<IpNet> {
    let mut routes = yielded.destinations(plan);
    routes.extend(yielded.outside(&uncarried_ipv4(plan)));
    routes
}

/// The networks the session's table makes unreachable: blocked IPv6.
fn unreachable_routes(plan: &RoutePlan, yielded: &Yield) -> Vec<IpNet> {
    let mut routes = yielded.outside(plan.blocked());
    routes.retain(|prefix| prefix.addr().is_ipv6());
    routes
}

/// Whether the session's table sends IPv4 to the tunnel, which strict
/// `rp_filter` does not survive.
fn routes_ipv4(plan: &RoutePlan) -> bool {
    plan.destinations()
        .iter()
        .chain(plan.blocked())
        .any(|prefix| prefix.addr().is_ipv4())
}

fn needs_rule(plan: &RoutePlan, domains: bool, family: AddressFamily) -> bool {
    domains
        || plan
            .destinations()
            .iter()
            .chain(plan.blocked())
            .any(|prefix| address_family(prefix.addr()) == family)
}

fn host_length(address: IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}

fn throw_route_message(table: u32, prefix: IpNet) -> Result<RouteMessage, EngineError> {
    Ok(RouteMessageBuilder::<IpAddr>::new()
        .destination_prefix(prefix.addr(), prefix.prefix_len())
        .map_err(|_| EngineError::InvalidConfiguration)?
        .table_id(table)
        .kind(RouteType::Throw)
        .protocol(PROTOCOL)
        .priority(METRIC)
        .scope(RouteScope::Universe)
        .build())
}

#[cfg(test)]
fn matches_throw_route(route: &RouteMessage, table: u32, address: IpAddr) -> bool {
    route.header.kind == RouteType::Throw
        && matches_detached_route(route, table, address, host_length(address))
}

#[cfg(test)]
fn matches_blocked_route(route: &RouteMessage, table: u32, address: IpAddr, prefix: u8) -> bool {
    route.header.kind == RouteType::Unreachable
        && matches_detached_route(route, table, address, prefix)
}

#[cfg(test)]
fn matches_detached_route(route: &RouteMessage, table: u32, address: IpAddr, prefix: u8) -> bool {
    identity_is(
        detached_route_identity(route, table, METRIC),
        address,
        prefix,
    )
}

/// One family's routes the session table must hold, exactly.
struct Wanted<'a> {
    expected: &'a [IpNet],
    blocked: &'a [IpNet],
    tunnel: &'a [&'a IpAddr],
    direct: &'a [&'a IpAddr],
    /// Networks thrown to the main table for another VPN.
    handed_back: &'a [IpNet],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum RouteKind {
    Tunnel,
    Throw,
    Unreachable,
}

/// Whether somebody added this route. A dump without strict checking also lists
/// what the kernel noted about one destination of a route, such as the smaller
/// MTU a router on the way reported: any host may cause that, it keeps to its
/// route's link, and it is listed once for every route with the same attributes.
fn configured(route: &RouteMessage) -> bool {
    !route.header.flags.contains(RouteFlags::Cloned)
}

/// What a well-formed owned route stands for: kind, family, prefix length
/// and destination (`None`: a default route reported without one).
type RouteKey = (RouteKind, bool, u8, Option<IpAddr>);

/// The session table holds exactly `wanted`: as many routes as wanted, and
/// each wanted route present, those of the tunnel through `index`. Equivalent to asking `matches_route` and
/// friends of every route for every wanted entry, but indexes the dump once
/// so thousands of learned addresses cost O(learned + routes).
fn table_matches(
    routes: &[&RouteMessage],
    index: Option<u32>,
    table: u32,
    wanted: &Wanted,
) -> bool {
    if routes.len()
        != wanted.expected.len()
            + wanted.blocked.len()
            + wanted.tunnel.len()
            + wanted.direct.len()
            + wanted.handed_back.len()
    {
        return false;
    }
    let present: HashSet<RouteKey> = routes
        .iter()
        .filter_map(|route| route_key(route, index, table))
        .collect();
    let has = |kind: RouteKind, address: IpAddr, prefix: u8| {
        present.contains(&(kind, address.is_ipv4(), prefix, Some(address)))
            || (prefix == 0 && present.contains(&(kind, address.is_ipv4(), 0, None)))
    };
    wanted
        .tunnel
        .iter()
        .all(|address| has(RouteKind::Tunnel, **address, host_length(**address)))
        && wanted
            .direct
            .iter()
            .all(|address| has(RouteKind::Throw, **address, host_length(**address)))
        && wanted
            .handed_back
            .iter()
            .all(|prefix| has(RouteKind::Throw, prefix.addr(), prefix.prefix_len()))
        && wanted
            .expected
            .iter()
            .all(|prefix| has(RouteKind::Tunnel, prefix.addr(), prefix.prefix_len()))
        && wanted
            .blocked
            .iter()
            .all(|prefix| has(RouteKind::Unreachable, prefix.addr(), prefix.prefix_len()))
}

fn route_key(route: &RouteMessage, index: Option<u32>, table: u32) -> Option<RouteKey> {
    if let Some((destination, ipv4, prefix)) =
        index.and_then(|index| tunnel_route_identity(route, index, table))
    {
        return Some((RouteKind::Tunnel, ipv4, prefix, destination));
    }
    let (destination, ipv4, prefix) = detached_route_identity(route, table, METRIC)?;
    let kind = match route.header.kind {
        RouteType::Throw => RouteKind::Throw,
        RouteType::Unreachable => RouteKind::Unreachable,
        _ => return None,
    };
    Some((kind, ipv4, prefix, destination))
}

/// The family of a route message as an `is_ipv4` flag, if it is IP.
fn route_family(route: &RouteMessage) -> Option<bool> {
    match route.header.address_family {
        AddressFamily::Inet => Some(true),
        AddressFamily::Inet6 => Some(false),
        _ => None,
    }
}

/// A destination attribute as an address of the route's own family.
fn destination_address(value: &RouteAddress, ipv4: bool) -> Option<IpAddr> {
    match value {
        RouteAddress::Inet(address) if ipv4 => Some(IpAddr::V4(*address)),
        RouteAddress::Inet6(address) if !ipv4 => Some(IpAddr::V6(*address)),
        _ => None,
    }
}

/// A route's destination, family and prefix length if it is an owned
/// tunnel route through `index` in `table`; `None` destination means none
/// was reported.
fn tunnel_route_identity(
    route: &RouteMessage,
    index: u32,
    table: u32,
) -> Option<(Option<IpAddr>, bool, u8)> {
    let ipv4 = route_family(route)?;
    if route_table(route) != table
        || route.header.source_prefix_length != 0
        || route.header.tos != 0
        || route.header.protocol != PROTOCOL
        || route.header.kind != RouteType::Unicast
        || route.header.scope
            != if ipv4 {
                RouteScope::Link
            } else {
                RouteScope::Universe
            }
    {
        return None;
    }
    let mut destination = None;
    let mut output = None;
    let mut metric = None;
    let mut seen = Vec::with_capacity(route.attributes.len());
    for attribute in &route.attributes {
        let kind = discriminant(attribute);
        if seen.contains(&kind) {
            return None;
        }
        seen.push(kind);
        match attribute {
            RouteAttribute::Destination(value) => {
                destination = Some(destination_address(value, ipv4)?);
            }
            RouteAttribute::Oif(value) => output = Some(*value),
            RouteAttribute::Priority(value) => metric = Some(*value),
            RouteAttribute::Table(_)
            | RouteAttribute::Preference(_)
            | RouteAttribute::CacheInfo(_) => {}
            _ => return None,
        }
    }
    let prefix = route.header.destination_prefix_length;
    (output == Some(index) && metric == Some(METRIC) && (destination.is_some() || prefix == 0))
        .then_some((destination, ipv4, prefix))
}

/// Like [`tunnel_route_identity`], for an owned unreachable or throw route.
fn detached_route_identity(
    route: &RouteMessage,
    table: u32,
    wanted_metric: u32,
) -> Option<(Option<IpAddr>, bool, u8)> {
    let ipv4 = route_family(route)?;
    if !owns_blocked_route(route, table)
        || route.header.source_prefix_length != 0
        || route.header.tos != 0
        || route.header.scope != RouteScope::Universe
    {
        return None;
    }
    let mut destination = None;
    let mut metric = None;
    let mut seen = Vec::with_capacity(route.attributes.len());
    for attribute in &route.attributes {
        let kind = discriminant(attribute);
        if seen.contains(&kind) {
            return None;
        }
        seen.push(kind);
        match attribute {
            RouteAttribute::Destination(value) => {
                destination = Some(destination_address(value, ipv4)?);
            }
            RouteAttribute::Priority(value) => metric = Some(*value),
            // IPv6 reports unreachable routes on the loopback device.
            RouteAttribute::Oif(1)
            | RouteAttribute::Table(_)
            | RouteAttribute::Preference(_)
            | RouteAttribute::CacheInfo(_) => {}
            _ => return None,
        }
    }
    let prefix = route.header.destination_prefix_length;
    (metric == Some(wanted_metric) && (destination.is_some() || prefix == 0)).then_some((
        destination,
        ipv4,
        prefix,
    ))
}

/// Whether an identity stands for `address`/`prefix`.
#[cfg(test)]
fn identity_is(identity: Option<(Option<IpAddr>, bool, u8)>, address: IpAddr, prefix: u8) -> bool {
    identity.is_some_and(|(destination, ipv4, length)| {
        ipv4 == address.is_ipv4()
            && length == prefix
            && (destination == Some(address) || (prefix == 0 && destination.is_none()))
    })
}

fn route_table(route: &RouteMessage) -> u32 {
    route
        .attributes
        .iter()
        .find_map(|attribute| {
            if let RouteAttribute::Table(table) = attribute {
                Some(*table)
            } else {
                None
            }
        })
        .unwrap_or(route.header.table.into())
}

fn rule_table(rule: &RuleMessage) -> u32 {
    rule.attributes
        .iter()
        .find_map(|attribute| {
            if let RuleAttribute::Table(table) = attribute {
                Some(*table)
            } else {
                None
            }
        })
        .unwrap_or(rule.header.table.into())
}

struct RuleView {
    action: RuleAction,
    table: u32,
    priority: u32,
    mark: Option<u32>,
    mask: Option<u32>,
    protocol: Option<RouteProtocol>,
}

impl RuleView {
    fn parse(rule: &RuleMessage) -> Option<Self> {
        if !matches!(
            rule.header.family,
            AddressFamily::Inet | AddressFamily::Inet6
        ) || !matches!(
            rule.header.action,
            RuleAction::ToTable | RuleAction::Unreachable
        ) || rule.header.src_len != 0
            || rule.header.dst_len != 0
            || rule.header.tos != 0
        {
            return None;
        }
        let mut result = Self {
            action: rule.header.action,
            table: rule.header.table.into(),
            priority: 0,
            mark: None,
            mask: None,
            protocol: None,
        };
        let mut seen = HashSet::new();
        for attribute in &rule.attributes {
            if !seen.insert(discriminant(attribute)) {
                return None;
            }
            match attribute {
                RuleAttribute::Table(value) => result.table = *value,
                RuleAttribute::Priority(value) => result.priority = *value,
                RuleAttribute::FwMark(value) => result.mark = Some(*value),
                RuleAttribute::FwMask(value) => result.mask = Some(*value),
                RuleAttribute::Protocol(value) => result.protocol = Some(*value),
                RuleAttribute::SuppressPrefixLen(u32::MAX)
                | RuleAttribute::SuppressIfGroup(u32::MAX) => {}
                _ => return None,
            }
        }
        Some(result)
    }

    fn is_default(&self, rule: &RuleMessage) -> bool {
        self.action == RuleAction::ToTable
            && (rule.header.flags.is_empty() || rule.header.flags == RuleFlags::Permanent)
            && self.mark.is_none()
            && self.mask.is_none()
            && matches!(
                (self.priority, self.table),
                (0, 255) | (32766, 254) | (32767, 253)
            )
    }

    /// The rule as [`other_vpn::recognise`] compares it; `None` when it says
    /// more than such a rule can.
    fn policy(&self, rule: &RuleMessage) -> Option<PolicyRule> {
        if !(rule.header.flags.is_empty() || rule.header.flags == RuleFlags::Permanent) {
            return None;
        }
        Some(PolicyRule {
            priority: self.priority,
            mark: match (self.mark, self.mask) {
                (None, None) => None,
                (Some(mark), Some(mask)) => Some((mark, mask)),
                _ => return None,
            },
            action: match self.action {
                RuleAction::ToTable => other_vpn::RuleAction::Lookup(self.table),
                // An unreachable rule names no table.
                _ if self.table == 0 => other_vpn::RuleAction::Unreachable,
                _ => return None,
            },
        })
    }
}

/// Whether the connected session itself put `rule` in place.
fn session_rule(
    rule: &RuleMessage,
    table: u32,
    helper: Option<HelperRoute>,
    apps: Option<&AppRoutes>,
) -> bool {
    owns_rule(rule, table)
        || helper.is_some_and(|helper| helper.owns(rule))
        || apps.is_some_and(|apps| owns_app_rule(rule, apps.mode))
}

/// Whether cleanup removes the rule: the session's own, and a helper's
/// route, which names no table of the session. One session runs at a time.
fn owns_rule(rule: &RuleMessage, table: u32) -> bool {
    RuleView::parse(rule).is_some_and(|view| {
        rule.header.flags == RuleFlags::Invert
            && view.action == RuleAction::ToTable
            && view.table == table
            && view.priority == PRIORITY
            && view.mark == Some(table)
            && view.mask == Some(u32::MAX)
            && view.protocol == Some(PROTOCOL)
    })
}

#[cfg(test)]
fn matches_route(
    route: &RouteMessage,
    index: u32,
    table: u32,
    address: IpAddr,
    prefix: u8,
) -> bool {
    identity_is(tunnel_route_identity(route, index, table), address, prefix)
}

/// Whether the system IPsec daemon's table holds no routes, so its rule
/// sends nothing anywhere and cannot divert this session's traffic.
fn ipsec_idle(routes: &[RouteMessage]) -> bool {
    !routes
        .iter()
        .any(|route| route_table(route) == STRONGSWAN_TABLE)
}

/// The recognised rules of other software beside the kernel's own, or `None`
/// when a rule is neither: strongSwan's while `ipsec_idle` (installing it
/// starts a daemon that adds one), and Tailscale's.
fn foreign_rules<'a>(
    rules: impl Iterator<Item = &'a RuleMessage>,
    ipsec_idle: bool,
) -> Option<Vec<(RuleSet, PolicyRule)>> {
    let mut priorities = HashSet::new();
    let mut foreign = Vec::new();
    for rule in rules {
        let view = RuleView::parse(rule)?;
        if !view.is_default(rule) {
            let policy = view.policy(rule)?;
            let set = other_vpn::recognise(&policy)?;
            if set == RuleSet::Strongswan && !ipsec_idle {
                return None;
            }
            foreign.push((set, policy));
        }
        if !priorities.insert(view.priority) {
            return None;
        }
    }
    (priorities.contains(&0) && priorities.contains(&32766)).then_some(foreign)
}

fn holds_tailscale(foreign: &[(RuleSet, PolicyRule)]) -> bool {
    let rules: Vec<PolicyRule> = foreign.iter().map(|(_, rule)| *rule).collect();
    other_vpn::holds_all(&rules, RuleSet::Tailscale)
}

impl Inventory {
    fn add(&mut self, rules: Vec<RuleMessage>, routes: Vec<RouteMessage>) {
        self.rules.extend(rules);
        self.routes.extend(routes);
    }

    fn holds_tailscale(&self) -> bool {
        // Its IPv4 rules are always there; IPv6 ones only with IPv6.
        let rules: Vec<PolicyRule> = self
            .rules
            .iter()
            .filter(|rule| rule.header.family == AddressFamily::Inet)
            .filter_map(|rule| RuleView::parse(rule)?.policy(rule))
            .collect();
        other_vpn::holds_all(&rules, RuleSet::Tailscale)
    }

    /// Other VPN software with a tunnel among `links`.
    pub fn other_vpns(&self, links: &[other_vpn::Link]) -> Vec<Detected> {
        let routes: Vec<LinkRoute> = self.routes.iter().filter_map(link_route).collect();
        other_vpn::detect(links, &routes, self.holds_tailscale())
    }

    /// An exit node's default route is ahead of the session's rule, so
    /// nothing would reach our tunnel. Subnet routes that amount to the
    /// Internet are the same.
    pub fn exit_node(&self) -> Result<(), EngineError> {
        let everything =
            other_vpn::tailscale_takes_internet(self.routes.iter().filter_map(link_route));
        let asked = self.rules.iter().any(|rule| {
            RuleView::parse(rule)
                .and_then(|view| view.policy(rule))
                .is_some_and(|rule| {
                    rule.action == other_vpn::RuleAction::Lookup(other_vpn::TAILSCALE_TABLE)
                })
        });
        if everything && asked {
            return Err(EngineError::TailscaleExitNode);
        }
        Ok(())
    }
}

/// The interface of the main table's best route to `address`: the longest
/// prefix, then the lowest metric.
fn physical_link(routes: &[RouteMessage], address: IpAddr, excluded: &[u32]) -> Option<u32> {
    routes
        .iter()
        .filter_map(|route| {
            let link = link_route(route)?;
            let metric = route
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    RouteAttribute::Priority(value) => Some(*value),
                    _ => None,
                })
                .unwrap_or(0);
            (link.table == MAIN_TABLE
                && link.destination.contains(&address)
                && !excluded.contains(&link.index))
            .then_some((
                std::cmp::Reverse(link.destination.prefix_len()),
                metric,
                link.index,
            ))
        })
        .min()
        .map(|(_, _, index)| index)
}

/// A unicast route through one interface, whoever installed it.
fn link_route(route: &RouteMessage) -> Option<LinkRoute> {
    let ipv4 = route_family(route)?;
    if route.header.kind != RouteType::Unicast {
        return None;
    }
    let mut destination = None;
    let mut output = None;
    for attribute in &route.attributes {
        match attribute {
            RouteAttribute::Destination(value) => {
                destination = Some(destination_address(value, ipv4)?);
            }
            RouteAttribute::Oif(value) => output = Some(*value),
            _ => {}
        }
    }
    let length = route.header.destination_prefix_length;
    let address = match destination {
        Some(address) => address,
        None if length == 0 && ipv4 => IpAddr::from([0u8; 4]),
        None if length == 0 => IpAddr::from([0u8; 16]),
        None => return None,
    };
    Some(LinkRoute {
        table: route_table(route),
        index: output?,
        destination: IpNet::new(address, length).ok()?,
    })
}

/// A TUN device carries bare packets (a TAP one has Ethernet's type).
fn link_view(link: &LinkMessage) -> other_vpn::Link {
    let mut view = other_vpn::Link {
        index: link.header.index,
        name: String::new(),
        tunnel: false,
    };
    for attribute in &link.attributes {
        match attribute {
            LinkAttribute::IfName(name) => view.name = name.clone(),
            LinkAttribute::LinkInfo(info) => {
                view.tunnel = info.iter().any(|value| {
                    matches!(value, LinkInfo::Kind(InfoKind::Wireguard))
                        || (matches!(value, LinkInfo::Kind(InfoKind::Tun))
                            && link.header.link_layer_type == LinkLayerType::None)
                });
            }
            _ => {}
        }
    }
    view
}

fn is_lan(link: &LinkMessage) -> bool {
    let kind = link.attributes.iter().find_map(|attribute| {
        let LinkAttribute::LinkInfo(info) = attribute else {
            return None;
        };
        info.iter().find_map(|value| match value {
            LinkInfo::Kind(kind) => Some(kind.to_string()),
            _ => None,
        })
    });
    other_vpn::lan_link(
        link.header.link_layer_type == LinkLayerType::Ether,
        kind.as_deref(),
    )
}

/// The link at `index` has the addresses of `expected`, ready, and no other:
/// not even a link-local one, which the session keeps the kernel from adding.
/// With `alone`, no other link has one of them: the server chose them, and
/// whoever may connect to them would reach what listens on that link only.
fn check_addresses(
    messages: &[AddressMessage],
    index: u32,
    expected: &[ipnet::IpNet],
    alone: bool,
) -> Result<(), EngineError> {
    let on_link = || {
        messages
            .iter()
            .filter(|message| message.header.index == index)
    };
    let names = |message: &AddressMessage, address: &ipnet::IpNet| {
        message.header.family == address_family(address.addr())
            && message.attributes.iter().any(|attribute| match attribute {
                AddressAttribute::Local(value) if address.addr().is_ipv4() => {
                    *value == address.addr()
                }
                AddressAttribute::Address(value) if address.addr().is_ipv6() => {
                    *value == address.addr()
                }
                _ => false,
            })
    };
    let holds = |message: &AddressMessage, address: &ipnet::IpNet| {
        message.header.prefix_len == address.prefix_len() && names(message, address)
    };
    if alone
        && messages.iter().any(|message| {
            message.header.index != index && expected.iter().any(|address| names(message, address))
        })
    {
        crate::log_error!(
            "engine",
            "Another interface has the tunnel's address, so incoming connections cannot be allowed."
        );
        return Err(EngineError::RoutingVerification);
    }
    if on_link().any(|message| !expected.iter().any(|address| holds(message, address))) {
        crate::log_error!(
            "engine",
            "The tunnel's link has an address the session did not set."
        );
        return Err(EngineError::RoutingVerification);
    }
    for address in expected {
        let message = on_link()
            .find(|message| holds(message, address))
            .ok_or(EngineError::RoutingVerification)?;
        let flags = message
            .attributes
            .iter()
            .find_map(|attribute| {
                if let AddressAttribute::Flags(flags) = attribute {
                    Some(*flags)
                } else {
                    None
                }
            })
            .unwrap_or_else(|| {
                AddressFlags::from_bits_retain(u32::from(message.header.flags.bits()))
            });
        if flags.contains(AddressFlags::Dadfailed) {
            return Err(EngineError::RoutingVerification);
        }
        if flags.contains(AddressFlags::Tentative) {
            return Err(EngineError::AddressNotReady);
        }
    }
    Ok(())
}

fn check_reverse_path_filtering() -> Result<(), EngineError> {
    refuse_strict_filtering(Path::new("/proc/sys/net/ipv4/conf"))
}

/// Refuses strict filtering on any interface. The kernel uses the larger of
/// an interface's own value and that of `all`: 2 (loose) wins over 1 (strict).
fn refuse_strict_filtering(directory: &Path) -> Result<(), EngineError> {
    fn read(path: impl AsRef<Path>) -> Result<u8, EngineError> {
        match fs::read_to_string(path)
            .map_err(|_| EngineError::ReversePathFiltering)?
            .trim()
        {
            "0" => Ok(0),
            "1" => Ok(1),
            "2" => Ok(2),
            _ => Err(EngineError::ReversePathFiltering),
        }
    }
    let all = read(directory.join("all/rp_filter"))?;
    for (count, entry) in fs::read_dir(directory)
        .map_err(|_| EngineError::ReversePathFiltering)?
        .enumerate()
    {
        if count >= 256 {
            return Err(EngineError::ReversePathFiltering);
        }
        let entry = entry.map_err(|_| EngineError::ReversePathFiltering)?;
        if ["all", "default", "lo"]
            .iter()
            .any(|name| entry.file_name() == *name)
        {
            continue;
        }
        if all.max(read(entry.path().join("rp_filter"))?) == 1 {
            return Err(EngineError::ReversePathFiltering);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

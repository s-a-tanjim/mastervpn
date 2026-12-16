//! Owned policy routing only. DNS and traffic filtering are separate requirements.
use super::domains::LearnedRoutes;
use super::{EngineError, backend::cancelled};
use futures_util::{Stream, StreamExt};
use mastervpn_core::policy::RoutePlan;
use rtnetlink::{
    Handle, IpVersion, RouteMessageBuilder,
    packet_core::{
        NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_MULTIPART, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
    },
    packet_route::{
        AddressFamily, RouteNetlinkMessage,
        address::{AddressAttribute, AddressFlags, AddressMessage},
        route::{RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType},
        rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage},
    },
};
use std::{
    collections::HashSet, fs, future::Future, mem::discriminant, net::IpAddr, num::NonZeroU32,
    time::Duration,
};
use tokio::sync::watch;
use uuid::Uuid;

// These identifiers are part of journal schema 2. Do not change their derivation
// without retaining the ability to recover records written by that schema.
const PRIORITY: u32 = 10_000;
const METRIC: u32 = 100;
const PROTOCOL: RouteProtocol = RouteProtocol::Other(253);
const MAX_INSPECTED: usize = 8192;
const DEADLINE: Duration = Duration::from_secs(5);

pub(super) fn table_id(id: Uuid) -> NonZeroU32 {
    NonZeroU32::new(0x6d00_0000 | (id.as_u128() as u32 & 0x00ff_ffff)).unwrap()
}

pub(super) struct LinuxRoutes {
    handle: Handle,
    cancellation: watch::Receiver<bool>,
}

impl LinuxRoutes {
    pub fn new(handle: Handle, cancellation: watch::Receiver<bool>) -> Self {
        Self {
            handle,
            cancellation,
        }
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
            cancellable,
        )
        .await
    }

    async fn routes(
        &self,
        family: AddressFamily,
        cancellable: bool,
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
            cancellable,
        )
        .await
    }

    async fn dump<T>(
        &self,
        message: RouteNetlinkMessage,
        decode: fn(RouteNetlinkMessage) -> Option<T>,
        cancellable: bool,
    ) -> Result<Vec<T>, EngineError> {
        let mut request = NetlinkMessage::from(message);
        request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
        let stream = self
            .handle
            .clone()
            .request(request)
            .map_err(|_| EngineError::Netlink)?;
        self.bounded(collect_dump(stream, decode), cancellable)
            .await
    }

    pub async fn available(&self, table: u32, plan: &RoutePlan) -> Result<(), EngineError> {
        if plan
            .destinations()
            .iter()
            .any(|prefix| prefix.addr().is_ipv4())
        {
            check_reverse_path_filtering()?;
        }
        for (version, family) in families() {
            let routes = self.routes(family, true).await?;
            let rules = self.rules(version, true).await?;
            if !standard_rules(rules.iter(), ipsec_idle(&routes)) {
                return Err(EngineError::RoutingConflict);
            }
            if routes.iter().any(|route| route_table(route) == table) {
                return Err(EngineError::RoutingConflict);
            }
        }
        Ok(())
    }

    pub async fn apply(&self, index: u32, table: u32, plan: &RoutePlan) -> Result<(), EngineError> {
        self.apply_with(index, table, plan, None).await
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
    pub async fn apply_with(
        &self,
        index: u32,
        table: u32,
        plan: &RoutePlan,
        learned: Option<&LearnedRoutes>,
    ) -> Result<(), EngineError> {
        // Populate the table before making it reachable from policy rules.
        for prefix in plan.destinations() {
            let message = route_message(index, table, prefix.addr(), prefix.prefix_len())?;
            self.add_route(message, true).await?;
        }
        if let Some(learned) = learned {
            self.add_learned(index, table, learned, true).await?;
        }
        for prefix in plan.blocked() {
            let message = blocked_route_message(table, prefix.addr(), prefix.prefix_len())?;
            self.bounded(
                async {
                    self.handle
                        .route()
                        .add(message)
                        .execute()
                        .await
                        .map_err(|_| EngineError::Netlink)
                },
                true,
            )
            .await?;
        }
        for (_, family) in families() {
            if needs_rule(plan, learned.is_some(), family) {
                let mut request = self.handle.rule().add();
                *request.message_mut() = rule_message(family, table);
                self.bounded(
                    async { request.execute().await.map_err(|_| EngineError::Netlink) },
                    true,
                )
                .await?;
            }
        }
        self.verify_with(index, table, plan, learned).await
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
            let message = throw_route_message(table, *address)?;
            self.add_route(message, cancellable).await?;
        }
        Ok(())
    }

    pub async fn verify(
        &self,
        index: u32,
        table: u32,
        plan: &RoutePlan,
    ) -> Result<(), EngineError> {
        self.verify_with(index, table, plan, None).await
    }

    pub async fn verify_with(
        &self,
        index: u32,
        table: u32,
        plan: &RoutePlan,
        learned: Option<&LearnedRoutes>,
    ) -> Result<(), EngineError> {
        if plan
            .destinations()
            .iter()
            .any(|prefix| prefix.addr().is_ipv4())
        {
            check_reverse_path_filtering()?;
        }
        for (version, family) in families() {
            let expected: Vec<_> = plan
                .destinations()
                .iter()
                .filter(|prefix| address_family(prefix.addr()) == family)
                .collect();
            let blocked: Vec<_> = plan
                .blocked()
                .iter()
                .filter(|prefix| address_family(prefix.addr()) == family)
                .collect();
            let empty = LearnedRoutes::default();
            let learned_routes = learned.unwrap_or(&empty);
            let tunnel: Vec<_> = learned_routes
                .tunnel
                .iter()
                .filter(|address| address_family(**address) == family)
                .collect();
            let direct: Vec<_> = learned_routes
                .direct
                .iter()
                .filter(|address| address_family(**address) == family)
                .collect();
            let all_routes = self.routes(family, true).await?;
            let rules = self.rules(version, true).await?;
            if !standard_rules(
                rules.iter().filter(|rule| !owns_rule(rule, table)),
                ipsec_idle(&all_routes),
            ) {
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
                .into_iter()
                .filter(|route| route_table(route) == table)
                .collect();
            let wanted = Wanted {
                expected: &expected,
                blocked: &blocked,
                tunnel: &tunnel,
                direct: &direct,
            };
            if !table_matches(&routes, index, table, &wanted) {
                return Err(EngineError::RoutingVerification);
            }
        }
        Ok(())
    }

    /// Removes learned host routes. Callers order this against the guard:
    /// only direct (`throw`) routes are ever removed mid-session, before
    /// their guard element, so the address falls back into the tunnel.
    pub async fn remove_learned(
        &self,
        index: u32,
        table: u32,
        learned: &LearnedRoutes,
        cancellable: bool,
    ) -> Result<(), EngineError> {
        let mut messages = Vec::with_capacity(learned.tunnel.len() + learned.direct.len());
        for address in &learned.direct {
            messages.push(throw_route_message(table, *address)?);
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

    pub async fn verify_addresses(
        &self,
        index: u32,
        expected: &[ipnet::IpNet],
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
                true,
            )
            .await?;
        check_addresses(&addresses, index, expected)
    }

    /// Removes the owned policy rules, then the owned unreachable and throw
    /// routes, which are not tied to a link. Tunnel routes disappear with
    /// their link instead.
    pub async fn remove_rules(&self, table: u32) -> Result<(), EngineError> {
        self.remove_policy_rules(table).await?;
        for (_, family) in families() {
            let blocked: Vec<_> = self
                .routes(family, false)
                .await?
                .into_iter()
                .filter(|route| owns_blocked_route(route, table))
                .collect();
            for route in blocked {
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
            if self
                .routes(family, false)
                .await?
                .iter()
                .any(|route| owns_blocked_route(route, table))
            {
                return Err(EngineError::CleanupIncomplete);
            }
        }
        Ok(())
    }

    async fn remove_policy_rules(&self, table: u32) -> Result<(), EngineError> {
        for (version, _) in families() {
            let rules = self.rules(version.clone(), false).await?;
            let relevant: Vec<_> = rules
                .into_iter()
                .filter(|rule| rule_table(rule) == table)
                .collect();
            if relevant.iter().any(|rule| !owns_rule(rule, table)) {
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
                    && self
                        .rules(version.clone(), false)
                        .await?
                        .iter()
                        .any(|rule| rule_table(rule) == table)
                {
                    return result;
                }
            }
            if self
                .rules(version, false)
                .await?
                .iter()
                .any(|rule| rule_table(rule) == table)
            {
                return Err(EngineError::CleanupIncomplete);
            }
        }
        Ok(())
    }

    pub async fn verify_removed(&self, table: u32) -> Result<(), EngineError> {
        for (version, family) in families() {
            if self
                .rules(version, false)
                .await?
                .iter()
                .any(|rule| rule_table(rule) == table)
                || self
                    .routes(family, false)
                    .await?
                    .iter()
                    .any(|route| route_table(route) == table)
            {
                // Routes attached to our link disappear with that link. Anything
                // remaining is an unexpected object; preserve it for inspection.
                return Err(EngineError::CleanupIncomplete);
            }
        }
        Ok(())
    }
}

async fn collect_dump<T>(
    stream: impl Stream<Item = NetlinkMessage<RouteNetlinkMessage>>,
    decode: fn(RouteNetlinkMessage) -> Option<T>,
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
                if values.len() == MAX_INSPECTED {
                    return Err(EngineError::RoutingConflict);
                }
                values.push(decode(value).ok_or(EngineError::Netlink)?);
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

fn throw_route_message(table: u32, address: IpAddr) -> Result<RouteMessage, EngineError> {
    Ok(RouteMessageBuilder::<IpAddr>::new()
        .destination_prefix(address, host_length(address))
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
    identity_is(detached_route_identity(route, table), address, prefix)
}

/// One family's routes the session table must hold, exactly.
struct Wanted<'a> {
    expected: &'a [&'a ipnet::IpNet],
    blocked: &'a [&'a ipnet::IpNet],
    tunnel: &'a [&'a IpAddr],
    direct: &'a [&'a IpAddr],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum RouteKind {
    Tunnel,
    Throw,
    Unreachable,
}

/// What a well-formed owned route stands for: kind, family, prefix length
/// and destination (`None`: a default route reported without one).
type RouteKey = (RouteKind, bool, u8, Option<IpAddr>);

/// The session table holds exactly `wanted`: as many routes as wanted, and
/// each wanted route present. Equivalent to asking `matches_route` and
/// friends of every route for every wanted entry, but indexes the dump once
/// so thousands of learned addresses cost O(learned + routes).
fn table_matches(routes: &[RouteMessage], index: u32, table: u32, wanted: &Wanted) -> bool {
    if routes.len()
        != wanted.expected.len() + wanted.blocked.len() + wanted.tunnel.len() + wanted.direct.len()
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
            .expected
            .iter()
            .all(|prefix| has(RouteKind::Tunnel, prefix.addr(), prefix.prefix_len()))
        && wanted
            .blocked
            .iter()
            .all(|prefix| has(RouteKind::Unreachable, prefix.addr(), prefix.prefix_len()))
}

fn route_key(route: &RouteMessage, index: u32, table: u32) -> Option<RouteKey> {
    if let Some((destination, ipv4, prefix)) = tunnel_route_identity(route, index, table) {
        return Some((RouteKind::Tunnel, ipv4, prefix, destination));
    }
    let (destination, ipv4, prefix) = detached_route_identity(route, table)?;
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
fn detached_route_identity(route: &RouteMessage, table: u32) -> Option<(Option<IpAddr>, bool, u8)> {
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
    (metric == Some(METRIC) && (destination.is_some() || prefix == 0)).then_some((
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
        ) || rule.header.action != RuleAction::ToTable
            || rule.header.src_len != 0
            || rule.header.dst_len != 0
            || rule.header.tos != 0
        {
            return None;
        }
        let mut result = Self {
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
        (rule.header.flags.is_empty() || rule.header.flags == RuleFlags::Permanent)
            && self.mark.is_none()
            && self.mask.is_none()
            && matches!(
                (self.priority, self.table),
                (0, 255) | (32766, 254) | (32767, 253)
            )
    }
}

fn owns_rule(rule: &RuleMessage, table: u32) -> bool {
    RuleView::parse(rule).is_some_and(|view| {
        rule.header.flags == RuleFlags::Invert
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

/// The table and priority of the rule a system strongSwan daemon adds for
/// its policy routes (`charon.routing_table`).
const IPSEC_TABLE: u32 = 220;

/// Whether the system IPsec daemon's table holds no routes, so its rule
/// sends nothing anywhere and cannot divert this session's traffic.
fn ipsec_idle(routes: &[RouteMessage]) -> bool {
    !routes.iter().any(|route| route_table(route) == IPSEC_TABLE)
}

/// Only the kernel's default rules, plus strongSwan's `220: lookup 220`
/// while `ipsec_idle` (installing strongSwan starts a daemon that adds it).
fn standard_rules<'a>(rules: impl Iterator<Item = &'a RuleMessage>, ipsec_idle: bool) -> bool {
    let mut priorities = HashSet::new();
    for rule in rules {
        let Some(view) = RuleView::parse(rule) else {
            return false;
        };
        let ipsec = ipsec_idle
            && view.priority == IPSEC_TABLE
            && view.table == IPSEC_TABLE
            && view.mark.is_none()
            && view.mask.is_none()
            && (rule.header.flags.is_empty() || rule.header.flags == RuleFlags::Permanent);
        if !(view.is_default(rule) || ipsec) || !priorities.insert(view.priority) {
            return false;
        }
    }
    priorities.contains(&0) && priorities.contains(&32766)
}

fn check_addresses(
    messages: &[AddressMessage],
    index: u32,
    expected: &[ipnet::IpNet],
) -> Result<(), EngineError> {
    for address in expected {
        let message = messages
            .iter()
            .find(|message| {
                message.header.index == index
                    && message.header.family == address_family(address.addr())
                    && message.header.prefix_len == address.prefix_len()
                    && message.attributes.iter().any(|attribute| match attribute {
                        AddressAttribute::Local(value) if address.addr().is_ipv4() => {
                            *value == address.addr()
                        }
                        AddressAttribute::Address(value) if address.addr().is_ipv6() => {
                            *value == address.addr()
                        }
                        _ => false,
                    })
            })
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
    let directory = "/proc/sys/net/ipv4/conf";
    fn read(path: impl AsRef<std::path::Path>) -> Result<u8, EngineError> {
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
    let all = read(format!("{directory}/all/rp_filter"))?;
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

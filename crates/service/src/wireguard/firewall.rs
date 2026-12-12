//! A persistent nftables guard, independent of interface and route lifetime.
use super::{EngineError, backend::trusted_program, process::run_helper_bounded, routing};
use ipnet::IpNet;
use mastervpn_core::domain::DomainRules;
use mastervpn_core::openvpn::remote::{TransportProtocol, TransportTarget};
use mastervpn_core::policy::{DnsPlan, MAX_DESTINATIONS, RoutePlan};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::sync::watch;
use uuid::Uuid;

const MAX_DOCUMENT: usize = 512 * 1024;
const MAX_OBJECTS: usize = 4096;
const CHAIN: &str = "egress";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct GuardPolicy {
    destinations: Vec<IpNet>,
    // Never routed through the tunnel, so always dropped (see RoutePlan::blocked).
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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct GuardDomains {
    rules: DomainRules,
    /// The forwarder's address on the tunnel: the system resolver's only
    /// server for the tunnel link while domain rules are active.
    listen: IpAddr,
}

impl GuardDomains {
    #[cfg(test)]
    pub fn rules(&self) -> &DomainRules {
        &self.rules
    }

    pub fn listen(&self) -> IpAddr {
        self.listen
    }
}

/// Addresses learned from DNS answers, as the guard's named sets hold them.
/// `tunnel` also holds addresses blocked because the tunnel cannot carry them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct DomainElements {
    pub tunnel: Vec<IpAddr>,
    pub direct: Vec<IpAddr>,
}

const DOMAIN_SETS: [(&str, bool, bool); 4] = [
    // (name, direct, ipv4)
    ("domain_direct4", true, true),
    ("domain_direct6", true, false),
    ("domain_tunnel4", false, true),
    ("domain_tunnel6", false, false),
];

impl DomainElements {
    fn of(&self, direct: bool, ipv4: bool) -> Vec<IpAddr> {
        let mut values: Vec<IpAddr> = if direct { &self.direct } else { &self.tunnel }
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
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn is_openvpn(&self) -> bool {
        self.transport.is_some()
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
        self.domains = Some(GuardDomains { rules, listen });
        self.validate()?;
        Ok(self)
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

    /// OpenVPN blocks off-tunnel DNS even before a negotiated DNS plan exists.
    /// Removing that metadata therefore preserves the blocking firewall objects.
    pub fn transport_only(mut self) -> Result<Self, EngineError> {
        if !self.is_openvpn() {
            return Err(EngineError::JournalInvalid);
        }
        self.dns = None;
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), EngineError> {
        if (self.is_openvpn() && self.endpoints.len() != 1)
            || self.destinations.is_empty()
            || self.destinations.len() > MAX_DESTINATIONS
            || self.destinations != IpNet::aggregate(&self.destinations)
            || self.blocked.len() > MAX_DESTINATIONS
            || self.blocked != IpNet::aggregate(&self.blocked)
            || self.endpoints.is_empty()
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
            if self.is_openvpn() {
                dns.usable()
            } else {
                dns.validate(&self.destinations)
            }
            .map_err(|_| EngineError::InvalidConfiguration)?;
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
        if self.domains.is_some() {
            for (name, _, ipv4) in DOMAIN_SETS {
                objects.push(
                    json!({"set": {"family": "inet", "table": table, "name": name,
                    "type": if ipv4 { "ipv4_addr" } else { "ipv6_addr" }}}),
                );
            }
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
        rule(
            "loopback",
            vec![equal(meta("oifname"), json!("lo")), json!({"accept": null})],
        );
        // Never use a general established/related or mark-only bypass.
        for endpoint in &self.endpoints {
            let family = if endpoint.is_ipv4() { "ip" } else { "ip6" };
            rule(
                "transport",
                vec![
                    equal(meta("mark"), json!(routing::table_id(id).get())),
                    equal(payload(family, "daddr"), json!(endpoint.ip().to_string())),
                    equal(
                        payload(
                            if self.transport == Some(TransportProtocol::Tcp) {
                                "tcp"
                            } else {
                                "udp"
                            },
                            "dport",
                        ),
                        json!(endpoint.port()),
                    ),
                    json!({"accept": null}),
                ],
            );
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
        if let Some(index) = index {
            let mut expressions = vec![equal(meta("oif"), json!(index))];
            if self.is_openvpn() {
                expressions.push(equal(meta("oifname"), json!(super::openvpn::tun_name(id))));
            }
            expressions.push(json!({"accept": null}));
            rule("tunnel", expressions);
        }
        if self.dns.is_some() || self.is_openvpn() {
            for protocol in ["udp", "tcp"] {
                for port in [53, 853, 5353, 5355] {
                    rule(
                        "dns",
                        vec![
                            equal(payload(protocol, "dport"), json!(port)),
                            json!({"drop": null}),
                        ],
                    );
                }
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
            for (name, direct, ipv4) in DOMAIN_SETS {
                if direct {
                    rule(
                        "domain-direct",
                        vec![by_set(name, ipv4), json!({"accept": null})],
                    );
                }
            }
        }
        for prefix in &self.destinations {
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
            for (name, direct, ipv4) in DOMAIN_SETS {
                if !direct {
                    rule(
                        "domain-protected",
                        vec![by_set(name, ipv4), json!({"drop": null})],
                    );
                }
            }
        }
        for prefix in &self.blocked {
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
        objects
    }
}

pub(super) fn table_name(id: Uuid) -> String {
    format!("mvpn_{}", id.simple())
}

fn meta(key: &str) -> Value {
    json!({"meta": {"key": key}})
}
fn payload(protocol: &str, field: &str) -> Value {
    json!({"payload": {"protocol": protocol, "field": field}})
}
fn equal(left: Value, right: Value) -> Value {
    json!({"match": {"op": "==", "left": left, "right": right}})
}

pub(super) trait Nft {
    async fn run(&self, commands: Option<Value>, cancellable: bool)
    -> Result<Vec<u8>, EngineError>;
}

pub(super) struct LinuxNft {
    cancellation: watch::Receiver<bool>,
}

impl LinuxNft {
    pub fn new(cancellation: watch::Receiver<bool>) -> Self {
        Self { cancellation }
    }
}

impl Nft for LinuxNft {
    async fn run(
        &self,
        commands: Option<Value>,
        cancellable: bool,
    ) -> Result<Vec<u8>, EngineError> {
        let program = trusted_program(&["/usr/sbin/nft", "/usr/bin/nft"])
            .map_err(|_| EngineError::FirewallHelperUnavailable)?;
        let bytes = commands
            .map(|value| serde_json::to_vec(&value))
            .transpose()
            .map_err(|_| EngineError::InvalidConfiguration)?;
        if bytes
            .as_ref()
            .is_some_and(|bytes| bytes.len() > MAX_DOCUMENT)
        {
            return Err(EngineError::InvalidConfiguration);
        }
        let (_sender, cleanup) = watch::channel(false);
        run_helper_bounded(
            &program,
            if bytes.is_some() {
                &["-j", "-n", "-f", "-"]
            } else {
                &["-j", "-n", "list", "ruleset"]
            },
            bytes.as_deref(),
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
    async fn snapshot(&self, cancellable: bool) -> Result<Snapshot, EngineError> {
        Snapshot::read(&self.nft.run(None, cancellable).await?)
    }

    pub async fn available(&self, id: Uuid) -> Result<(), EngineError> {
        let snapshot = self.snapshot(true).await?;
        if snapshot.has_flowtable() || !snapshot.owned(id)?.is_empty() {
            return Err(EngineError::FirewallConflict);
        }
        Ok(())
    }

    pub async fn arm(&self, id: Uuid, policy: &GuardPolicy) -> Result<(), EngineError> {
        self.available(id).await?;
        policy.validate()?;
        self.install(id, policy, None, None, true).await
    }

    pub async fn permit(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        index: u32,
    ) -> Result<(), EngineError> {
        if index == 0 {
            return Err(EngineError::InvalidConfiguration);
        }
        let snapshot = self.snapshot(true).await?;
        let handle = snapshot.verify(id, policy, None, self.elements.as_ref())?;
        self.install(id, policy, Some(index), Some(handle), true)
            .await
    }

    /// Adds addresses the forwarder learned to the live guard. The caller
    /// installs them before relaying the answer that named them.
    pub async fn add_elements(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        added: &DomainElements,
    ) -> Result<(), EngineError> {
        if policy.domains.is_none() {
            return Err(EngineError::InvalidConfiguration);
        }
        let table = table_name(id);
        let commands: Vec<Value> = DOMAIN_SETS
            .iter()
            .filter_map(|(name, direct, ipv4)| {
                let values = added.of(*direct, *ipv4);
                (!values.is_empty()).then(|| {
                    json!({"add": {"element": {"family": "inet", "table": table, "name": name,
                        "elem": values.iter().map(ToString::to_string).collect::<Vec<_>>()}}})
                })
            })
            .collect();
        if commands.is_empty() {
            return Ok(());
        }
        self.nft
            .run(Some(json!({"nftables": commands})), false)
            .await
            .map(|_| ())
    }

    pub async fn verify(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        index: Option<u32>,
    ) -> Result<(), EngineError> {
        self.snapshot(true)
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
        let snapshot = self.snapshot(false).await?;
        if snapshot.owned(id)?.is_empty() {
            // Restore a missing guard before any device/routing cleanup.
            return self.install(id, policy, None, None, false).await;
        }
        if snapshot
            .verify(id, policy, None, self.elements.as_ref())
            .is_ok()
        {
            return Ok(());
        }
        let handle = snapshot.verify(id, policy, old_index, self.elements.as_ref())?;
        self.install(id, policy, None, Some(handle), false).await
    }

    pub async fn release(&self, id: Uuid, policy: &GuardPolicy) -> Result<(), EngineError> {
        let snapshot = self.snapshot(false).await?;
        if snapshot.owned(id)?.is_empty() {
            return Ok(());
        }
        // Release removes the whole table: any learned addresses go with it.
        let handle = snapshot.verify_owned(id, policy, None, None)?;
        let result = self
            .nft
            .run(Some(json!({"nftables": [delete_table(handle)]})), false)
            .await;
        if self.snapshot(false).await?.owned(id)?.is_empty() {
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
        previous: Option<u64>,
        cancellable: bool,
    ) -> Result<(), EngineError> {
        let mut commands = Vec::new();
        if let Some(handle) = previous {
            commands.push(delete_table(handle));
        }
        for (position, mut object) in policy.objects(id, index).into_iter().enumerate() {
            if let (Some(set), Some(elements)) = (object.get_mut("set"), &self.elements) {
                let (_, direct, ipv4) = DOMAIN_SETS
                    .iter()
                    .find(|(name, _, _)| set["name"] == *name)
                    .expect("guard sets are domain sets");
                let values = elements.of(*direct, *ipv4);
                if !values.is_empty() {
                    set["elem"] = json!(values.iter().map(ToString::to_string).collect::<Vec<_>>());
                }
            }
            // Exclusive creation and replacement happen in one nft transaction.
            commands.push(if position == 0 {
                json!({"create": object})
            } else {
                json!({"add": object})
            });
        }
        let result = self
            .nft
            .run(Some(json!({"nftables": commands})), cancellable)
            .await;
        // Inspect after a lost ACK too; do not infer installation from exit status.
        let verified = self
            .snapshot(false)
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

fn delete_table(handle: u64) -> Value {
    json!({"delete": {"table": {"family": "inet", "handle": handle}}})
}

struct Snapshot {
    objects: Vec<Value>,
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
        })
    }

    fn has_flowtable(&self) -> bool {
        self.objects
            .iter()
            .any(|object| object.get("flowtable").is_some())
    }

    fn owned(&self, id: Uuid) -> Result<Vec<Value>, EngineError> {
        let name = table_name(id);
        let mut result = Vec::new();
        for object in &self.objects {
            let (kind, value) = object.as_object().unwrap().iter().next().unwrap();
            if value.get("family") != Some(&json!("inet")) {
                continue;
            }
            if value.get(if kind == "table" { "name" } else { "table" }) != Some(&json!(name)) {
                continue;
            }
            if !matches!(kind.as_str(), "table" | "chain" | "rule" | "set") {
                return Err(EngineError::FirewallConflict);
            }
            result.push(object.clone());
        }
        Ok(result)
    }

    fn verify(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        index: Option<u32>,
        elements: Option<&DomainElements>,
    ) -> Result<u64, EngineError> {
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
    ) -> Result<u64, EngineError> {
        let mut actual = self.owned(id)?;
        let handle = actual
            .iter()
            .find_map(|value| value.get("table"))
            .and_then(|value| value.get("handle"))
            .and_then(Value::as_u64)
            .filter(|value| *value > 0)
            .ok_or(EngineError::FirewallVerification)?;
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
                let listed = value.remove("elem").unwrap_or(json!([]));
                let (_, direct, ipv4) = DOMAIN_SETS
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
                if elements.is_some_and(|expected| expected.of(*direct, *ipv4) != actual) {
                    return Err(EngineError::FirewallVerification);
                }
            }
            if let Some(expressions) = value.get_mut("expr").and_then(Value::as_array_mut) {
                for expression in expressions {
                    normalize_interface_index(expression, |name| {
                        let name = std::ffi::CString::new(name).ok()?;
                        // nft 1.0.x renders oif indices as names even with -n.
                        // SAFETY: the CString is live and NUL terminated.
                        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
                        (index != 0).then_some(index)
                    })?;
                }
            }
        }
        if !same_listing(actual, policy.objects(id, index)) {
            return Err(EngineError::FirewallVerification);
        }
        Ok(handle)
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
    let (rules, mut declarations) = split(actual);
    let (expected_rules, expected_declarations) = split(expected);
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

fn normalize_interface_index(
    expression: &mut Value,
    resolve: impl FnOnce(&str) -> Option<u32>,
) -> Result<(), EngineError> {
    let Some(condition) = expression.get_mut("match") else {
        return Ok(());
    };
    if condition["left"] != meta("oif") {
        return Ok(());
    }
    if let Some(name) = condition["right"].as_str() {
        let index = resolve(name)
            .or_else(|| name.parse::<u32>().ok())
            .filter(|index| *index > 0)
            .ok_or(EngineError::FirewallVerification)?;
        condition["right"] = json!(index);
    }
    Ok(())
}

#[cfg(test)]
mod tests;

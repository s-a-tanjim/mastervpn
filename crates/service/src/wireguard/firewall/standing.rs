//! The standing guard behind "Block traffic without VPN" (lockdown): one
//! nftables table, apart from every session's guard, that drops this
//! computer's outgoing and forwarded traffic. Session cleanup never touches
//! it, so ending a session can only leave traffic blocked.
//!
//! While a session's guard exists, a rule naming the session lets traffic
//! on to that guard, which then decides alone: base chains on one hook all
//! see a packet, and a drop in either is final. The rule is added only after
//! the session's guard is armed and removed before that guard is released
//! (`wireguard::lockdown`), so at every moment one of the two guards blocks.
use super::{EngineError, INET, Listing, Nft, Snapshot, coverage, element, equal, meta, payload};
use ipnet::IpNet;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use uuid::Uuid;

pub(crate) const TABLE: &str = "mvpn_lockdown";
const CHAIN: &str = "egress";
/// After the session guards (300); the order does not change any verdict.
const PRIORITY: i32 = 310;
/// The mark of the controller's own server-name lookups while lockdown
/// holds: the high byte MasterVPN's routing marks share (`routing::table_id`)
/// with zero low bits. A mark alone proves nothing (CAP_NET_RAW, which
/// `ping` and `mtr-packet` hold, may set it), so the rule also requires a
/// socket of root's, as the controller's are. A session's transport
/// needs no allowance here: its own accept rule comes first once its guard is
/// armed, before anything of the session is sent.
pub(crate) const LOOKUP_MARK: u32 = 0x6d00_0000;
/// Bounds that keep one listing small.
const MAX_SESSIONS: usize = 4;
const MAX_LOCAL: usize = 64;

/// Link-scope discovery that casting and printers use when local networks
/// are allowed: IPv4 local network control (mDNS, LLMNR), SSDP, broadcast,
/// and IPv6 link-local multicast.
const DISCOVERY: [&str; 4] = [
    "224.0.0.0/24",
    "239.255.255.250/32",
    "255.255.255.255/32",
    "ff02::/16",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StandingPolicy {
    /// Private networks this computer is attached to, when allowed.
    local: Vec<IpNet>,
    allow_lan: bool,
    /// Sessions whose own guard decides while it exists.
    sessions: BTreeSet<Uuid>,
    paused: bool,
    /// Users whose sockets may send DHCP: root and, where it exists,
    /// systemd-networkd's own user. Never anyone else's, nor forwarded packets.
    dhcp_users: Vec<u32>,
}

impl StandingPolicy {
    pub fn new(
        allow_lan: bool,
        local: &[IpNet],
        sessions: &BTreeSet<Uuid>,
        paused: bool,
        dhcp_users: &[u32],
    ) -> Result<Self, EngineError> {
        let local = if allow_lan {
            IpNet::aggregate(&local.to_vec())
        } else {
            Vec::new()
        };
        if local.len() > MAX_LOCAL || sessions.len() > MAX_SESSIONS || dhcp_users.len() > 4 {
            return Err(EngineError::InvalidConfiguration);
        }
        let mut dhcp_users = dhcp_users.to_vec();
        dhcp_users.sort_unstable();
        dhcp_users.dedup();
        Ok(Self {
            local,
            allow_lan,
            sessions: sessions.clone(),
            paused,
            dhcp_users,
        })
    }

    /// Local networks and discovery addresses, per family.
    fn reachable(&self, ipv4: bool) -> Vec<IpNet> {
        if !self.allow_lan {
            return Vec::new();
        }
        let mut networks: Vec<IpNet> = self
            .local
            .iter()
            .copied()
            .chain(DISCOVERY.iter().map(|text| text.parse().unwrap()))
            .filter(|network| network.addr().is_ipv4() == ipv4)
            .collect();
        networks = IpNet::aggregate(&networks);
        networks
    }

    pub(super) fn objects(&self) -> Vec<Value> {
        let mut objects = vec![json!({"table": {"family": "inet", "name": TABLE}})];
        let sets: Vec<(&str, bool)> = [("local4", true), ("local6", false)]
            .into_iter()
            .filter(|(_, ipv4)| !self.reachable(*ipv4).is_empty())
            .collect();
        for (name, ipv4) in &sets {
            objects.push(
                json!({"set": {"family": "inet", "table": TABLE, "name": name,
                "type": if *ipv4 { "ipv4_addr" } else { "ipv6_addr" },
                "flags": ["interval"],
                "elem": self.reachable(*ipv4).into_iter().map(element).collect::<Vec<_>>()}}),
            );
        }
        objects.push(
            json!({"chain": {"family": "inet", "table": TABLE, "name": CHAIN,
            "type": "filter", "hook": "postrouting", "prio": PRIORITY, "policy": "accept"}}),
        );
        let mut rule = |tag: String, expr: Vec<Value>| {
            objects.push(
                json!({"rule": {"family": "inet", "table": TABLE, "chain": CHAIN,
                "comment": format!("mastervpn:lockdown:{tag}"), "expr": expr}}),
            );
        };
        for id in &self.sessions {
            rule(format!("session:{id}"), vec![json!({"accept": null})]);
        }
        if self.paused {
            rule("pause".into(), vec![json!({"accept": null})]);
        }
        rule(
            "loopback".into(),
            vec![equal(meta("oifname"), json!("lo")), json!({"accept": null})],
        );
        // DNS queries only, from root's sockets: the lookups never use
        // another port, and the controller runs as root.
        rule(
            "lookup".into(),
            vec![
                equal(meta("mark"), json!(LOOKUP_MARK)),
                equal(meta("skuid"), json!(0)),
                equal(payload("udp", "dport"), json!(53)),
                json!({"accept": null}),
            ],
        );
        // Address configuration: DHCP and DHCPv6 from the clients' own
        // sockets, and neighbour discovery.
        for (tag, client, server) in [("dhcp", 68, 67), ("dhcp6", 546, 547)] {
            for user in &self.dhcp_users {
                rule(
                    tag.into(),
                    vec![
                        equal(meta("skuid"), json!(user)),
                        equal(payload("udp", "sport"), json!(client)),
                        equal(payload("udp", "dport"), json!(server)),
                        json!({"accept": null}),
                    ],
                );
            }
        }
        for kind in [133, 135, 136] {
            rule(
                "neighbor".into(),
                vec![
                    equal(payload("ip6", "hoplimit"), json!(255)),
                    equal(payload("icmpv6", "type"), json!(kind)),
                    json!({"accept": null}),
                ],
            );
        }
        for (name, ipv4) in &sets {
            rule(
                "local".into(),
                vec![
                    equal(
                        payload(if *ipv4 { "ip" } else { "ip6" }, "daddr"),
                        json!(format!("@{name}")),
                    ),
                    json!({"accept": null}),
                ],
            );
        }
        rule("block".into(), vec![json!({"drop": null})]);
        objects
    }
}

pub(crate) struct StandingGuard<N> {
    nft: N,
}

impl<N: Nft> StandingGuard<N> {
    pub fn new(nft: N) -> Self {
        Self { nft }
    }

    #[cfg(test)]
    pub fn nft(&self) -> &N {
        &self.nft
    }

    /// The table's handle and whether it holds exactly `policy`; `None` when
    /// there is no table.
    async fn read(&self, policy: &StandingPolicy) -> Result<Option<(u64, bool)>, EngineError> {
        let tables = Snapshot::read(&self.nft.list(Listing::Tables, false).await?)?;
        let Some(handle) = tables.handle_of(INET, TABLE)? else {
            return Ok(None);
        };
        let listing = Snapshot::read(&self.nft.list(Listing::Table(INET, TABLE), false).await?)?;
        Ok(Some((handle, listing.holds(TABLE, &expected(policy)?)?)))
    }

    /// Those of `sessions` whose own guard table still exists.
    pub async fn existing_sessions(
        &self,
        sessions: &BTreeSet<Uuid>,
    ) -> Result<BTreeSet<Uuid>, EngineError> {
        if sessions.is_empty() {
            return Ok(BTreeSet::new());
        }
        let tables = Snapshot::read(&self.nft.list(Listing::Tables, false).await?)?;
        let mut existing = BTreeSet::new();
        for id in sessions {
            if tables.handle_of(INET, &super::table_name(*id))?.is_some() {
                existing.insert(*id);
            }
        }
        Ok(existing)
    }

    /// Whether the table holds exactly `policy`, and no flowtable lets
    /// forwarded flows pass around it.
    pub async fn check(&self, policy: &StandingPolicy) -> Result<bool, EngineError> {
        let exact = matches!(self.read(policy).await?, Some((_, true)));
        let flowtables = Snapshot::read(&self.nft.list(Listing::Flowtables, false).await?)?;
        Ok(exact && !flowtables.has_flowtable())
    }

    /// Puts `policy` in place: an existing table, whatever it holds, is
    /// replaced in the same transaction, so nothing passes in between.
    /// Puts `policy` in place; true when a table had to be created or replaced.
    pub async fn install(&self, policy: &StandingPolicy) -> Result<bool, EngineError> {
        let previous = self.read(policy).await?;
        if matches!(previous, Some((_, true))) {
            return Ok(false);
        }
        let mut commands = Vec::new();
        if let Some((handle, _)) = previous {
            commands.push(super::delete_table((INET, handle)));
        }
        for (position, object) in policy.objects().into_iter().enumerate() {
            commands.push(if position == 0 {
                json!({"create": object})
            } else {
                json!({"add": object})
            });
        }
        let result = self.nft.run(json!({"nftables": commands}), false).await;
        // Read back after a lost acknowledgement too.
        match self.read(policy).await? {
            Some((_, true)) => Ok(true),
            _ => Err(result.err().unwrap_or(EngineError::FirewallVerification)),
        }
    }

    /// Removes the table, whatever it holds.
    pub async fn remove(&self) -> Result<(), EngineError> {
        let handle_now = || async {
            Snapshot::read(&self.nft.list(Listing::Tables, false).await?)?.handle_of(INET, TABLE)
        };
        let Some(handle) = handle_now().await? else {
            return Ok(());
        };
        let result = self
            .nft
            .run(
                json!({"nftables": [super::delete_table((INET, handle))]}),
                false,
            )
            .await;
        match handle_now().await? {
            None => Ok(()),
            Some(_) => Err(result.err().unwrap_or(EngineError::CleanupIncomplete)),
        }
    }
}

/// `policy`'s objects as nft lists them back: interval sets compared by the
/// addresses they cover.
fn expected(policy: &StandingPolicy) -> Result<Vec<Value>, EngineError> {
    let mut objects = policy.objects();
    for object in &mut objects {
        if let Some(set) = object.get_mut("set") {
            let ipv4 = set["type"] == "ipv4_addr";
            set["elem"] = coverage(&set["elem"], ipv4)?;
        }
    }
    Ok(objects)
}

#[cfg(test)]
mod tests;

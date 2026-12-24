//! The guard while a user signs in at a web page: the session's ordinary guard
//! plus passes for the page's sites. It replaces the ordinary table in one
//! transaction, is never journaled, and ends when the ordinary guard is
//! installed and verified again. Every pass also ends by itself: the kernel
//! drops the addresses when the window's time is up, whatever happens to this
//! service.
use super::*;
use std::{
    collections::BTreeSet,
    sync::{Mutex, PoisonError},
};

/// The address that lets systemd-resolved use the window's link: IPv4's dummy
/// address (RFC 7600), which nothing routes.
pub(in crate::wireguard) const LINK_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 8);

const PAGES: [(&str, bool); 2] = [("sign_in4", true), ("sign_in6", false)];
const LOOKUPS: [(&str, bool); 2] = [("sign_in_dns4", true), ("sign_in_dns6", false)];

pub(super) fn is_set(name: &Value) -> bool {
    PAGES
        .iter()
        .chain(&LOOKUPS)
        .any(|(set, _)| name.as_str() == Some(set))
}

pub(super) fn sets(table: &str) -> impl Iterator<Item = Value> {
    PAGES.iter().chain(&LOOKUPS).map(move |(name, ipv4)| {
        json!({"set": {"family": "inet", "table": table, "name": name,
            "type": if *ipv4 { "ipv4_addr" } else { "ipv6_addr" },
            "flags": ["timeout"]}})
    })
}

fn to_set(name: &str, ipv4: bool) -> Value {
    equal(
        payload(if ipv4 { "ip" } else { "ip6" }, "daddr"),
        json!(format!("@{name}")),
    )
}

/// The window's own sockets, which carry the session's mark and are root's,
/// may ask the DNS servers it was opened with.
pub(super) fn lookups(id: Uuid) -> Vec<Vec<Value>> {
    let mut rules = Vec::new();
    for (name, ipv4) in LOOKUPS {
        for protocol in ["udp", "tcp"] {
            rules.push(vec![
                equal(meta("mark"), json!(routing::table_id(id).get())),
                equal(meta("skuid"), json!(0)),
                to_set(name, ipv4),
                equal(payload(protocol, "dport"), json!(53)),
                json!({"accept": null}),
            ]);
        }
    }
    rules
}

/// HTTPS to the sites' addresses, for any program: the guard cannot tell a
/// browser from the others.
pub(super) fn pages() -> Vec<Vec<Value>> {
    PAGES
        .iter()
        .map(|(name, ipv4)| {
            vec![
                to_set(name, *ipv4),
                equal(payload("tcp", "dport"), json!(443)),
                json!({"accept": null}),
            ]
        })
        .collect()
}

/// What the open window lets through; the guard may hold no more.
pub(in crate::wireguard) struct Passes {
    listen: IpAddr,
    lookups: Vec<IpAddr>,
    pages: Mutex<BTreeSet<IpAddr>>,
}

impl Passes {
    /// `listen` is where the window's resolver answers systemd-resolved, and
    /// `lookups` are the servers it asks.
    pub fn new(listen: IpAddr, lookups: Vec<IpAddr>) -> Self {
        Self {
            listen,
            lookups,
            pages: Mutex::default(),
        }
    }
    fn allows(&self, set: &str, address: IpAddr) -> bool {
        let named = |sets: &[(&str, bool)]| {
            sets.iter()
                .any(|(name, ipv4)| *name == set && *ipv4 == address.is_ipv4())
        };
        (named(&LOOKUPS) && self.lookups.contains(&address))
            || (named(&PAGES)
                && self
                    .pages
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains(&address))
    }
}

/// Adds `addresses` to the sets of their families, each until `remaining` is
/// over. `None` for nothing to add.
fn add_commands(
    id: Uuid,
    sets: [(&str, bool); 2],
    addresses: &[IpAddr],
    remaining: Duration,
) -> Option<Value> {
    // Whole seconds, rounded down so none outlives the window.
    let seconds = remaining.as_secs();
    if seconds == 0 {
        return None;
    }
    let commands: Vec<Value> = sets
        .iter()
        .filter_map(|(name, ipv4)| {
            let elements: Vec<Value> = addresses
                .iter()
                .filter(|address| address.is_ipv4() == *ipv4)
                .map(|address| json!({"elem": {"val": address.to_string(), "timeout": seconds}}))
                .collect();
            (!elements.is_empty()).then(|| {
                json!({"add": {"element": {"family": "inet", "table": table_name(id),
                    "name": name, "elem": elements}}})
            })
        })
        .collect();
    (!commands.is_empty()).then(|| json!({"nftables": commands}))
}

impl GuardPolicy {
    /// This guard with an open sign-in window whose resolver is at `listen`.
    pub(super) fn signing_in(&self, listen: IpAddr) -> Self {
        Self {
            sign_in: Some(listen),
            ..self.clone()
        }
    }
}

impl<N: Nft> Firewall<N> {
    /// Replaces the blocking guard with one that lets `passes`' lookups out.
    pub async fn open_sign_in(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        passes: &Passes,
        remaining: Duration,
    ) -> Result<(), EngineError> {
        let ordinary =
            self.snapshot(id, true)
                .await?
                .verify(id, policy, None, self.elements.as_ref())?;
        self.install(id, &policy.signing_in(passes.listen), None, &ordinary, true)
            .await?;
        let lookups =
            add_commands(id, LOOKUPS, &passes.lookups, remaining).ok_or(EngineError::Timeout)?;
        self.nft.run(lookups, true).await.map(drop)
    }

    /// Lets the browser reach `addresses`, as `passes` then says.
    pub async fn admit_sign_in(
        &self,
        id: Uuid,
        passes: &Passes,
        addresses: &[IpAddr],
        remaining: Duration,
    ) -> Result<(), EngineError> {
        let commands = add_commands(id, PAGES, addresses, remaining).ok_or(EngineError::Timeout)?;
        // Listed first: a check meanwhile must know what it finds.
        passes
            .pages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(addresses);
        self.nft.run(commands, false).await.map(drop)
    }

    /// The guard is the ordinary one plus the window's rules, and its passes
    /// are among `passes`, each with an end.
    pub async fn verify_sign_in(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
        passes: &Passes,
    ) -> Result<(), EngineError> {
        let snapshot = self.snapshot(id, true).await?;
        snapshot.verify(
            id,
            &policy.signing_in(passes.listen),
            None,
            self.elements.as_ref(),
        )?;
        if snapshot.passes(id)?.iter().all(|(set, address, ends)| {
            *ends && address.is_some_and(|address| passes.allows(set, address))
        }) {
            Ok(())
        } else {
            Err(EngineError::FirewallVerification)
        }
    }

    /// Ends a window a stopped controller left: its guard becomes the
    /// journaled one again, and so does a table that holds what no guard does,
    /// which could hide one. Any other guard is left for recovery.
    pub async fn end_left_sign_in(
        &self,
        id: Uuid,
        policy: &GuardPolicy,
    ) -> Result<(), EngineError> {
        let left = match self.snapshot(id, false).await?.owned(id) {
            Ok(objects) => objects.iter().any(|object| is_set(&object["set"]["name"])),
            Err(_) => {
                crate::log_warn!(
                    "firewall",
                    "The guard of the last session was changed by other software. It is replaced."
                );
                true
            }
        };
        if left {
            self.block(id, policy, None).await
        } else {
            Ok(())
        }
    }

    /// [`Self::end_left_sign_in`] for a controller that starts; recovery
    /// reports a guard that could not be restored.
    pub async fn restore_after_sign_in(&self, id: Uuid, policy: &GuardPolicy) {
        if self.end_left_sign_in(id, policy).await.is_err() {
            crate::log_error!(
                "firewall",
                "The guard of the last session could not be restored after a web sign-in."
            );
        }
    }
}

impl Snapshot {
    /// Every element of the window's sets: the set, its address if it is one,
    /// and whether it ends by itself.
    fn passes(&self, id: Uuid) -> Result<Vec<(String, Option<IpAddr>, bool)>, EngineError> {
        let mut found = Vec::new();
        for object in self.owned(id)? {
            let set = &object["set"];
            if !is_set(&set["name"]) {
                continue;
            }
            for element in set["elem"].as_array().into_iter().flatten() {
                let element = &element["elem"];
                found.push((
                    set["name"].as_str().unwrap_or_default().to_owned(),
                    element["val"].as_str().and_then(|text| text.parse().ok()),
                    element["timeout"].as_u64().is_some_and(|end| end > 0),
                ));
            }
        }
        Ok(found)
    }
}

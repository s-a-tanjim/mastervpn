//! Lockdown's standing guard ("Block traffic without VPN"): blocks everything
//! outside a session, from its own provider and sublayer.
//!
//! | Weight | Action | Match | Persistent |
//! | --- | --- | --- | --- |
//! | 15 | permit | everything, while a session's guard is armed or a pause runs | no, ends with the service |
//! | 14 | permit | loopback | yes |
//! | 13 | permit | UDP port 53 to this computer's DNS servers, from the service running as LocalSystem | yes |
//! | 11 | permit | DHCPv4, DHCPv6, neighbor discovery | yes |
//! | 10 | permit | local networks, when the user allows them | yes |
//! | 0 | block | everything, forwarded traffic too | yes |
//!
//! Forwarded traffic, judged in layers of its own, passes only by the permit
//! at 15.
//!
//! Every sublayer decides on its own and a block in any of them wins, so the
//! permit at 15 hands the decision to the session guard's sublayer, as a
//! session's own rule does in the Linux standing table.
//!
//! The provider, sublayer and persistent filters survive a reboot: the Base
//! Filtering Engine enforces them when it starts, before the service does.
//! The permit at 15 ([`Pass`]) belongs to a dynamic engine session, which ends
//! with the service's process: no crash and no reboot leaves a pause or a
//! session open. Before the Base Filtering Engine starts, nothing of ours is
//! enforced.
use super::{
    Condition, Engine, FORWARD_LAYERS, FWP_ACTION_PERMIT, IPPROTO_UDP, LAYERS, Owner, Persistence,
    Rule, block_all, link_rules, local_rule, loopback_rule, remove_all, wide,
};
use ipnet::IpNet;
use std::{collections::BTreeSet, io, net::IpAddr, ptr};
use windows_sys::{
    Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR,
        },
    },
    core::GUID,
};

/// Lockdown's WFP provider. Never reuse for anything else.
pub const LOCKDOWN_PROVIDER_KEY: GUID = GUID::from_u128(0x54120230_cad2_4d45_a52d_44b84dc7217c);
/// Lockdown's WFP sublayer.
pub const LOCKDOWN_SUBLAYER_KEY: GUID = GUID::from_u128(0x2f227dbe_286c_4447_a6a1_8a44ade88e8e);

const LOCKDOWN: Owner = Owner {
    provider: LOCKDOWN_PROVIDER_KEY,
    sublayer: LOCKDOWN_SUBLAYER_KEY,
    // Below a session's guard; the order does not change what is blocked.
    sublayer_weight: u16::MAX - 1,
    description: "MasterVPN: block traffic without VPN",
    persistent: true,
};

/// The security descriptor that only the account `sid` passes: `CC` is the
/// right WFP checks (`FWP_ACTRL_MATCH_FILTER`).
fn only(sid: &str) -> String {
    format!("O:SYD:(A;;CC;;;{sid})")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandingPolicy {
    /// Networks reachable outside the tunnel; empty when the user blocks
    /// local networks.
    pub local: Vec<IpNet>,
    /// This computer's DNS servers, for the service's own server-name
    /// lookups (`windows::lockdown::lookup`).
    pub resolvers: Vec<IpAddr>,
}

/// Lets everything through, for a session's guard or a pause to decide.
fn pass_rules() -> Vec<Rule> {
    LAYERS
        .into_iter()
        .chain(FORWARD_LAYERS)
        .map(|layer| Rule {
            name: "MasterVPN lockdown: a session's guard or a pause decides",
            layer,
            weight: 15,
            action: FWP_ACTION_PERMIT,
            conditions: Vec::new(),
        })
        .collect()
}

/// Whose sockets may look server names up.
struct Service {
    /// The service's WFP application ID.
    application: Vec<u8>,
    /// The security descriptor only LocalSystem passes.
    system: Vec<u8>,
}

/// The standing guard's persistent filters. Without the `service` nobody's
/// lookups pass.
fn standing_rules(policy: &StandingPolicy, service: Option<&Service>) -> Vec<Rule> {
    let mut rules = Vec::new();
    for layer in LAYERS {
        rules.push(loopback_rule(layer));
        let resolvers: Vec<Condition> = policy
            .resolvers
            .iter()
            .filter(|address| address.is_ipv6() == layer.v6)
            .map(|address| Condition::RemoteNetwork(IpNet::from(*address)))
            .collect();
        if let Some(service) = service
            && !resolvers.is_empty()
        {
            let mut conditions = resolvers;
            conditions.extend([
                Condition::RemotePort(53),
                Condition::Protocol(IPPROTO_UDP as u8),
                Condition::Application(service.application.clone()),
                Condition::User(service.system.clone()),
            ]);
            rules.push(Rule {
                name: "MasterVPN lockdown: permit the service's server-name lookups",
                layer,
                weight: 13,
                action: FWP_ACTION_PERMIT,
                conditions,
            });
        }
        rules.extend(link_rules(layer));
        rules.extend(local_rule(layer, &policy.local, 10));
        rules.push(block_all(
            layer,
            "MasterVPN lockdown: block traffic without VPN",
        ));
    }
    rules.extend(
        FORWARD_LAYERS.map(|layer| block_all(layer, "MasterVPN lockdown: block forwarded traffic")),
    );
    rules
}

/// A security descriptor that only the account `sid` passes, given as text or
/// by its two-letter SDDL name.
pub(crate) fn account(sid: &str) -> io::Result<Vec<u8>> {
    security_descriptor(&only(sid))
}

/// A security descriptor that only LocalSystem passes.
pub(crate) fn local_system() -> io::Result<Vec<u8>> {
    account("SY")
}

/// `sddl` as a self-relative security descriptor.
fn security_descriptor(sddl: &str) -> io::Result<Vec<u8>> {
    let text = wide(sddl);
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let mut size = 0u32;
    // SAFETY: NUL-terminated text and valid out-pointers; the OS allocates
    // `descriptor`, freed below.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            &mut size,
        )
    };
    if converted == 0 || descriptor.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the OS wrote `size` bytes at `descriptor`.
    let bytes =
        unsafe { std::slice::from_raw_parts(descriptor.cast::<u8>(), size as usize).to_vec() };
    // SAFETY: allocated by the call above, freed once.
    unsafe { LocalFree(descriptor) };
    Ok(bytes)
}

/// The filters of [`pass_rules`]. Windows deletes them when this is dropped and
/// when the service's process ends, however it does: they were added in the
/// dynamic session that `engine` alone holds.
struct Pass {
    engine: Engine,
    filters: BTreeSet<u64>,
}

impl Pass {
    /// All of them or none. The sublayer must be there.
    fn open() -> io::Result<Self> {
        let engine = Engine::open(Persistence::Dynamic)?;
        let filters = engine.transaction(|engine| {
            pass_rules()
                .iter()
                .map(|rule| engine.add_filter(&LOCKDOWN, rule, None, false))
                .collect()
        })?;
        Ok(Self { engine, filters })
    }
}

/// The standing guard, kept by the lockdown state.
pub struct StandingGuard {
    /// Holds the persistent filters. It may not delete those of the `pass`:
    /// only the session that added them may.
    engine: Engine,
    pass: Option<Pass>,
    /// Once it could be read.
    service: Option<Service>,
    /// What the last install put in place, and its persistent filters' IDs.
    installed: Option<(StandingPolicy, BTreeSet<u64>)>,
}

impl StandingGuard {
    pub fn open() -> io::Result<Self> {
        Ok(Self {
            // Not dynamic: the filters must outlive this handle.
            engine: Engine::open(Persistence::UntilReboot)?,
            pass: None,
            service: None,
            installed: None,
        })
    }

    /// Puts the whole `policy` in place, and the pass while `open`, in the order
    /// of [`change`]. `application` reads the service's WFP application ID.
    /// Returns whether anything was added, replaced or taken away.
    pub fn install(
        &mut self,
        policy: &StandingPolicy,
        open: bool,
        application: impl FnOnce() -> io::Result<Vec<u8>>,
    ) -> io::Result<bool> {
        change(self, open, |guard| guard.block(policy, application))
    }

    /// [`put`](Self::put) of the whole `policy`, in the order of [`blocked_first`].
    fn block(
        &mut self,
        policy: &StandingPolicy,
        application: impl FnOnce() -> io::Result<Vec<u8>>,
    ) -> io::Result<bool> {
        let mut service = self.service.take();
        let read = || {
            Ok(Service {
                application: application()?,
                system: local_system()?,
            })
        };
        let result = blocked_first(policy, &mut service, read, |policy, service| {
            self.put(policy, service)
        });
        self.service = service;
        result
    }

    /// Every filter of lockdown's but those of our own pass. One that an older
    /// service left open is among them.
    fn standing(&self) -> io::Result<BTreeSet<u64>> {
        let mut filters = self.listed()?;
        if let Some(pass) = &self.pass {
            filters.retain(|id| !pass.filters.contains(id));
        }
        Ok(filters)
    }

    fn listed(&self) -> io::Result<BTreeSet<u64>> {
        let filters = self.engine.owned_by(&LOCKDOWN, |_| true)?;
        Ok(filters.into_iter().collect())
    }

    fn delete_standing(&self) -> io::Result<()> {
        self.standing()?
            .into_iter()
            .try_for_each(|id| self.engine.delete(id))
    }

    /// Puts `policy` in place, replacing every filter but the pass in one
    /// transaction, unless exactly the filters of the last install for the
    /// same policy are there. Returns whether it replaced them.
    fn put(&mut self, policy: &StandingPolicy, service: Option<&Service>) -> io::Result<bool> {
        let present = self.standing()?;
        if self
            .installed
            .as_ref()
            .is_some_and(|(installed, ids)| installed == policy && *ids == present)
        {
            return Ok(false);
        }
        // Whatever fails below, the last install no longer describes the filters.
        self.installed = None;
        let rules = standing_rules(policy, service);
        let ids = self.engine.transaction(|engine| {
            engine.ensure_provider_and_sublayer(&LOCKDOWN)?;
            self.delete_standing()?;
            rules
                .iter()
                .map(|rule| engine.add_filter(&LOCKDOWN, rule, None, true))
                .collect()
        })?;
        self.installed = Some((policy.clone(), ids));
        Ok(true)
    }

    /// Takes the standing guard away: its filters, sublayer and provider. The
    /// pass goes after the blocks, so nothing it lets through is cut off, and
    /// before the sublayer, which it refers to.
    pub fn remove(&mut self) -> io::Result<()> {
        self.installed = None;
        if self.pass.is_some() {
            self.engine.transaction(|_| self.delete_standing())?;
            self.close()?;
        }
        remove_all(&self.engine, &LOCKDOWN)
    }
}

/// The pass of a standing guard, as [`change`] handles it.
trait Passing {
    /// Whether it is there whole.
    fn passes(&self) -> io::Result<bool>;
    /// Adds it.
    fn pass(&mut self) -> io::Result<()>;
    /// Takes it away and reads back that it is gone. Returns whether there was one.
    fn close(&mut self) -> io::Result<bool>;
}

impl Passing for StandingGuard {
    fn passes(&self) -> io::Result<bool> {
        let Some(pass) = &self.pass else {
            return Ok(false);
        };
        Ok(pass.filters.is_subset(&self.listed()?))
    }

    fn pass(&mut self) -> io::Result<()> {
        self.pass = Some(Pass::open()?);
        Ok(())
    }

    fn close(&mut self) -> io::Result<bool> {
        let Some(Pass { engine, filters }) = self.pass.take() else {
            return Ok(false);
        };
        drop(engine);
        if self.listed()?.is_disjoint(&filters) {
            Ok(true)
        } else {
            Err(io::Error::other("lockdown's pass is still there"))
        }
    }
}

/// `block`s with the pass around it: a pass that is not to stand goes before
/// anything else, and one is added only once everything is blocked without it.
/// So an error adds none, and a missing block is never behind it. Returns
/// whether anything changed.
fn change<G: Passing>(
    guard: &mut G,
    open: bool,
    block: impl FnOnce(&mut G) -> io::Result<bool>,
) -> io::Result<bool> {
    let closed = !open && guard.close()?;
    let replaced = block(guard)?;
    if !open || guard.passes()? {
        return Ok(closed || replaced);
    }
    // One that lost a filter to someone else is replaced whole.
    guard.close()?;
    guard.pass()?;
    Ok(true)
}

/// `put`s the whole `policy`. Naming the `service` with `read` can fail or take
/// long, so the first time the guard is there before, without the permit that
/// needs it, and stays so if that fails. Returns whether anything was replaced.
fn blocked_first(
    policy: &StandingPolicy,
    service: &mut Option<Service>,
    read: impl FnOnce() -> io::Result<Service>,
    mut put: impl FnMut(&StandingPolicy, Option<&Service>) -> io::Result<bool>,
) -> io::Result<bool> {
    let mut replaced = false;
    if service.is_none() {
        let without_lookups = StandingPolicy {
            resolvers: Vec::new(),
            ..policy.clone()
        };
        replaced = put(&without_lookups, None)?;
        *service = Some(read()?);
    }
    Ok(put(policy, service.as_ref())? || replaced)
}

/// How many filters of the standing guard there are.
pub(super) fn count(engine: &Engine) -> io::Result<usize> {
    Ok(engine.owned_by(&LOCKDOWN, |_| true)?.len())
}

/// For the uninstaller and administrators: removes the standing guard with
/// no service running.
pub fn remove_standing() -> io::Result<()> {
    remove_all(&Engine::open(Persistence::UntilReboot)?, &LOCKDOWN)
}

#[cfg(test)]
mod tests {
    use super::super::{FWP_ACTION_BLOCK, tests::same};
    use super::*;

    fn policy() -> StandingPolicy {
        StandingPolicy {
            local: vec!["192.168.1.0/24".parse().unwrap()],
            resolvers: vec!["192.0.2.53".parse().unwrap()],
        }
    }

    fn service() -> Service {
        Service {
            application: vec![1, 2],
            system: vec![3, 4],
        }
    }

    #[test]
    fn traffic_is_blocked_before_the_service_is_named_and_if_it_cannot_be() {
        use std::cell::RefCell;
        let steps = RefCell::new(Vec::new());
        let put = |policy: &StandingPolicy, service: Option<&Service>| {
            let lookups = !policy.resolvers.is_empty();
            steps.borrow_mut().push(("put", lookups, service.is_some()));
            Ok(lookups)
        };
        let read = |named: bool| {
            steps.borrow_mut().push(("read", false, false));
            named
                .then(service)
                .ok_or_else(|| io::Error::other("no name"))
        };
        let mut known = None;
        let blocked = [("put", false, false), ("read", false, false)];

        blocked_first(&policy(), &mut known, || read(false), put).unwrap_err();
        assert_eq!(steps.take(), blocked);
        assert!(known.is_none());
        assert!(blocked_first(&policy(), &mut known, || read(true), put).unwrap());
        assert_eq!(steps.borrow()[..2], blocked);
        assert_eq!(steps.take()[2..], [("put", true, true)]);
        assert!(blocked_first(&policy(), &mut known, || read(false), put).unwrap());
        assert_eq!(steps.take(), [("put", true, true)]);

        let refuse = |_: &StandingPolicy, _: Option<&Service>| Err(io::Error::other("refused"));
        blocked_first(&policy(), &mut None, || read(true), refuse).unwrap_err();
        assert!(steps.take().is_empty());
    }

    /// A guard that records what is done to it and refuses the step `refused`.
    #[derive(Default)]
    struct Fake {
        /// Whether the pass is there, and whole.
        pass: Option<bool>,
        refused: &'static str,
        steps: Vec<&'static str>,
    }

    impl Fake {
        fn step(&mut self, name: &'static str) -> io::Result<()> {
            self.steps.push(name);
            if name == self.refused {
                return Err(io::Error::other("refused"));
            }
            Ok(())
        }

        fn change(&mut self, open: bool, replaces: bool) -> io::Result<bool> {
            self.steps.clear();
            change(self, open, |guard| guard.step("block").map(|()| replaces))
        }
    }

    impl Passing for Fake {
        fn passes(&self) -> io::Result<bool> {
            Ok(self.pass == Some(true))
        }

        fn pass(&mut self) -> io::Result<()> {
            self.step("pass")?;
            self.pass = Some(true);
            Ok(())
        }

        fn close(&mut self) -> io::Result<bool> {
            if self.pass.take().is_none() {
                return Ok(false);
            }
            self.step("close")?;
            Ok(true)
        }
    }

    #[test]
    fn the_pass_is_added_after_the_blocks_and_taken_away_before_them() {
        let mut guard = Fake::default();
        assert!(guard.change(true, false).unwrap());
        assert_eq!(guard.steps, ["block", "pass"]);
        assert!(!guard.change(true, false).unwrap());
        assert_eq!(guard.steps, ["block"]);
        assert!(guard.change(true, true).unwrap());
        assert_eq!(guard.steps, ["block"]);
        guard.pass = Some(false);
        assert!(guard.change(true, false).unwrap());
        assert_eq!(guard.steps, ["block", "close", "pass"]);
        assert!(guard.change(false, false).unwrap());
        assert_eq!(guard.steps, ["close", "block"]);
        assert!(!guard.change(false, false).unwrap());
        assert_eq!(guard.steps, ["block"]);
    }

    #[test]
    fn no_error_adds_a_pass_or_keeps_one_that_is_to_go() {
        for refused in ["block", "pass"] {
            let mut guard = Fake {
                refused,
                ..Fake::default()
            };
            guard.change(true, true).unwrap_err();
            assert_eq!(guard.pass, None);
        }
        for refused in ["block", "close"] {
            let mut guard = Fake {
                pass: Some(true),
                refused,
                ..Fake::default()
            };
            guard.change(false, true).unwrap_err();
            assert_eq!(guard.pass, None);
            assert_eq!(guard.steps[0], "close");
        }
    }

    #[test]
    fn the_pass_lets_everything_through_in_every_blocked_layer() {
        let pass = pass_rules();
        assert_eq!(pass.len(), LAYERS.len() + FORWARD_LAYERS.len());
        for rule in &pass {
            assert_eq!(rule.weight, 15);
            assert_eq!(rule.action, FWP_ACTION_PERMIT);
            assert!(rule.conditions.is_empty());
        }
        for blocked in standing_rules(&policy(), Some(&service())) {
            assert!(blocked.weight < 15);
            assert!(pass.iter().any(|rule| same(&rule.layer, &blocked.layer)));
        }
    }

    #[test]
    fn every_layer_ends_in_a_block_of_everything() {
        let rules = standing_rules(&policy(), Some(&service()));
        for layer in LAYERS.into_iter().chain(FORWARD_LAYERS) {
            let lowest = rules
                .iter()
                .filter(|rule| same(&rule.layer, &layer))
                .min_by_key(|rule| rule.weight)
                .unwrap();
            assert_eq!(lowest.weight, 0);
            assert_eq!(lowest.action, FWP_ACTION_BLOCK);
            assert!(lowest.conditions.is_empty());
        }
    }

    #[test]
    fn lookups_pass_only_from_the_service_as_local_system_to_its_dns_servers() {
        let rules = standing_rules(&policy(), Some(&service()));
        let lookups: Vec<_> = rules.iter().filter(|rule| rule.weight == 13).collect();
        // The IPv4 server: both IPv4 layers.
        assert_eq!(lookups.len(), 2);
        for rule in lookups {
            assert!(!rule.layer.v6);
            assert_eq!(
                rule.conditions,
                vec![
                    Condition::RemoteNetwork("192.0.2.53/32".parse().unwrap()),
                    Condition::RemotePort(53),
                    Condition::Protocol(IPPROTO_UDP as u8),
                    Condition::Application(service().application),
                    Condition::User(service().system),
                ]
            );
        }
        let without = StandingPolicy {
            resolvers: Vec::new(),
            ..policy()
        };
        assert!(
            standing_rules(&without, Some(&service()))
                .iter()
                .all(|rule| rule.weight != 13)
        );
    }

    #[test]
    fn without_the_services_id_only_its_lookups_are_missing() {
        let names = |service: Option<&Service>| -> Vec<_> {
            standing_rules(&policy(), service)
                .into_iter()
                .map(|rule| (rule.name, rule.weight, rule.action))
                .collect()
        };
        let mut known = names(Some(&service()));
        known.retain(|(_, weight, _)| *weight != 13);
        assert_eq!(names(None), known);
    }

    #[test]
    fn forwarded_traffic_passes_by_the_pass_alone() {
        let rules = standing_rules(&policy(), Some(&service()));
        for layer in FORWARD_LAYERS {
            assert!(
                rules
                    .iter()
                    .filter(|rule| same(&rule.layer, &layer))
                    .all(|rule| rule.action == FWP_ACTION_BLOCK)
            );
        }
    }

    #[test]
    fn local_networks_pass_only_when_allowed() {
        let allowed = standing_rules(&policy(), Some(&service()));
        assert_eq!(allowed.iter().filter(|rule| rule.weight == 10).count(), 2);
        let blocked = StandingPolicy {
            local: Vec::new(),
            ..policy()
        };
        assert!(
            standing_rules(&blocked, Some(&service()))
                .iter()
                .all(|rule| rule.weight != 10)
        );
    }
}

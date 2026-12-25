//! Lockdown's standing guard ("Block traffic without VPN"): blocks everything
//! outside a session, from its own provider and sublayer.
//!
//! | Weight | Action | Match | Persistent |
//! | --- | --- | --- | --- |
//! | 15 | permit | everything, while a session's guard is armed or a pause runs | no |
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
//! The permit at 15 is not persistent, so after a reboot no pause and no
//! session is left open. Before the Base Filtering Engine starts, nothing of
//! ours is enforced.
use super::{
    Condition, Engine, FORWARD_LAYERS, FWP_ACTION_PERMIT, IPPROTO_UDP, LAYERS, Layer, Owner,
    Persistence, Rule, block_all, link_rules, local_rule, loopback_rule, remove_all, wide,
};
use ipnet::IpNet;
use std::{io, net::IpAddr, ptr};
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
    /// A session's guard is armed, or a pause runs: let everything through.
    pub open: bool,
}

/// Lets everything through, for a session's guard or a pause to decide.
fn open_rule(layer: Layer) -> Rule {
    Rule {
        name: "MasterVPN lockdown: a session's guard or a pause decides",
        layer,
        weight: 15,
        action: FWP_ACTION_PERMIT,
        conditions: Vec::new(),
    }
}

/// Whose sockets may look server names up.
struct Service {
    /// The service's WFP application ID.
    application: Vec<u8>,
    /// The security descriptor only LocalSystem passes.
    system: Vec<u8>,
}

/// The standing guard's filters, each with whether it survives a reboot.
/// Without the `service` nobody's lookups pass.
fn standing_rules(policy: &StandingPolicy, service: Option<&Service>) -> Vec<(Rule, bool)> {
    let mut rules = Vec::new();
    if policy.open {
        let layers = LAYERS.into_iter().chain(FORWARD_LAYERS);
        rules.extend(layers.map(|layer| (open_rule(layer), false)));
    }
    for layer in LAYERS {
        let mut kept = vec![loopback_rule(layer)];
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
            kept.push(Rule {
                name: "MasterVPN lockdown: permit the service's server-name lookups",
                layer,
                weight: 13,
                action: FWP_ACTION_PERMIT,
                conditions,
            });
        }
        kept.extend(link_rules(layer));
        kept.extend(local_rule(layer, &policy.local, 10));
        kept.push(block_all(
            layer,
            "MasterVPN lockdown: block traffic without VPN",
        ));
        rules.extend(kept.into_iter().map(|rule| (rule, true)));
    }
    rules.extend(FORWARD_LAYERS.map(|layer| {
        (
            block_all(layer, "MasterVPN lockdown: block forwarded traffic"),
            true,
        )
    }));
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

/// The standing guard, kept by the lockdown state.
pub struct StandingGuard {
    engine: Engine,
    /// Once it could be read.
    service: Option<Service>,
    /// What the last install put in place, and its filters' IDs, sorted.
    installed: Option<(StandingPolicy, Vec<u64>)>,
}

impl StandingGuard {
    pub fn open() -> io::Result<Self> {
        Ok(Self {
            // Not dynamic: the filters must outlive this handle.
            engine: Engine::open(Persistence::UntilReboot)?,
            service: None,
            installed: None,
        })
    }

    /// [`put`](Self::put) of the whole `policy`, in the order of [`blocked_first`].
    /// `application` reads the service's WFP application ID. What an earlier run
    /// left stays only while the filtering engine itself refuses the change.
    pub fn install(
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

    /// Puts `policy` in place, replacing every standing filter in one
    /// transaction, unless exactly the filters of the last install for the
    /// same policy are there. Returns whether it replaced them.
    fn put(&mut self, policy: &StandingPolicy, service: Option<&Service>) -> io::Result<bool> {
        let mut present = self.engine.owned_by(&LOCKDOWN, |_| true)?;
        present.sort_unstable();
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
        let mut ids = self.engine.transaction(|engine| {
            engine.ensure_provider_and_sublayer(&LOCKDOWN)?;
            for id in engine.owned_by(&LOCKDOWN, |_| true)? {
                engine.delete(id)?;
            }
            rules
                .iter()
                .map(|(rule, persistent)| engine.add_filter(&LOCKDOWN, rule, None, *persistent))
                .collect::<io::Result<Vec<_>>>()
        })?;
        ids.sort_unstable();
        self.installed = Some((policy.clone(), ids));
        Ok(true)
    }

    /// Takes the standing guard away: its filters, sublayer and provider.
    pub fn remove(&mut self) -> io::Result<()> {
        self.installed = None;
        remove_all(&self.engine, &LOCKDOWN)
    }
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

    fn policy(open: bool) -> StandingPolicy {
        StandingPolicy {
            local: vec!["192.168.1.0/24".parse().unwrap()],
            resolvers: vec!["192.0.2.53".parse().unwrap()],
            open,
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

        blocked_first(&policy(false), &mut known, || read(false), put).unwrap_err();
        assert_eq!(steps.take(), blocked);
        assert!(known.is_none());
        assert!(blocked_first(&policy(false), &mut known, || read(true), put).unwrap());
        assert_eq!(steps.borrow()[..2], blocked);
        assert_eq!(steps.take()[2..], [("put", true, true)]);
        assert!(blocked_first(&policy(false), &mut known, || read(false), put).unwrap());
        assert_eq!(steps.take(), [("put", true, true)]);

        let refuse = |_: &StandingPolicy, _: Option<&Service>| Err(io::Error::other("refused"));
        blocked_first(&policy(false), &mut None, || read(true), refuse).unwrap_err();
        assert!(steps.take().is_empty());
    }

    #[test]
    fn only_the_session_and_pause_permit_is_forgotten_at_a_reboot() {
        let rules = standing_rules(&policy(true), Some(&service()));
        let open: Vec<_> = rules.iter().filter(|(rule, _)| rule.weight == 15).collect();
        assert_eq!(open.len(), LAYERS.len() + FORWARD_LAYERS.len());
        assert!(open.iter().all(|(rule, persistent)| !persistent
            && rule.action == FWP_ACTION_PERMIT
            && rule.conditions.is_empty()));
        assert!(
            rules
                .iter()
                .filter(|(rule, _)| rule.weight != 15)
                .all(|(_, persistent)| *persistent)
        );
        assert!(
            standing_rules(&policy(false), Some(&service()))
                .iter()
                .all(|(rule, _)| rule.weight != 15)
        );
    }

    #[test]
    fn every_layer_ends_in_a_block_of_everything() {
        let rules = standing_rules(&policy(false), Some(&service()));
        for layer in LAYERS.into_iter().chain(FORWARD_LAYERS) {
            let lowest = rules
                .iter()
                .filter(|(rule, _)| same(&rule.layer, &layer))
                .min_by_key(|(rule, _)| rule.weight)
                .unwrap();
            assert_eq!(lowest.0.weight, 0);
            assert_eq!(lowest.0.action, FWP_ACTION_BLOCK);
            assert!(lowest.0.conditions.is_empty());
        }
    }

    #[test]
    fn lookups_pass_only_from_the_service_as_local_system_to_its_dns_servers() {
        let rules = standing_rules(&policy(false), Some(&service()));
        let lookups: Vec<_> = rules.iter().filter(|(rule, _)| rule.weight == 13).collect();
        // The IPv4 server: both IPv4 layers.
        assert_eq!(lookups.len(), 2);
        for (rule, _) in lookups {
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
            ..policy(false)
        };
        assert!(
            standing_rules(&without, Some(&service()))
                .iter()
                .all(|(rule, _)| rule.weight != 13)
        );
    }

    #[test]
    fn without_the_services_id_only_its_lookups_are_missing() {
        let names = |service: Option<&Service>| -> Vec<_> {
            standing_rules(&policy(false), service)
                .into_iter()
                .map(|(rule, _)| (rule.name, rule.weight, rule.action))
                .collect()
        };
        let mut known = names(Some(&service()));
        known.retain(|(_, weight, _)| *weight != 13);
        assert_eq!(names(None), known);
    }

    #[test]
    fn forwarded_traffic_passes_only_while_the_standing_guard_is_open() {
        for open in [false, true] {
            let rules = standing_rules(&policy(open), Some(&service()));
            for layer in FORWARD_LAYERS {
                let permits = rules
                    .iter()
                    .filter(|(rule, _)| same(&rule.layer, &layer))
                    .filter(|(rule, _)| rule.action == FWP_ACTION_PERMIT)
                    .count();
                assert_eq!(permits, usize::from(open));
            }
        }
    }

    #[test]
    fn local_networks_pass_only_when_allowed() {
        let allowed = standing_rules(&policy(false), Some(&service()));
        assert_eq!(
            allowed.iter().filter(|(rule, _)| rule.weight == 10).count(),
            2
        );
        let blocked = StandingPolicy {
            local: Vec::new(),
            ..policy(false)
        };
        assert!(
            standing_rules(&blocked, Some(&service()))
                .iter()
                .all(|(rule, _)| rule.weight != 10)
        );
    }
}

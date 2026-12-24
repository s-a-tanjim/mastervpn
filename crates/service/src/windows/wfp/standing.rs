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
//! | 0 | block | everything | yes |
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
    Condition, Engine, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, IPPROTO_UDP, LAYERS, Owner,
    Persistence, Rule, link_rules, local_rule, loopback_rule, remove_all, wide,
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

/// The standing guard's filters, each with whether it survives a reboot.
fn standing_rules(policy: &StandingPolicy, application: &[u8], system: &[u8]) -> Vec<(Rule, bool)> {
    let mut rules = Vec::new();
    for layer in LAYERS {
        if policy.open {
            let open = Rule {
                name: "MasterVPN lockdown: a session's guard or a pause decides",
                layer,
                weight: 15,
                action: FWP_ACTION_PERMIT,
                conditions: Vec::new(),
            };
            rules.push((open, false));
        }
        let mut kept = vec![loopback_rule(layer)];
        let resolvers: Vec<Condition> = policy
            .resolvers
            .iter()
            .filter(|address| address.is_ipv6() == layer.v6)
            .map(|address| Condition::RemoteNetwork(IpNet::from(*address)))
            .collect();
        if !resolvers.is_empty() {
            let mut conditions = resolvers;
            conditions.extend([
                Condition::RemotePort(53),
                Condition::Protocol(IPPROTO_UDP as u8),
                Condition::Application(application.to_vec()),
                Condition::User(system.to_vec()),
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
        kept.push(Rule {
            name: "MasterVPN lockdown: block traffic without VPN",
            layer,
            weight: 0,
            action: FWP_ACTION_BLOCK,
            conditions: Vec::new(),
        });
        rules.extend(kept.into_iter().map(|rule| (rule, true)));
    }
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
    /// The service's WFP application ID.
    application: Vec<u8>,
    /// The security descriptor only LocalSystem passes.
    system: Vec<u8>,
    /// What the last install put in place, and its filters' IDs, sorted.
    installed: Option<(StandingPolicy, Vec<u64>)>,
}

impl StandingGuard {
    /// `application` is the service's WFP application ID: only its sockets,
    /// running as LocalSystem, may look server names up.
    pub fn open(application: Vec<u8>) -> io::Result<Self> {
        Ok(Self {
            // Not dynamic: the filters must outlive this handle.
            engine: Engine::open(Persistence::UntilReboot)?,
            application,
            system: local_system()?,
            installed: None,
        })
    }

    /// Puts `policy` in place, replacing every standing filter in one
    /// transaction, unless exactly the filters of the last install for the
    /// same policy are there. Returns whether it replaced them.
    pub fn install(&mut self, policy: &StandingPolicy) -> io::Result<bool> {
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
        let rules = standing_rules(policy, &self.application, &self.system);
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
    use super::*;

    fn policy(open: bool) -> StandingPolicy {
        StandingPolicy {
            local: vec!["192.168.1.0/24".parse().unwrap()],
            resolvers: vec!["192.0.2.53".parse().unwrap()],
            open,
        }
    }

    #[test]
    fn only_the_session_and_pause_permit_is_forgotten_at_a_reboot() {
        let rules = standing_rules(&policy(true), &[1], &[2]);
        let open: Vec<_> = rules.iter().filter(|(rule, _)| rule.weight == 15).collect();
        assert_eq!(open.len(), LAYERS.len());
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
            standing_rules(&policy(false), &[1], &[2])
                .iter()
                .all(|(rule, _)| rule.weight != 15)
        );
    }

    #[test]
    fn every_layer_ends_in_a_block_of_everything() {
        let rules = standing_rules(&policy(false), &[1], &[2]);
        for layer in LAYERS {
            let lowest = rules
                .iter()
                .filter(|(rule, _)| {
                    (rule.layer.v6, rule.layer.connect) == (layer.v6, layer.connect)
                })
                .min_by_key(|(rule, _)| rule.weight)
                .unwrap();
            assert_eq!(lowest.0.weight, 0);
            assert_eq!(lowest.0.action, FWP_ACTION_BLOCK);
            assert!(lowest.0.conditions.is_empty());
        }
    }

    #[test]
    fn lookups_pass_only_from_the_service_as_local_system_to_its_dns_servers() {
        let rules = standing_rules(&policy(false), &[1, 2], &[3, 4]);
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
                    Condition::Application(vec![1, 2]),
                    Condition::User(vec![3, 4]),
                ]
            );
        }
        let without = StandingPolicy {
            resolvers: Vec::new(),
            ..policy(false)
        };
        assert!(
            standing_rules(&without, &[1], &[2])
                .iter()
                .all(|(rule, _)| rule.weight != 13)
        );
    }

    #[test]
    fn local_networks_pass_only_when_allowed() {
        let allowed = standing_rules(&policy(false), &[1], &[2]);
        assert_eq!(
            allowed.iter().filter(|(rule, _)| rule.weight == 10).count(),
            2
        );
        let blocked = StandingPolicy {
            local: Vec::new(),
            ..policy(false)
        };
        assert!(
            standing_rules(&blocked, &[1], &[2])
                .iter()
                .all(|(rule, _)| rule.weight != 10)
        );
    }
}

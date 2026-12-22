//! The name resolution policy table (NRPT). Windows asks a matching rule's
//! servers before any interface's, so another VPN's rule for its names would
//! pass by the forwarder. While a session runs its own rules send the names
//! other VPNs claim to the forwarder, which decides whose a name is.
//!
//! A more specific rule wins. Two for the same name have no documented
//! winner, and each outcome is safe: with ours the forwarder answers; with
//! neither the tunnel's DNS server does, which is the forwarder; with theirs
//! the guard blocks the query, since it is not the service's.
//!
//! The rules outlive a reboot, so they are removed with a session's other
//! leftovers and when the service starts without one.
use super::{
    names::LISTEN,
    registry::{self, Key, Value},
};
use mastervpn_core::other_vpn::windows::{NAME_RULES, NameRule, POLICY_NAME_RULES};
use std::io;

/// Our rules' keys, and how many names Windows takes in one rule.
const OWN: [&str; 3] = [
    "{5b0d6f5a-3e0c-4c55-9a6e-0c7f3f4b1a01}",
    "{5b0d6f5a-3e0c-4c55-9a6e-0c7f3f4b1a02}",
    "{5b0d6f5a-3e0c-4c55-9a6e-0c7f3f4b1a03}",
];
const NAMES_PER_RULE: usize = 50;
/// The rule names DNS servers (`ConfigOptions`).
const NAMES_SERVERS: u32 = 8;

const _: () = assert!(OWN.len() * NAMES_PER_RULE >= crate::other_vpns::MAX_DOMAINS);

fn is_own(rule: &str) -> bool {
    OWN.iter().any(|own| rule.eq_ignore_ascii_case(own))
}

/// Every rule of other programs that names DNS servers. Windows ignores the
/// first table while a group policy has rules, but a policy can go at any
/// time, so both count.
pub(super) fn foreign() -> io::Result<Vec<NameRule>> {
    let mut rules = Vec::new();
    for path in [NAME_RULES, POLICY_NAME_RULES] {
        let Some(table) = Key::open(path)? else {
            continue;
        };
        for rule in table.subkeys()? {
            if !is_own(&rule)
                && let Some(names) = table.list(&rule, "Name")?
                && let Some(servers) = table.text(&rule, "GenericDNSServers")?
            {
                rules.extend(NameRule::parse(&names, &servers));
            }
        }
    }
    Ok(rules)
}

/// Our rules for `domains`, as the table holds them.
fn rules(domains: &[String]) -> Vec<Vec<String>> {
    let names: Vec<String> = domains.iter().map(|name| format!(".{name}")).collect();
    names.chunks(NAMES_PER_RULE).map(<[_]>::to_vec).collect()
}

/// Sends the names below `domains` to the forwarder.
pub(super) fn claim(domains: &[String]) -> io::Result<()> {
    remove()?;
    if domains.is_empty() {
        return Ok(());
    }
    if let Some(policy) = Key::open(POLICY_NAME_RULES)?
        && !policy.subkeys()?.is_empty()
    {
        crate::log_warn!(
            "tunnel",
            "A group policy holds this computer's name rules: names it sends to another VPN's DNS have no answer while connected."
        );
    }
    for (own, names) in OWN.iter().zip(rules(domains)) {
        let rule = Key::create(&format!(r"{NAME_RULES}\{own}"))?;
        rule.set("Version", &Value::Number(2))?;
        rule.set("Name", &Value::List(&names))?;
        rule.set("GenericDNSServers", &Value::Text(&LISTEN.to_string()))?;
        rule.set("ConfigOptions", &Value::Number(NAMES_SERVERS))?;
    }
    Ok(())
}

/// Whether exactly the rules [`claim`] wrote for `domains` are there.
pub(super) fn verify(domains: &[String]) -> io::Result<bool> {
    let wanted = rules(domains);
    let Some(table) = Key::open(NAME_RULES)? else {
        return Ok(wanted.is_empty());
    };
    if table.subkeys()?.iter().filter(|rule| is_own(rule)).count() != wanted.len() {
        return Ok(false);
    }
    for (own, names) in OWN.iter().zip(&wanted) {
        if table.list(own, "Name")?.as_deref() != Some(&names.join("\0"))
            || table.text(own, "GenericDNSServers")?.as_deref() != Some(&LISTEN.to_string())
            || table.number(own, "ConfigOptions") != Some(NAMES_SERVERS)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Removing what is already gone is success.
pub(super) fn remove() -> io::Result<()> {
    for own in OWN {
        registry::delete(&format!(r"{NAME_RULES}\{own}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_split_over_rules_and_take_in_what_is_below() {
        assert!(rules(&[]).is_empty());
        let domains: Vec<String> = (0..crate::other_vpns::MAX_DOMAINS)
            .map(|n| format!("name{n}.example.com"))
            .collect();
        let rules = rules(&domains);
        assert_eq!(rules.iter().map(Vec::len).collect::<Vec<_>>(), [50, 50, 28]);
        assert_eq!(rules[0][0], ".name0.example.com");
    }
}

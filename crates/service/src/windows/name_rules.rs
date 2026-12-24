//! The name resolution policy table (NRPT). Windows asks a matching rule's
//! servers before any interface's, so another VPN's rule for its names would
//! pass by the forwarder. While a session runs its own rules send the names
//! other VPNs claim to the forwarder, which decides whose a name is.
//!
//! A more specific rule wins. Two for the same name have no documented
//! winner, and each outcome is safe: with ours the forwarder answers; with
//! neither the tunnel's DNS server does, which is the forwarder; with theirs
//! Windows asks the other VPN's servers itself, which the guard permits only
//! while no name but that VPN's goes there
//! ([`system_lookups`](crate::other_vpns::system_lookups)).
//!
//! A web sign-in's window has a rule of its own, for its sites alone, before
//! the tunnel exists.
//!
//! The rules outlive a reboot, so they are removed with a session's other
//! leftovers and when the service starts without one.
use super::{
    names::LISTEN,
    registry::{self, Key, Value},
};
use crate::sign_in_windows::{RULE as SIGN_IN, Stored, rule_values};
use mastervpn_core::other_vpn::windows::{NAME_RULES, NameRules, POLICY_NAME_RULES, StoredRule};
use std::io;

/// Our rules' keys, and how many names Windows takes in one rule.
const OWN: [&str; 3] = [
    "{5b0d6f5a-3e0c-4c55-9a6e-0c7f3f4b1a01}",
    "{5b0d6f5a-3e0c-4c55-9a6e-0c7f3f4b1a02}",
    "{5b0d6f5a-3e0c-4c55-9a6e-0c7f3f4b1a03}",
];
const NAMES_PER_RULE: usize = 50;

const _: () = assert!(OWN.len() * NAMES_PER_RULE >= crate::other_vpns::MAX_DOMAINS);

fn is_own(rule: &str) -> bool {
    OWN.iter()
        .chain([&SIGN_IN])
        .any(|own| rule.eq_ignore_ascii_case(own))
}

/// Windows ignores every other rule, ours included, while a group policy has
/// one.
pub(super) fn policy_has_rules() -> io::Result<bool> {
    match Key::open(POLICY_NAME_RULES)? {
        Some(policy) => Ok(!policy.subkeys()?.is_empty()),
        None => Ok(false),
    }
}

/// Makes the rule `own` send `names` to [`LISTEN`].
fn write(own: &str, names: &[String]) -> io::Result<()> {
    let rule = Key::create(&format!(r"{NAME_RULES}\{own}"))?;
    for (name, value) in rule_values(names, &LISTEN.to_string()) {
        rule.set(
            name,
            &match value {
                Stored::Number(number) => Value::Number(number),
                Stored::Text(text) => Value::Text(text),
                Stored::List(items) => Value::List(items),
            },
        )?;
    }
    Ok(())
}

/// Whether the rule `own` in `table` is as [`write`] made it.
fn written(table: &Key, own: &str, names: &[String]) -> io::Result<bool> {
    for (name, value) in rule_values(names, &LISTEN.to_string()) {
        let same = match value {
            Stored::Number(number) => table.number(own, name) == Some(number),
            Stored::Text(text) => table.text(own, name)?.as_deref() == Some(text),
            Stored::List(items) => {
                table.list(own, name)?.as_deref() == Some(items.join("\0").as_str())
            }
        };
        if !same {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Sends a web sign-in's `names` to the service.
pub(super) fn claim_sign_in(names: &[String]) -> io::Result<()> {
    remove_sign_in()?;
    write(SIGN_IN, names)
}

/// Whether the sign-in's rule sends exactly `names`, or is not there for none.
pub(super) fn verify_sign_in(names: &[String]) -> io::Result<bool> {
    let Some(table) = Key::open(NAME_RULES)? else {
        return Ok(names.is_empty());
    };
    let there = table
        .subkeys()?
        .iter()
        .any(|rule| rule.eq_ignore_ascii_case(SIGN_IN));
    if names.is_empty() || !there {
        return Ok(names.is_empty() && !there);
    }
    written(&table, SIGN_IN, names)
}

/// Removing what is already gone is success.
pub(super) fn remove_sign_in() -> io::Result<()> {
    registry::delete(&format!(r"{NAME_RULES}\{SIGN_IN}"))
}

/// Every rule of other programs. Windows ignores the first table while a group
/// policy has rules, but a policy can go at any time, so both count.
pub(super) fn foreign() -> io::Result<NameRules> {
    let mut rules = NameRules::default();
    for path in [NAME_RULES, POLICY_NAME_RULES] {
        let Some(table) = Key::open(path)? else {
            continue;
        };
        for rule in table.subkeys()? {
            if is_own(&rule) {
                continue;
            }
            let stored = StoredRule {
                version: table.number(&rule, "Version"),
                names: table.list(&rule, "Name")?,
                servers: table.text(&rule, "GenericDNSServers")?,
                options: table.number(&rule, "ConfigOptions"),
                restriction: table.text(&rule, "IPSECCARestriction")?,
                values: table.values(&rule)?,
            };
            rules.add(&format!(r"{path}\{rule}"), &stored);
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
    if policy_has_rules()? {
        crate::log_warn!(
            "tunnel",
            "A group policy holds this computer's name rules: names it sends to another VPN's DNS have no answer while connected."
        );
    }
    for (own, names) in OWN.iter().zip(rules(domains)) {
        write(own, &names)?;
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
        if !written(&table, own, names)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Removing what is already gone is success.
pub(super) fn remove() -> io::Result<()> {
    remove_sign_in()?;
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

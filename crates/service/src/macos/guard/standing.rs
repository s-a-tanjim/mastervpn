//! Lockdown's standing guard ("Block traffic without VPN"): a second pf
//! anchor, after the session's. UNVERIFIED on a real Mac.
//!
//! `anchor "com.apple/*"` evaluates its anchors in name order, and the first
//! `quick` match ends evaluation of the whole ruleset. So the session's
//! anchor ([`ANCHOR`](super::ANCHOR)) always decides before this one, and this one only
//! decides what the session's guard passes over. While a session's guard is
//! armed, or a pause runs, its first rule passes everything, as a session's
//! own rule does in the Linux standing table.
//!
//! Every pass here is `no state`: a connection let through during a pause
//! or a split session has no state left to carry it once blocking resumes.
//! The one exception is the service's own lookups, as in the session guard.
//!
//! pf rules do not survive a reboot: the daemon loads the anchor when launchd
//! starts it. Until then, nothing of ours is enforced.
use super::{
    anchor_evaluated, family, normalise, pf_enabled, return_pf_reference, take_pf_reference,
    write_basic_rules, write_bonjour_rules,
};
use crate::macos::{
    commands::{self, PFCTL, run},
    store::write_private,
};
use ipnet::IpNet;
use std::{
    fmt::Write as _,
    io,
    net::IpAddr,
    path::{Path, PathBuf},
};

/// After [`ANCHOR`](super::ANCHOR) in name order, so the session's guard decides first.
pub(in crate::macos) const LOCKDOWN_ANCHOR: &str = "com.apple/251.mastervpn.lockdown";
const RULES_FILE: &str = "lockdown.rules";
const TOKEN_FILE: &str = "lockdown-pf-token";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::macos) struct StandingPolicy {
    /// Networks reachable outside the tunnel; empty when the user blocks
    /// local networks.
    pub local: Vec<IpNet>,
    /// This computer's DNS servers, for the service's own server-name
    /// lookups (`macos::lockdown::lookup`).
    pub resolvers: Vec<IpAddr>,
    /// A session's guard is armed, or a pause runs: let everything through.
    pub open: bool,
}

/// The complete anchor text. Pure, so it is tested without a Mac.
pub(in crate::macos) fn render(policy: &StandingPolicy) -> String {
    let mut rules = String::new();
    if policy.open {
        let _ = writeln!(rules, "pass out quick all no state");
    }
    write_basic_rules(&mut rules);
    // Only root's sockets: the service asks these servers itself.
    for resolver in &policy.resolvers {
        let _ = writeln!(
            rules,
            "pass out quick proto udp to {resolver} port 53 user 0"
        );
    }
    write_bonjour_rules(&mut rules, &policy.local);
    for network in &policy.local {
        let _ = writeln!(
            rules,
            "pass out quick {} to {network} no state",
            family(network)
        );
    }
    let _ = writeln!(rules, "block drop out quick all");
    rules
}

/// The standing guard, kept by the lockdown state.
pub(in crate::macos) struct StandingGuard {
    directory: PathBuf,
    /// What the last install put in place, and what pf reported for it.
    installed: Option<(StandingPolicy, String)>,
    /// This process took a pf reference of its own. A token file from an
    /// earlier run may be from before a reboot and name nothing.
    holds_reference: bool,
}

impl StandingGuard {
    pub(in crate::macos) fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            installed: None,
            holds_reference: false,
        }
    }

    /// Puts `policy` in place in one load, unless pf already enforces exactly
    /// what the last install loaded for the same policy. Returns whether it
    /// loaded the anchor.
    pub(in crate::macos) async fn install(&mut self, policy: &StandingPolicy) -> io::Result<bool> {
        let shown = run(PFCTL, &["-a", LOCKDOWN_ANCHOR, "-sr"]).await?;
        let enabled = pf_enabled().await?;
        if !anchor_evaluated().await? {
            self.installed = None;
            return Err(io::Error::other(
                "pf's main ruleset does not evaluate the com.apple anchors",
            ));
        }
        if enabled
            && shown.success
            && self.installed.as_ref().is_some_and(|(installed, listing)| {
                installed == policy && normalise(&shown.stdout) == *listing
            })
        {
            return Ok(false);
        }
        self.installed = None;
        let token_path = self.directory.join(TOKEN_FILE);
        // A token from before a reboot is stale: take a new one whenever pf
        // is off, when we hold none, and once per run, giving back whatever
        // an earlier run left first.
        if !enabled || !self.holds_reference || !token_path.exists() {
            // The new reference first, so pf never turns off in between.
            let earlier = std::fs::read_to_string(&token_path).ok();
            take_pf_reference(&token_path).await?;
            if let Some(earlier) = earlier.map(|token| token.trim().to_owned())
                && !earlier.is_empty()
                && earlier.bytes().all(|byte| byte.is_ascii_digit())
                && std::fs::read_to_string(&token_path)
                    .ok()
                    .as_deref()
                    .map(str::trim)
                    != Some(earlier.as_str())
            {
                let _ = run(PFCTL, &["-X", &earlier]).await;
            }
            self.holds_reference = true;
        }
        let path = self.directory.join(RULES_FILE);
        write_private(&path, &render(policy))?;
        let file = path.to_string_lossy().into_owned();
        let loaded = run(PFCTL, &["-a", LOCKDOWN_ANCHOR, "-f", &file]).await?;
        if !loaded.success {
            return Err(commands::failed("pfctl -f", &loaded));
        }
        let shown = run(PFCTL, &["-a", LOCKDOWN_ANCHOR, "-sr"]).await?;
        if !shown.success || shown.stdout.trim().is_empty() {
            return Err(io::Error::other("pf did not report the rules it loaded"));
        }
        self.installed = Some((policy.clone(), normalise(&shown.stdout)));
        Ok(true)
    }

    /// Takes the standing guard away and gives back its pf reference.
    pub(in crate::macos) async fn remove(&mut self) -> io::Result<()> {
        self.installed = None;
        self.holds_reference = false;
        remove_standing(&self.directory).await
    }
}

/// Flushes the lockdown anchor and returns its pf reference. Also for the
/// uninstaller and administrators with no daemon running.
pub(in crate::macos) async fn remove_standing(directory: &Path) -> io::Result<()> {
    let flushed = run(PFCTL, &["-a", LOCKDOWN_ANCHOR, "-F", "all"]).await?;
    if !flushed.success {
        return Err(commands::failed("pfctl -F", &flushed));
    }
    return_pf_reference(&directory.join(TOKEN_FILE)).await;
    let _ = std::fs::remove_file(directory.join(RULES_FILE));
    Ok(())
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
    fn the_session_anchor_is_evaluated_first() {
        assert!(super::super::ANCHOR < LOCKDOWN_ANCHOR);
        assert!(LOCKDOWN_ANCHOR.starts_with("com.apple/"));
    }

    #[test]
    fn it_ends_in_a_block_of_everything_and_opens_only_first() {
        let closed = render(&policy(false));
        assert_eq!(closed.lines().last(), Some("block drop out quick all"));
        assert!(!closed.contains("pass out quick all"));
        let open = render(&policy(true));
        assert_eq!(open.lines().next(), Some("pass out quick all no state"));
    }

    #[test]
    fn lookups_pass_only_for_root_to_this_computers_dns_servers() {
        let text = render(&policy(false));
        let lookups: Vec<_> = text
            .lines()
            // Not mDNS's port 5353.
            .filter(|line| line.contains(" port 53 "))
            .collect();
        assert_eq!(
            lookups,
            ["pass out quick proto udp to 192.0.2.53 port 53 user 0"]
        );
        let without = StandingPolicy {
            resolvers: Vec::new(),
            ..policy(false)
        };
        assert!(!render(&without).contains("port 53 "));
    }

    #[test]
    fn local_networks_and_bonjour_pass_only_when_allowed_and_without_state() {
        let text = render(&policy(false));
        assert!(text.contains("pass out quick inet to 192.168.1.0/24 no state"));
        assert!(text.contains("to 224.0.0.251 port 5353 no state"));
        let blocked = StandingPolicy {
            local: Vec::new(),
            ..policy(false)
        };
        let text = render(&blocked);
        assert!(!text.contains("192.168.1.0/24") && !text.contains("224.0.0.251"));
        // Every pass but the service's own lookups keeps no state.
        for line in render(&policy(true)).lines() {
            if line.starts_with("pass") && !line.ends_with("user 0") {
                assert!(line.ends_with("no state"), "{line}");
            }
        }
    }
}

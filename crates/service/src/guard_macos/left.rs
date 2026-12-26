//! What a started daemon does with the traffic guard of an earlier run,
//! without the Mac. `macos::guard` carries it out.
//!
//! Nothing here takes a rule away: a guard that pf does not list, or whose
//! record is lost, is loaded again. Only Disconnect and "restore networking"
//! flush it.
use super::{block_everything, hosts_with_state, passed_links, without_tunnels};
use std::{collections::BTreeSet, io, net::IpAddr};

/// Whether the guard is loaded, or may be: when pf does not say what the anchor
/// holds, the record decides. It is there from before a guard is loaded until
/// pf has dropped it.
pub(crate) fn may_stand(listing: &io::Result<String>, recorded: bool) -> bool {
    listing
        .as_ref()
        .map_or(recorded, |rules| !rules.trim().is_empty())
}

/// The recorded anchor without the passes on any tunnel, and the session's own
/// links. Without the record, one that blocks everything.
pub(crate) fn ordinary(recorded: io::Result<String>) -> (String, BTreeSet<String>) {
    match recorded {
        Ok(text) if !text.trim().is_empty() => without_tunnels(&text),
        unusable => {
            let reason = unusable.err().map(|error| format!(": {error}"));
            crate::log_warn!(
                "guard",
                "The last session's traffic guard is not on record{}; blocking everything until Disconnect.",
                reason.unwrap_or_default()
            );
            (block_everything(), BTreeSet::new())
        }
    }
}

/// pf and the record, as far as a guard that was left needs them.
pub(crate) trait LeftGuard {
    /// Has pf on by a reference of this run's, and its main ruleset reach the
    /// anchor.
    async fn enforce(&mut self) -> io::Result<()>;
    /// Ends a web sign-in window that was open.
    async fn end_window(&mut self) -> io::Result<()>;
    /// What pf lists for the anchor; empty without rules.
    async fn listing(&mut self) -> io::Result<String>;
    /// Replaces the anchor's rules in one step and returns what pf lists then.
    async fn load(&mut self, rules: &str) -> io::Result<String>;
    /// Ends the states on `links` and those to `hosts`.
    async fn end_states(&mut self, links: &BTreeSet<String>, hosts: &BTreeSet<IpAddr>);
    fn recorded(&self) -> io::Result<String>;
    fn record(&mut self, rules: &str) -> io::Result<()>;
}

/// Has pf enforce the guard, and takes out of it what the stopped daemon let
/// through: an open sign-in window, and the passes on the tunnel and on other
/// VPNs' links. Its utun went with it and nobody watched theirs: each number may
/// be another's.
///
/// Every step only blocks more, so each is done whatever became of the others.
/// An error means that the guard does not count as protection.
pub(crate) async fn revoke(guard: &mut impl LeftGuard) -> io::Result<()> {
    // First: with pf off nothing is blocked at all.
    let enforced = guard.enforce().await;
    let window = guard.end_window().await;
    let closed = close_links(guard).await;
    closed.and(window).and(enforced)
}

async fn close_links(guard: &mut impl LeftGuard) -> io::Result<()> {
    // The record can be ahead of pf, and pf may not say what it holds.
    let listed = guard.listing().await.unwrap_or_default();
    let recorded = guard.recorded();
    let before = recorded.as_ref().map_or("", String::as_str).to_owned();
    if holds_and_passes_no_link(&before) && holds_and_passes_no_link(&listed) {
        return Ok(());
    }
    let (rules, links) = ordinary(recorded);
    let loaded = guard.load(&rules).await?;
    if !holds_and_passes_no_link(&loaded) {
        return Err(io::Error::other("the guard differs after the change"));
    }
    let mut hosts = hosts_with_state(&before);
    hosts.extend(hosts_with_state(&listed));
    let kept = hosts_with_state(&rules);
    hosts.retain(|host| !kept.contains(host));
    guard.end_states(&links, &hosts).await;
    if let Err(error) = guard.record(&rules) {
        // The next start does the same again.
        crate::log_warn!("guard", "The guard is loaded but not recorded: {error}");
    }
    Ok(())
}

fn holds_and_passes_no_link(rules: &str) -> bool {
    !rules.trim().is_empty() && passed_links(rules).is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCK: &str = "pass out quick inet proto udp to 192.0.2.2 port 51820\n\
         block drop out quick all\n";
    const WITH_TUNNEL: &str = "pass out quick inet proto udp to 192.0.2.2 port 51820\n\
         pass out quick inet proto udp to 203.0.113.53 port 53 user 0\n\
         pass out quick on utun4 all keep state (if-bound)\n\
         block drop out quick all\n";
    const WITHOUT_TUNNEL: &str = "pass out quick inet proto udp to 192.0.2.2 port 51820\n\
         pass out quick inet proto udp to 203.0.113.53 port 53 user 0\n\
         block drop out quick all\n";

    /// pf as a daemon that starts finds it, and what fails.
    struct Pf {
        anchor: String,
        record: Option<String>,
        failing: Vec<&'static str>,
        steps: Vec<&'static str>,
        links_ended: BTreeSet<String>,
    }

    impl Pf {
        fn new(anchor: &str, record: Option<&str>, failing: &[&'static str]) -> Self {
            Self {
                anchor: anchor.to_owned(),
                record: record.map(str::to_owned),
                failing: failing.to_vec(),
                steps: Vec::new(),
                links_ended: BTreeSet::new(),
            }
        }

        fn step(&mut self, name: &'static str) -> io::Result<()> {
            self.steps.push(name);
            if self.failing.contains(&name) {
                Err(io::Error::other(name))
            } else {
                Ok(())
            }
        }
    }

    impl LeftGuard for Pf {
        async fn enforce(&mut self) -> io::Result<()> {
            self.step("enforce")
        }

        async fn end_window(&mut self) -> io::Result<()> {
            self.step("window")
        }

        async fn listing(&mut self) -> io::Result<String> {
            self.step("list").map(|()| self.anchor.clone())
        }

        async fn load(&mut self, rules: &str) -> io::Result<String> {
            self.step("load")?;
            self.anchor = rules.to_owned();
            Ok(self.anchor.clone())
        }

        async fn end_states(&mut self, links: &BTreeSet<String>, _hosts: &BTreeSet<IpAddr>) {
            self.links_ended.clone_from(links);
        }

        fn recorded(&self) -> io::Result<String> {
            self.record
                .clone()
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        }

        fn record(&mut self, rules: &str) -> io::Result<()> {
            self.step("record")?;
            self.record = Some(rules.to_owned());
            Ok(())
        }
    }

    #[test]
    fn the_record_decides_only_when_pf_does_not_say() {
        let silent = || Err(io::Error::other("no listing"));
        for recorded in [true, false] {
            assert!(may_stand(&Ok(BLOCK.into()), recorded));
            assert!(!may_stand(&Ok("\n".into()), recorded));
            assert_eq!(may_stand(&silent(), recorded), recorded);
        }
    }

    #[tokio::test]
    async fn a_guard_that_pf_does_not_list_is_loaded_from_its_record() {
        // Whether pf still holds it, or lost it with a reboot.
        for anchor in [WITH_TUNNEL, ""] {
            for (record, loaded) in [(WITH_TUNNEL, WITHOUT_TUNNEL), (BLOCK, BLOCK)] {
                let mut pf = Pf::new(anchor, Some(record), &["list"]);
                revoke(&mut pf).await.unwrap();
                assert_eq!(pf.anchor, loaded);
                assert_eq!(pf.record.as_deref(), Some(loaded));
            }
        }
    }

    #[tokio::test]
    async fn an_anchor_that_pf_lists_as_empty_is_loaded_again() {
        let mut pf = Pf::new("", Some(BLOCK), &[]);
        revoke(&mut pf).await.unwrap();
        assert_eq!(pf.anchor, BLOCK);
    }

    #[tokio::test]
    async fn a_guard_without_its_record_blocks_everything() {
        for record in [None, Some(" \n")] {
            let mut pf = Pf::new(WITH_TUNNEL, record, &[]);
            revoke(&mut pf).await.unwrap();
            assert_eq!(pf.anchor, block_everything());
        }
    }

    #[tokio::test]
    async fn the_tunnels_passes_go_and_a_guard_without_them_is_only_enforced() {
        let mut pf = Pf::new(WITH_TUNNEL, Some(WITH_TUNNEL), &[]);
        revoke(&mut pf).await.unwrap();
        assert_eq!(pf.anchor, WITHOUT_TUNNEL);
        assert_eq!(pf.links_ended, BTreeSet::from(["utun4".to_owned()]));

        pf.steps.clear();
        revoke(&mut pf).await.unwrap();
        assert_eq!(pf.steps, ["enforce", "window", "list"]);
    }

    #[tokio::test]
    async fn a_guard_that_pf_does_not_enforce_is_an_error_and_still_closed() {
        for failing in ["enforce", "window"] {
            let mut pf = Pf::new(WITH_TUNNEL, Some(WITH_TUNNEL), &[failing]);
            assert_eq!(revoke(&mut pf).await.unwrap_err().to_string(), failing);
            assert_eq!(pf.steps, ["enforce", "window", "list", "load", "record"]);
            assert_eq!(pf.anchor, WITHOUT_TUNNEL);
        }
    }

    #[tokio::test]
    async fn a_failed_load_is_an_error_and_a_failed_record_is_not() {
        let mut pf = Pf::new(WITH_TUNNEL, Some(WITH_TUNNEL), &["load"]);
        assert_eq!(revoke(&mut pf).await.unwrap_err().to_string(), "load");
        assert_eq!(pf.record.as_deref(), Some(WITH_TUNNEL));

        let mut pf = Pf::new(WITH_TUNNEL, Some(WITH_TUNNEL), &["record"]);
        revoke(&mut pf).await.unwrap();
        assert_eq!(pf.anchor, WITHOUT_TUNNEL);
    }
}

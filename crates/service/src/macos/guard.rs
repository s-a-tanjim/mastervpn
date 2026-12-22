//! The traffic guard: a pf anchor that blocks outbound traffic that is not the
//! tunnel's. UNVERIFIED on a real Mac: see the module root.
//!
//! Like the Linux nftables table and the Windows WFP sublayer it is armed
//! **before** the tunnel exists, survives a controller crash, and is removed
//! only by an explicit disconnect or "restore networking". pf has no owner
//! concept: the anchor name is ours and we touch nothing else. We turn pf on
//! with a reference-counted token (`pfctl -E`) and give the token back when the
//! guard is released, so a Mac that had pf off gets it off again.
//!
//! The anchor sits under `com.apple/`, which the system's default ruleset
//! already evaluates, so `/etc/pf.conf` is never edited.
//!
//! Lockdown ("Block traffic without VPN") is a second anchor after this one
//! ([`standing`]).
use super::{
    commands::{self, PFCTL, run},
    store::write_private,
};
pub(super) use crate::guard_macos::{Names, Policy, Scope, Tunnel};
use crate::guard_macos::{
    evaluates_anchor, family, hosts_with_state, normalise, render, without_tunnel,
    write_basic_rules, write_bonjour_rules,
};
use crate::names::{
    darwin::{DIRECT_TABLE, DNS_TABLE, TUNNEL_TABLE, parse_table, table_file},
    state::{DomainState, GuardSets, guard_sets},
};
use crate::other_vpns::OtherVpn;
use std::{
    collections::BTreeSet,
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

pub(super) mod standing;

/// Evaluated by the stock `anchor "com.apple/*"` rule in `/etc/pf.conf`.
pub(super) const ANCHOR: &str = "com.apple/250.mastervpn";
const RULES_FILE: &str = "guard.rules";
const TOKEN_FILE: &str = "pf-token";

#[derive(Debug)]
pub(super) enum GuardError {
    /// A guard from an earlier session is still loaded.
    Retained,
    Platform(io::Error),
}

impl From<io::Error> for GuardError {
    fn from(error: io::Error) -> Self {
        Self::Platform(error)
    }
}

/// pf is armed for us when the anchor holds rules.
pub(super) async fn retained() -> io::Result<bool> {
    let shown = run(PFCTL, &["-a", ANCHOR, "-sr"]).await?;
    Ok(shown.success && !shown.stdout.trim().is_empty())
}

/// The main ruleset still evaluates `com.apple/*`, and no earlier rule decides
/// with `quick`. Someone loading a `pf.conf` without that line would turn the
/// guard off while its own rules still list correctly.
pub(super) async fn anchor_evaluated() -> io::Result<bool> {
    let shown = run(PFCTL, &["-sr"]).await?;
    Ok(shown.success && evaluates_anchor(&shown.stdout))
}

async fn pf_enabled() -> io::Result<bool> {
    let info = run(PFCTL, &["-s", "info"]).await?;
    Ok(info
        .stdout
        .lines()
        .any(|line| line.trim_start().starts_with("Status:") && line.contains("Enabled")))
}

pub(super) struct Guard {
    directory: PathBuf,
    policy: Policy,
    /// The links permitted.
    tunnels: Vec<Tunnel>,
    /// Every link this session was permitted, for the states left on them.
    used: BTreeSet<String>,
    /// What pf reported for the anchor right after we loaded it. pf expands
    /// and normalises rules, so the listing is compared with itself, never with
    /// the text we wrote.
    loaded: String,
    /// The session's learned addresses, which the tables must hold.
    domains: Option<Arc<DomainState>>,
}

impl Guard {
    pub(super) async fn arm(policy: &Policy, directory: &Path) -> Result<Self, GuardError> {
        if retained().await? {
            return Err(GuardError::Retained);
        }
        let mut guard = Self {
            directory: directory.to_path_buf(),
            policy: policy.clone(),
            tunnels: Vec::new(),
            used: BTreeSet::new(),
            loaded: String::new(),
            domains: None,
        };
        if !anchor_evaluated().await? {
            return Err(GuardError::Platform(io::Error::other(
                "pf's main ruleset does not evaluate the com.apple anchors",
            )));
        }
        take_pf_reference(&guard.directory.join(TOKEN_FILE)).await?;
        if let Err(error) = guard.load().await {
            let _ = guard.release().await;
            return Err(error.into());
        }
        Ok(guard)
    }

    async fn load(&mut self) -> io::Result<()> {
        let path = self.directory.join(RULES_FILE);
        write_private(&path, &render(&self.policy, &self.tunnels))?;
        let path = path.to_string_lossy().into_owned();
        let loaded = run(PFCTL, &["-a", ANCHOR, "-f", &path]).await?;
        if !loaded.success {
            return Err(commands::failed("pfctl -f", &loaded));
        }
        let shown = run(PFCTL, &["-a", ANCHOR, "-sr"]).await?;
        if !shown.success || shown.stdout.trim().is_empty() {
            return Err(io::Error::other("pf did not report the rules it loaded"));
        }
        self.loaded = normalise(&shown.stdout);
        self.reassert().await
    }

    /// Ties the tables to the session's learned addresses and fills them.
    pub(super) async fn attach_domains(&mut self, state: Arc<DomainState>) -> io::Result<()> {
        if self.policy.names.is_none() {
            return Err(io::Error::other("the guard has no name-rule tables"));
        }
        self.domains = Some(state);
        self.reassert().await
    }

    /// Replaces each table's contents with the learned sets, holding the
    /// settled lock so no answer changes them meanwhile.
    async fn reassert(&self) -> io::Result<()> {
        let Some(state) = &self.domains else {
            return Ok(());
        };
        let learned = state.lock().await;
        let sets = guard_sets(&learned, state);
        for (table, addresses) in tables(&sets) {
            let path = self.directory.join(format!("table-{table}"));
            write_private(&path, &table_file(addresses))?;
            let file = path.to_string_lossy().into_owned();
            let replaced = run(
                PFCTL,
                &["-a", ANCHOR, "-t", table, "-T", "replace", "-f", &file],
            )
            .await;
            let _ = std::fs::remove_file(&path);
            let replaced = replaced?;
            if !replaced.success {
                return Err(commands::failed("pfctl -T replace", &replaced));
            }
        }
        Ok(())
    }

    /// Each table holds exactly the learned sets.
    async fn tables_match(&self, state: &DomainState) -> bool {
        state
            .read_consistent(|learned| {
                let sets = guard_sets(&learned, state);
                async move {
                    for (table, addresses) in tables(&sets) {
                        let shown = run(PFCTL, &["-a", ANCHOR, "-t", table, "-T", "show"]).await?;
                        let wanted: BTreeSet<IpAddr> = addresses.iter().copied().collect();
                        if !shown.success || parse_table(&shown.stdout) != Some(wanted) {
                            return Ok(false);
                        }
                    }
                    Ok::<_, io::Error>(true)
                }
            })
            .await
            .unwrap_or(false)
    }

    /// Passes everything out of `tunnels`, but only DNS to the `dns_only`
    /// resolvers, and drops packets for their addresses on any other link.
    pub(super) async fn permit(
        &mut self,
        tunnels: Vec<Tunnel>,
        dns_only: Vec<IpAddr>,
    ) -> io::Result<()> {
        if tunnels.is_empty()
            || !tunnels
                .iter()
                .all(|tunnel| commands::is_link(&tunnel.interface) && !tunnel.addresses.is_empty())
        {
            return Err(io::Error::other("not a tunnel with an address"));
        }
        self.used
            .extend(tunnels.iter().map(|tunnel| tunnel.interface.clone()));
        self.tunnels = tunnels;
        self.policy.dns_only = dns_only;
        self.load().await
    }

    /// Blocks other VPNs' tunnels that were not there at connect.
    pub(super) async fn block_new(&mut self, tunnels: Vec<OtherVpn>) -> io::Result<()> {
        let known = self.policy.others.len();
        for tunnel in tunnels {
            if !self
                .policy
                .others
                .iter()
                .any(|vpn| vpn.interface == tunnel.interface)
            {
                self.policy.others.push(OtherVpn {
                    reachable: None,
                    ..tunnel
                });
            }
        }
        if self.policy.others.len() == known {
            return Ok(());
        }
        self.load().await
    }

    /// Before a link is closed: pf matches it by name, and the next program
    /// that asks for a tunnel may be given the same one. After a failure the
    /// link is still permitted, and the next call tries again.
    pub(super) async fn revoke_tunnel(&mut self) -> io::Result<()> {
        if self.tunnels.is_empty() {
            return Ok(());
        }
        let tunnels = std::mem::take(&mut self.tunnels);
        let revoked = self.load().await;
        if revoked.is_err() {
            self.tunnels = tunnels;
        }
        revoked
    }

    /// The anchor still lists exactly what pf reported when we loaded it, pf
    /// is enforcing it, and the main ruleset still reaches it.
    pub(super) async fn verify(&self) -> bool {
        let Ok(shown) = run(PFCTL, &["-a", ANCHOR, "-sr"]).await else {
            return false;
        };
        shown.success
            && !self.loaded.is_empty()
            && normalise(&shown.stdout) == self.loaded
            && pf_enabled().await.unwrap_or(false)
            && anchor_evaluated().await.unwrap_or(false)
            && match &self.domains {
                Some(state) => self.tables_match(state).await,
                None => true,
            }
    }

    pub(super) async fn release(self) -> io::Result<()> {
        remove_owned(&self.directory).await?;
        end_link_states(&self.used).await;
        Ok(())
    }
}

/// Takes the tunnel's passes out of a guard that a stopped daemon left. Its
/// utun went with it, and the number is free for another VPN.
pub(super) async fn revoke_left_tunnel(directory: &Path) -> io::Result<()> {
    let path = directory.join(RULES_FILE);
    let (rules, links) = without_tunnel(&std::fs::read_to_string(&path)?);
    if links.is_empty() {
        return Ok(());
    }
    write_private(&path, &rules)?;
    let loaded = run(PFCTL, &["-a", ANCHOR, "-f", &path.to_string_lossy()]).await?;
    if !loaded.success {
        return Err(commands::failed("pfctl -f", &loaded));
    }
    end_link_states(&links).await;
    Ok(())
}

/// Ends the states bound to the session's own links. `pfctl -F states` does
/// not look at an anchor: only the interface keeps it to these.
async fn end_link_states(links: &BTreeSet<String>) {
    for link in links {
        log_left_states(run(PFCTL, &["-i", link, "-F", "states"]).await);
    }
}

/// Ends the states to the servers that `rules` let out, whichever rule made
/// them: pf on a Mac ends states by address only.
async fn end_host_states(rules: &str) {
    for host in hosts_with_state(rules) {
        let anywhere = if host.is_ipv4() { "0.0.0.0/0" } else { "::/0" };
        log_left_states(run(PFCTL, &["-k", anywhere, "-k", &host.to_string()]).await);
    }
}

/// The rules are gone either way; a state that stays ends by its timeout.
fn log_left_states(ended: io::Result<commands::Output>) {
    let error = match ended {
        Ok(output) if output.success => return,
        Ok(output) => commands::failed("pfctl", &output),
        Err(error) => error,
    };
    crate::log_warn!(
        "firewall",
        "Connections of the last session could not be ended in pf: {error}"
    );
}

fn tables(sets: &GuardSets) -> [(&'static str, &[IpAddr]); 3] {
    [
        (TUNNEL_TABLE, &sets.tunnel),
        (DIRECT_TABLE, &sets.direct),
        (DNS_TABLE, &sets.resolvers),
    ]
}

/// Takes a pf reference (`pfctl -E`) and keeps its token at `token_path`
/// for [`return_pf_reference`].
async fn take_pf_reference(token_path: &Path) -> io::Result<()> {
    let enabled = run(PFCTL, &["-E"]).await?;
    // The token is printed on stderr as "Token : <number>".
    let text = format!("{}\n{}", enabled.stderr, enabled.stdout);
    let token = text
        .lines()
        .find_map(|line| line.split_once("Token").map(|(_, rest)| rest))
        .map(|rest| rest.trim_start_matches([' ', ':']).trim().to_owned())
        .filter(|token| !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()));
    match token {
        Some(token) => write_private(token_path, &token),
        // Already enabled by someone else: nothing of ours to give back.
        None if enabled.success => Ok(()),
        None => Err(commands::failed("pfctl -E", &enabled)),
    }
}

/// Gives back the pf reference whose token is at `token_path`, if any: pf
/// turns off when nobody else holds one.
async fn return_pf_reference(token_path: &Path) {
    if let Ok(token) = std::fs::read_to_string(token_path) {
        let token = token.trim();
        if !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()) {
            let _ = run(PFCTL, &["-X", token]).await;
        }
        let _ = std::fs::remove_file(token_path);
    }
}

/// Flush the session anchor and return its pf reference. Touches nothing
/// else, lockdown's anchor included.
pub(super) async fn remove_owned(directory: &Path) -> io::Result<()> {
    let flushed = run(PFCTL, &["-a", ANCHOR, "-F", "all"]).await?;
    if !flushed.success {
        return Err(commands::failed("pfctl -F", &flushed));
    }
    let rules = directory.join(RULES_FILE);
    if let Ok(rules) = std::fs::read_to_string(&rules) {
        end_host_states(&rules).await;
    }
    return_pf_reference(&directory.join(TOKEN_FILE)).await;
    let _ = std::fs::remove_file(rules);
    for table in [TUNNEL_TABLE, DIRECT_TABLE, DNS_TABLE] {
        let _ = std::fs::remove_file(directory.join(format!("table-{table}")));
    }
    Ok(())
}

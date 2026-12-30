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
    commands::{self, PFCTL, feed, run},
    net,
    store::{remove_file, write_private},
};
use crate::guard_macos::{
    Anchor, SIGN_IN_TABLE, evaluates_anchor, family, holds_rules, hosts_with_state,
    left::{self, LeftGuard},
    normalise, passed_links, render,
    sign_in::Passes,
    write_basic_rules, write_bonjour_rules,
};
pub(super) use crate::guard_macos::{Names, Policy, Scope, Tunnel};
use crate::names::{
    darwin::{DIRECT_TABLE, DNS_TABLE, TUNNEL_TABLE, parse_table, table_file},
    state::{DomainState, GuardSets, guard_sets},
};
use crate::other_vpns::OtherVpn;
use mastervpn_core::connection::model::FailureCode;
use std::{
    collections::BTreeSet,
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

pub(super) mod standing;

/// Evaluated by the stock `anchor "com.apple/*"` rule in `/etc/pf.conf`.
pub(super) const ANCHOR: &str = "com.apple/250.mastervpn";
/// The session's ordinary anchor, also while a web sign-in's is loaded. pf
/// never reads it: it tells the next daemon what a killed one had loaded. It
/// may let through more than pf does, never less ([`Change`]).
const RULES_FILE: &str = "guard.rules";
/// The anchor of a sign-in window. It is there from before the window opens
/// until nothing of it is left, its DNS entry included.
const SIGN_IN_FILE: &str = "sign-in.rules";
const TOKEN_FILE: &str = "pf-token";

/// The reference on record was taken by this run for a guard it found. One of
/// an earlier run may be from before a reboot and name nothing.
static HAS_REFERENCE: AtomicBool = AtomicBool::new(false);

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

/// The guard as armed; without a guard object (a restarted daemon), that its
/// rules remain and pf enforces them.
pub(super) async fn intact(guard: Option<&Guard>) -> bool {
    match guard {
        Some(guard) => guard.verify().await,
        None => retained().await.unwrap_or(false) && enforced().await.is_ok(),
    }
}

/// Has the guard protect `addresses` on `interface`, before it has them.
pub(super) async fn protect_link(
    guard: Option<&mut Guard>,
    interface: &str,
    addresses: impl IntoIterator<Item = IpAddr>,
) -> Result<(), FailureCode> {
    let link = Tunnel {
        interface: interface.to_owned(),
        addresses: addresses.into_iter().collect(),
    };
    protect_links(guard, vec![link]).await
}

pub(super) async fn protect_links(
    guard: Option<&mut Guard>,
    links: Vec<Tunnel>,
) -> Result<(), FailureCode> {
    let guard = guard.ok_or(FailureCode::ProtectionLost)?;
    guard.protect(links).await.map_err(|error| {
        crate::log_error!("guard", "Protecting the tunnel's addresses failed: {error}");
        FailureCode::ProtectionLost
    })
}

/// What pf lists for our anchor; empty without rules. An error when pf does
/// not say.
async fn listing() -> io::Result<String> {
    let shown = run(PFCTL, &["-a", ANCHOR, "-sr"]).await?;
    match holds_rules(shown.success, &shown.stdout, &shown.stderr) {
        Some(_) => Ok(shown.stdout),
        None => Err(commands::failed("pfctl -sr", &shown)),
    }
}

/// pf is armed for us when the anchor holds rules.
pub(super) async fn retained() -> io::Result<bool> {
    Ok(!listing().await?.trim().is_empty())
}

/// Whether an earlier run's guard is loaded, or may be ([`left::may_stand`]).
pub(super) async fn left(directory: &Path) -> bool {
    let listing = listing().await;
    if let Err(error) = &listing {
        crate::log_warn!("guard", "pf did not list the traffic guard: {error}");
    }
    let recorded = directory.join(RULES_FILE).try_exists().unwrap_or(true);
    left::may_stand(&listing, recorded)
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

/// pf is on, and its main ruleset reaches the anchor: without either, rules
/// that are listed block nothing.
async fn enforced() -> io::Result<()> {
    if !pf_enabled().await? {
        return Err(io::Error::other("pf is off"));
    }
    if !anchor_evaluated().await? {
        return Err(io::Error::other(
            "pf's main ruleset does not evaluate the com.apple anchors",
        ));
    }
    Ok(())
}

pub(super) struct Guard {
    directory: PathBuf,
    policy: Policy,
    /// The only user who reaches the policy's TCP servers, if not everyone.
    user: Option<&'static str>,
    /// The session's own links, whose addresses are guarded.
    tunnels: Vec<Tunnel>,
    /// Whether anything leaves through them.
    permitted: bool,
    /// Every link this session was permitted, for the states left on them.
    used: BTreeSet<String>,
    /// What pf reported for the anchor right after we loaded it. pf expands
    /// and normalises rules, so the listing is compared with itself, never with
    /// the text we wrote.
    loaded: String,
    /// The session's learned addresses, which the tables must hold.
    domains: Option<Arc<DomainState>>,
    /// What an open sign-in window lets through.
    sign_in: Option<Arc<Passes>>,
}

/// What a load does to what the guard lets through, which decides whether it
/// waits for the record: the record never lags behind an opening, and a disk
/// that is full never keeps the guard open.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Opens,
    Closes,
}

impl Guard {
    pub(super) async fn arm(policy: &Policy, directory: &Path) -> Result<Self, GuardError> {
        Self::arm_with(policy, None, directory).await
    }

    /// [`Self::arm`] for an engine whose unprivileged helper runs as `user`
    /// and alone connects to the policy's TCP servers, and to nothing else
    /// outside loopback.
    pub(super) async fn arm_for_user(
        policy: &Policy,
        user: &'static str,
        directory: &Path,
    ) -> Result<Self, GuardError> {
        Self::arm_with(policy, Some(user), directory).await
    }

    async fn arm_with(
        policy: &Policy,
        user: Option<&'static str>,
        directory: &Path,
    ) -> Result<Self, GuardError> {
        if retained().await? {
            return Err(GuardError::Retained);
        }
        let mut guard = Self {
            directory: directory.to_path_buf(),
            policy: policy.clone(),
            user,
            tunnels: Vec::new(),
            permitted: false,
            used: BTreeSet::new(),
            loaded: String::new(),
            domains: None,
            sign_in: None,
        };
        if !anchor_evaluated().await? {
            return Err(GuardError::Platform(io::Error::other(
                "pf's main ruleset does not evaluate the com.apple anchors",
            )));
        }
        if let Some(token) = take_pf_reference().await?
            && let Err(error) = write_private(&guard.directory.join(TOKEN_FILE), &token)
        {
            return_pf_reference(&token).await;
            return Err(error.into());
        }
        if let Err(error) = guard.load(Change::Opens).await {
            let _ = guard.release().await;
            return Err(error.into());
        }
        Ok(guard)
    }

    /// The session's anchor without a sign-in window.
    fn ordinary(&self) -> Anchor<'_> {
        Anchor {
            policy: &self.policy,
            user: self.user,
            tunnels: &self.tunnels,
            permitted: self.permitted,
            sign_in: false,
        }
    }

    /// The anchor as it is to be now.
    fn current(&self) -> Anchor<'_> {
        Anchor {
            sign_in: self.sign_in.is_some(),
            ..self.ordinary()
        }
    }

    async fn load(&mut self, change: Change) -> io::Result<()> {
        if change == Change::Opens {
            self.record()?;
        }
        self.loaded = normalise(&load_rules(ANCHOR, &render(self.current())).await?);
        self.reassert().await?;
        if change == Change::Closes
            && let Err(error) = self.record()
        {
            // The next daemon takes the passes of the older record out.
            crate::log_warn!("guard", "The guard is loaded but not recorded: {error}");
        }
        Ok(())
    }

    /// Records the anchor for a daemon that finds it.
    fn record(&self) -> io::Result<()> {
        write_private(&self.directory.join(RULES_FILE), &render(self.ordinary()))?;
        if self.sign_in.is_some() {
            let window = self.directory.join(SIGN_IN_FILE);
            write_private(&window, &render(self.current()))?;
        }
        Ok(())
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
            if self.sign_in.is_some() {
                self.replace_table(DNS_TABLE, &self.lookup_servers(&[]))
                    .await?;
            }
            return Ok(());
        };
        let learned = state.lock().await;
        let mut sets = guard_sets(&learned, state);
        sets.resolvers = self.lookup_servers(&sets.resolvers);
        for (table, addresses) in tables(&sets) {
            self.replace_table(table, addresses).await?;
        }
        Ok(())
    }

    async fn replace_table(&self, table: &str, addresses: &[IpAddr]) -> io::Result<()> {
        let replaced = feed(
            PFCTL,
            &["-a", ANCHOR, "-t", table, "-T", "replace", "-f", "-"],
            &table_file(addresses),
        )
        .await?;
        if replaced.success {
            Ok(())
        } else {
            Err(commands::failed("pfctl -T replace", &replaced))
        }
    }

    /// The DNS servers root may ask outside the tunnel: the session's, and
    /// those of an open sign-in window.
    fn lookup_servers(&self, session: &[IpAddr]) -> Vec<IpAddr> {
        let window = self.sign_in.iter().flat_map(|passes| passes.servers());
        let servers: BTreeSet<IpAddr> = session.iter().chain(window).copied().collect();
        servers.into_iter().collect()
    }

    /// Loads the anchor of a sign-in window, which admits no address yet.
    /// After a failure [`Self::close_sign_in`] ends what there is of it.
    pub(super) async fn open_sign_in(&mut self, passes: Arc<Passes>) -> io::Result<()> {
        // pf keeps a table's entries when no rule names it any more.
        self.replace_table(SIGN_IN_TABLE, &[]).await?;
        self.sign_in = Some(passes);
        self.load(Change::Opens).await
    }

    /// Loads the ordinary anchor again. After a failure the next call tries
    /// again.
    pub(super) async fn close_sign_in(&mut self) -> io::Result<()> {
        let Some(passes) = self.sign_in.take() else {
            return Ok(());
        };
        let closed = match self.load(Change::Closes).await {
            // Without names no rule and no check looks at this table.
            Ok(()) if self.domains.is_none() => self.replace_table(DNS_TABLE, &[]).await,
            loaded => loaded,
        };
        if closed.is_err() {
            self.sign_in = Some(passes);
        }
        closed
    }

    /// The window is closed and its DNS entry gone.
    pub(super) fn forget_sign_in(&self) -> io::Result<()> {
        forget_window(&self.directory)
    }

    /// The tables of an open sign-in window hold nothing it did not admit.
    async fn window_matches(&self) -> bool {
        let Some(passes) = &self.sign_in else {
            return true;
        };
        let lookups = match &self.domains {
            // Compared with the session's own.
            Some(_) => true,
            None => shown(DNS_TABLE).await == Some(passes.servers().iter().copied().collect()),
        };
        lookups
            && shown(SIGN_IN_TABLE)
                .await
                .is_some_and(|addresses| passes.cover(&addresses))
    }

    /// Each table holds exactly the learned sets.
    async fn tables_match(&self, state: &DomainState) -> bool {
        state
            .read_consistent(|learned| {
                let mut sets = guard_sets(&learned, state);
                sets.resolvers = self.lookup_servers(&sets.resolvers);
                async move {
                    for (table, addresses) in tables(&sets) {
                        let wanted: BTreeSet<IpAddr> = addresses.iter().copied().collect();
                        if shown(table).await != Some(wanted) {
                            return Ok(false);
                        }
                    }
                    Ok::<_, io::Error>(true)
                }
            })
            .await
            .unwrap_or(false)
    }

    /// Before `tunnels` have their addresses: packets for those are dropped on
    /// any other link, and what begins at the other end of a tunnel comes in
    /// nowhere. Replaces the links of an earlier attempt, and permits nothing
    /// yet.
    pub(super) async fn protect(&mut self, tunnels: Vec<Tunnel>) -> io::Result<()> {
        if tunnels.is_empty()
            || !tunnels
                .iter()
                .all(|tunnel| commands::is_link(&tunnel.interface) && !tunnel.addresses.is_empty())
        {
            return Err(io::Error::other("not a tunnel with an address"));
        }
        if self.permitted {
            return Err(io::Error::other("another tunnel is still permitted"));
        }
        self.tunnels = tunnels;
        self.load(Change::Closes).await
    }

    /// Passes everything out of the links that [`Self::protect`] was called
    /// for, but only DNS to the `dns_only` resolvers.
    pub(super) async fn permit(&mut self, dns_only: Vec<IpAddr>) -> io::Result<()> {
        if self.tunnels.is_empty() {
            return Err(io::Error::other("no tunnel is protected"));
        }
        if self.policy.incoming {
            // The server chose the addresses. With one of another interface it
            // would reach what listens on that alone.
            let interfaces = net::all_interfaces().await?;
            let others = net::addresses_beside(&interfaces, &self.tunnels);
            let mut own = self.tunnels.iter().flat_map(|tunnel| &tunnel.addresses);
            if own.any(|address| others.contains(address)) {
                return Err(io::Error::other(
                    "another interface has the tunnel's address, so incoming connections cannot be allowed",
                ));
            }
        }
        self.used
            .extend(self.tunnels.iter().map(|tunnel| tunnel.interface.clone()));
        self.permitted = true;
        self.policy.dns_only = dns_only;
        self.load(Change::Opens).await
    }

    /// Blocks other VPNs' tunnels that were not there at connect. After a
    /// failure the next call tries again.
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
        let blocked = self.load(Change::Closes).await;
        if blocked.is_err() {
            self.policy.others.truncate(known);
        }
        blocked
    }

    /// Whether anything passes on another VPN's link.
    pub(super) fn permits(&self, interface: &str) -> bool {
        self.policy
            .others
            .iter()
            .any(|vpn| vpn.interface == interface && vpn.reachable.is_some())
    }

    /// Takes the passes on other VPNs' `links` out for the rest of the session
    /// and reads back that they are gone. The links stay blocked, so nothing
    /// passes on one that gets such a name. After a failure the next call tries
    /// again.
    pub(super) async fn withdraw(&mut self, links: &BTreeSet<String>) -> io::Result<()> {
        let others = self.policy.others.clone();
        let hosts = hosts_with_state(&render(self.ordinary()));
        if !self.policy.close(links) {
            return Ok(());
        }
        let closed = match self.load(Change::Closes).await {
            Ok(()) if passed_links(&self.loaded).is_disjoint(links) && self.verify().await => {
                Ok(())
            }
            Ok(()) => Err(io::Error::other("the guard differs after the change")),
            Err(error) => Err(error),
        };
        if closed.is_err() {
            self.policy.others = others;
            return closed;
        }
        // Root's lookups of those VPNs' DNS servers kept a state on any link.
        let kept = hosts_with_state(&render(self.ordinary()));
        end_host_states(hosts.difference(&kept)).await;
        Ok(())
    }

    /// Before a link is closed: pf matches it by name, and the next program
    /// that asks for a tunnel may be given the same one. The blocks of
    /// [`Self::protect`] stay until the next link's replace them, or the
    /// release: the link still has its addresses. After a failure it is still
    /// permitted, and the next call tries again.
    pub(super) async fn revoke_tunnel(&mut self) -> io::Result<()> {
        if !self.permitted {
            return Ok(());
        }
        self.permitted = false;
        let revoked = self.load(Change::Closes).await;
        self.permitted = revoked.is_err();
        revoked
    }

    /// Takes the passes on every link out in one load: the session's own and
    /// other VPNs', for good. After a failure the next call tries again: pf
    /// listed them last.
    async fn close_links(&mut self) -> io::Result<()> {
        if passed_links(&self.loaded).is_empty() {
            return Ok(());
        }
        let hosts = hosts_with_state(&render(self.ordinary()));
        self.permitted = false;
        for vpn in &mut self.policy.others {
            vpn.reachable = None;
        }
        self.load(Change::Closes).await?;
        if !passed_links(&self.loaded).is_empty() {
            return Err(io::Error::other("a tunnel is still passed"));
        }
        let kept = hosts_with_state(&render(self.ordinary()));
        end_link_states(&self.used).await;
        end_host_states(hosts.difference(&kept)).await;
        Ok(())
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
            && enforced().await.is_ok()
            && match &self.domains {
                Some(state) => self.tables_match(state).await,
                None => true,
            }
            && self.window_matches().await
    }

    pub(super) async fn release(self) -> io::Result<()> {
        remove_owned(&self.directory).await?;
        end_link_states(&self.used).await;
        Ok(())
    }
}

/// A table's addresses; `None` if pf does not list it, or lists anything else.
async fn shown(table: &str) -> Option<BTreeSet<IpAddr>> {
    let listed = run(PFCTL, &["-a", ANCHOR, "-t", table, "-T", "show"])
        .await
        .ok()?;
    listed
        .success
        .then(|| parse_table(&listed.stdout))
        .flatten()
}

/// Replaces the rules of `anchor` in one step, from memory, and returns what
/// pf lists for them.
async fn load_rules(anchor: &str, rules: &str) -> io::Result<String> {
    let loaded = feed(PFCTL, &["-a", anchor, "-f", "-"], rules).await?;
    if !loaded.success {
        return Err(commands::failed("pfctl -f", &loaded));
    }
    let shown = run(PFCTL, &["-a", anchor, "-sr"]).await?;
    if !shown.success || shown.stdout.trim().is_empty() {
        return Err(io::Error::other("pf did not report the rules it loaded"));
    }
    Ok(shown.stdout)
}

/// Nothing is left of a sign-in window.
pub(super) fn forget_window(directory: &Path) -> io::Result<()> {
    remove_file(&directory.join(SIGN_IN_FILE))
}

/// Loads the ordinary anchor of a session whose daemon was killed.
pub(super) async fn reload_ordinary(directory: &Path) -> io::Result<()> {
    let recorded = std::fs::read_to_string(directory.join(RULES_FILE));
    load_rules(ANCHOR, &left::ordinary(recorded).0).await?;
    Ok(())
}

/// The guard an earlier run left, or one whose own object cannot change it.
struct Left<'a>(&'a Path);

impl LeftGuard for Left<'_> {
    async fn enforce(&mut self) -> io::Result<()> {
        if !HAS_REFERENCE.load(Ordering::Relaxed) || !pf_enabled().await.unwrap_or(false) {
            renew_reference(&self.0.join(TOKEN_FILE)).await?;
            HAS_REFERENCE.store(true, Ordering::Relaxed);
        }
        enforced().await
    }

    async fn end_window(&mut self) -> io::Result<()> {
        if self.0.join(SIGN_IN_FILE).try_exists().unwrap_or(true) {
            super::sign_in::end_left(self.0).await
        } else {
            Ok(())
        }
    }

    async fn listing(&mut self) -> io::Result<String> {
        listing().await
    }

    async fn load(&mut self, rules: &str) -> io::Result<String> {
        load_rules(ANCHOR, rules).await
    }

    async fn end_states(&mut self, links: &BTreeSet<String>, hosts: &BTreeSet<IpAddr>) {
        end_link_states(links).await;
        end_host_states(hosts).await;
    }

    fn recorded(&self) -> io::Result<String> {
        std::fs::read_to_string(self.0.join(RULES_FILE))
    }

    fn record(&mut self, rules: &str) -> io::Result<()> {
        write_private(&self.0.join(RULES_FILE), rules)
    }
}

/// Closes the guard that a stopped daemon left and has pf enforce it
/// ([`left::revoke`]).
pub(super) async fn revoke_left(directory: &Path) -> io::Result<()> {
    left::revoke(&mut Left(directory)).await
}

/// Takes the passes on every link out of the guard of a session that nobody
/// watches any more. If that fails, or without a guard object (a restarted
/// daemon), out of whatever rules pf holds.
pub(super) async fn withdraw_permits(
    guard: Option<&mut Guard>,
    directory: &Path,
) -> io::Result<()> {
    let first = match guard {
        Some(guard) => match guard.close_links().await {
            Ok(()) => return Ok(()),
            Err(error) => Some(error),
        },
        None => None,
    };
    if !retained().await? {
        return Ok(());
    }
    revoke_left(directory).await.map_err(|error| match first {
        Some(first) => io::Error::other(format!("{first}; then {error}")),
        None => error,
    })
}

/// Ends the states bound to the session's own links. `pfctl -F states` does
/// not look at an anchor: only the interface keeps it to these.
async fn end_link_states(links: &BTreeSet<String>) {
    for link in links {
        log_left_states(run(PFCTL, &["-i", link, "-F", "states"]).await);
    }
}

/// Ends the states to `hosts`, whichever rule made them: pf on a Mac ends
/// states by address only.
async fn end_host_states(hosts: impl IntoIterator<Item = &IpAddr>) {
    for host in hosts {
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

/// Takes a pf reference (`pfctl -E`), which keeps pf on, and returns its token.
/// None when pf gave none, so that there is nothing to give back.
async fn take_pf_reference() -> io::Result<Option<String>> {
    let enabled = run(PFCTL, &["-E"]).await?;
    // The token is printed on stderr as "Token : <number>".
    let text = format!("{}\n{}", enabled.stderr, enabled.stdout);
    let token = text
        .lines()
        .find_map(|line| line.split_once("Token").map(|(_, rest)| rest))
        .and_then(|rest| plain_token(rest.trim_start_matches([' ', ':'])));
    if token.is_none() && !enabled.success {
        return Err(commands::failed("pfctl -E", &enabled));
    }
    Ok(token)
}

fn plain_token(text: &str) -> Option<String> {
    let token = text.trim();
    (!token.is_empty() && token.bytes().all(|byte| byte.is_ascii_digit())).then(|| token.to_owned())
}

/// The token an earlier run recorded.
fn recorded_token(path: &Path) -> Option<String> {
    plain_token(&std::fs::read_to_string(path).ok()?)
}

/// Puts a new pf reference on record in place of the one of an earlier run.
async fn renew_reference(path: &Path) -> io::Result<()> {
    // The new one first, so pf never turns off in between.
    let Some(token) = take_pf_reference().await? else {
        return Ok(());
    };
    let earlier = recorded_token(path);
    if let Err(error) = write_private(path, &token) {
        crate::log_warn!(
            "guard",
            "pf's reference is not recorded, so pf stays on after Disconnect: {error}"
        );
    }
    if let Some(earlier) = earlier
        && earlier != token
    {
        return_pf_reference(&earlier).await;
    }
    Ok(())
}

/// Gives a pf reference back: pf turns off when nobody else holds one.
async fn return_pf_reference(token: &str) {
    let _ = run(PFCTL, &["-X", token]).await;
}

/// Gives back the pf reference recorded at `path`, if any.
async fn return_recorded_reference(path: &Path) {
    if let Some(token) = recorded_token(path) {
        return_pf_reference(&token).await;
    }
    let _ = std::fs::remove_file(path);
}

/// Removes the records of a guard that pf does not hold. One of them would be
/// loaded when pf does not answer at a later start.
pub(super) fn forget_records(directory: &Path) -> io::Result<()> {
    let rules = remove_file(&directory.join(RULES_FILE));
    rules.and(forget_window(directory))
}

/// Flush the session anchor and return its pf reference. Touches nothing
/// else, lockdown's anchor included.
pub(super) async fn remove_owned(directory: &Path) -> io::Result<()> {
    let flushed = run(PFCTL, &["-a", ANCHOR, "-F", "all"]).await?;
    if !flushed.success {
        return Err(commands::failed("pfctl -F", &flushed));
    }
    if let Ok(rules) = std::fs::read_to_string(directory.join(RULES_FILE)) {
        end_host_states(&hosts_with_state(&rules)).await;
    }
    return_recorded_reference(&directory.join(TOKEN_FILE)).await;
    let _ = forget_records(directory);
    Ok(())
}

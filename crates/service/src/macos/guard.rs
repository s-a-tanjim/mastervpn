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
use super::commands::{self, PFCTL, run};
use ipnet::IpNet;
use std::{
    fmt::Write as _,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
};

/// Evaluated by the stock `anchor "com.apple/*"` rule in `/etc/pf.conf`.
pub(super) const ANCHOR: &str = "com.apple/250.mastervpn";
const RULES_FILE: &str = "guard.rules";
const TOKEN_FILE: &str = "pf-token";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Scope {
    /// Everything not carried by the tunnel is blocked.
    Full,
    /// Only the selected destinations are blocked off-tunnel.
    Protected(Vec<IpNet>),
}

#[derive(Clone, Debug)]
pub(super) struct Policy {
    pub scope: Scope,
    /// Peer endpoints, reachable on the physical network.
    pub endpoints: Vec<SocketAddr>,
    /// Local networks the user left off the tunnel.
    pub local: Vec<IpNet>,
}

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

fn family(network: &IpNet) -> &'static str {
    if network.addr().is_ipv4() {
        "inet"
    } else {
        "inet6"
    }
}

/// The complete anchor text. Pure, so it is tested without a Mac.
///
/// `quick` rules decide at the first match, so order is the policy: what is
/// always allowed, then the tunnel, then the block.
pub(super) fn render(policy: &Policy, tunnel: Option<&str>) -> String {
    let mut rules = String::new();
    let _ = writeln!(rules, "pass quick on lo0 all no state");
    // Without DHCP the lease lapses and the physical link is lost.
    let _ = writeln!(
        rules,
        "pass out quick inet proto udp from any port 68 to any port 67 no state"
    );
    let _ = writeln!(
        rules,
        "pass out quick inet6 proto udp from any port 546 to any port 547 no state"
    );
    // IPv6 needs neighbour and router discovery on the link to work at all.
    let _ = writeln!(
        rules,
        "pass out quick inet6 proto icmp6 icmp6-type {{ routersol, neighbrsol, neighbradv }} no state"
    );
    for endpoint in &policy.endpoints {
        let family = if endpoint.is_ipv4() { "inet" } else { "inet6" };
        let _ = writeln!(
            rules,
            "pass out quick {family} proto udp to {} port {}",
            endpoint.ip(),
            endpoint.port()
        );
    }
    if let Some(tunnel) = tunnel {
        let _ = writeln!(rules, "pass out quick on {tunnel} all");
    }
    for network in &policy.local {
        let _ = writeln!(rules, "pass out quick {} to {network}", family(network));
    }
    match &policy.scope {
        Scope::Full => {
            let _ = writeln!(rules, "block drop out quick all");
        }
        Scope::Protected(destinations) => {
            for network in destinations {
                let _ = writeln!(
                    rules,
                    "block drop out quick {} to {network}",
                    family(network)
                );
            }
        }
    }
    rules
}

/// pf is armed for us when the anchor holds rules.
pub(super) async fn retained() -> io::Result<bool> {
    let shown = run(PFCTL, &["-a", ANCHOR, "-sr"]).await?;
    Ok(shown.success && !shown.stdout.trim().is_empty())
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
    tunnel: Option<String>,
    /// What pf reported for the anchor right after we loaded it. pf expands
    /// and normalises rules, so the listing is compared with itself, never with
    /// the text we wrote.
    loaded: String,
}

impl Guard {
    pub(super) async fn arm(policy: &Policy, directory: &Path) -> Result<Self, GuardError> {
        if retained().await? {
            return Err(GuardError::Retained);
        }
        let mut guard = Self {
            directory: directory.to_path_buf(),
            policy: policy.clone(),
            tunnel: None,
            loaded: String::new(),
        };
        guard.enable().await?;
        if let Err(error) = guard.load().await {
            let _ = guard.release().await;
            return Err(error.into());
        }
        Ok(guard)
    }

    /// Takes a pf reference once and keeps its token for the release.
    async fn enable(&self) -> io::Result<()> {
        let enabled = run(PFCTL, &["-E"]).await?;
        // The token is printed on stderr as "Token : <number>".
        let text = format!("{}\n{}", enabled.stderr, enabled.stdout);
        let token = text
            .lines()
            .find_map(|line| line.split_once("Token").map(|(_, rest)| rest))
            .map(|rest| rest.trim_start_matches([' ', ':']).trim().to_owned())
            .filter(|token| !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()));
        match token {
            Some(token) => write_private(&self.directory.join(TOKEN_FILE), &token),
            // Already enabled by someone else: nothing of ours to give back.
            None if enabled.success => Ok(()),
            None => Err(commands::failed("pfctl -E", &enabled)),
        }
    }

    async fn load(&mut self) -> io::Result<()> {
        let path = self.directory.join(RULES_FILE);
        write_private(&path, &render(&self.policy, self.tunnel.as_deref()))?;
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
        Ok(())
    }

    pub(super) async fn permit_tunnel(&mut self, interface: &str) -> io::Result<()> {
        if !commands::is_utun(interface) {
            return Err(io::Error::other("not a tunnel interface"));
        }
        self.tunnel = Some(interface.to_owned());
        self.load().await
    }

    pub(super) async fn revoke_tunnel(&mut self) -> io::Result<()> {
        if self.tunnel.take().is_some() {
            self.load().await?;
        }
        Ok(())
    }

    /// The anchor still lists exactly what pf reported when we loaded it, and
    /// pf is enforcing it.
    pub(super) async fn verify(&self) -> bool {
        let Ok(shown) = run(PFCTL, &["-a", ANCHOR, "-sr"]).await else {
            return false;
        };
        shown.success
            && !self.loaded.is_empty()
            && normalise(&shown.stdout) == self.loaded
            && pf_enabled().await.unwrap_or(false)
    }

    pub(super) async fn release(self) -> io::Result<()> {
        remove_owned(&self.directory).await
    }
}

/// A listing without blank lines or trailing space.
fn normalise(listing: &str) -> String {
    listing
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Flush our anchor and return our pf reference. Touches nothing else.
pub(super) async fn remove_owned(directory: &Path) -> io::Result<()> {
    let flushed = run(PFCTL, &["-a", ANCHOR, "-F", "all"]).await?;
    if !flushed.success {
        return Err(commands::failed("pfctl -F", &flushed));
    }
    let token_path = directory.join(TOKEN_FILE);
    if let Ok(token) = std::fs::read_to_string(&token_path) {
        let token = token.trim();
        if !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()) {
            let _ = run(PFCTL, &["-X", token]).await;
        }
        let _ = std::fs::remove_file(&token_path);
    }
    let _ = std::fs::remove_file(directory.join(RULES_FILE));
    Ok(())
}

fn write_private(path: &Path, text: &str) -> io::Result<()> {
    use std::{io::Write as _, os::unix::fs::OpenOptionsExt};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(scope: Scope) -> Policy {
        Policy {
            scope,
            endpoints: vec!["192.0.2.2:51820".parse().unwrap()],
            local: vec!["198.51.100.0/24".parse().unwrap()],
        }
    }

    #[test]
    fn a_full_guard_passes_the_basics_then_blocks_everything() {
        let text = render(&policy(Scope::Full), Some("utun4"));
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.last(), Some(&"block drop out quick all"));
        let position = |needle: &str| lines.iter().position(|l| l.contains(needle)).unwrap();
        assert!(position("pass out quick on utun4 all") < lines.len() - 1);
        assert!(text.contains("pass out quick inet proto udp to 192.0.2.2 port 51820"));
        assert!(text.contains("pass out quick inet to 198.51.100.0/24"));
        assert!(text.contains("port 68 to any port 67"));
        // The tunnel is permitted only once it exists.
        assert!(!render(&policy(Scope::Full), None).contains("utun"));
    }

    #[test]
    fn a_split_guard_blocks_only_the_protected_destinations() {
        let scope = Scope::Protected(vec![
            "10.8.0.0/24".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ]);
        let text = render(&policy(scope), Some("utun4"));
        assert!(text.contains("block drop out quick inet to 10.8.0.0/24"));
        assert!(text.contains("block drop out quick inet6 to 2001:db8::/32"));
        assert!(!text.contains("block drop out quick all"));
    }

    #[test]
    fn endpoints_of_both_families_are_passed_with_their_ports() {
        let mut policy = policy(Scope::Full);
        policy.endpoints.push("[2001:db8::2]:443".parse().unwrap());
        let text = render(&policy, None);
        assert!(text.contains("pass out quick inet6 proto udp to 2001:db8::2 port 443"));
    }
}

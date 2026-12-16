//! Where a networking controller may run and where its recovery journals live.
use super::lab;
use std::{error::Error, path::Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deployment {
    /// Disposable-VM experiments. Refuses the host's own network and mount namespaces.
    Lab,
    /// The installed system service. Changes the host's real networking.
    System,
}

impl Deployment {
    pub fn require(self) -> Result<(), Box<dyn Error>> {
        match self {
            Self::Lab => lab::require_isolation(),
            Self::System => Ok(crate::linux::require_root()?),
        }
    }

    // Journals stay on /run: the links, routes, rules, resolver settings and
    // nftables tables they describe never outlive a boot, so neither may they.
    // System journals sit in the service's runtime directory, which systemd
    // keeps writable under ProtectSystem=strict and preserves between restarts.
    pub(crate) fn wireguard_journal(self) -> &'static Path {
        Path::new(match self {
            Self::Lab => lab::JOURNAL,
            Self::System => "/run/mastervpn/wireguard",
        })
    }

    pub(crate) fn openvpn_journal(self) -> &'static Path {
        Path::new(match self {
            Self::Lab => "/run/mastervpn-openvpn-transport-lab",
            Self::System => "/run/mastervpn/openvpn",
        })
    }

    /// Also holds each IKEv2, L2TP or PPTP session's private directory, the
    /// only place the report hook writes.
    pub(crate) fn remote_journal(self) -> &'static Path {
        Path::new(match self {
            Self::Lab => "/run/mastervpn-remote-access-lab",
            Self::System => "/run/mastervpn/remote-access",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_and_lab_journals_never_share_a_directory() {
        let paths = [
            Deployment::Lab.wireguard_journal(),
            Deployment::Lab.openvpn_journal(),
            Deployment::System.wireguard_journal(),
            Deployment::System.openvpn_journal(),
            Deployment::Lab.remote_journal(),
            Deployment::System.remote_journal(),
        ];
        for (index, path) in paths.iter().enumerate() {
            assert!(path.starts_with("/run/"));
            assert!(!paths[index + 1..].contains(path));
        }
    }
}

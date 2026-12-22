//! The Linux side of the shared forwarder ([`crate::names::forwarder`]):
//! learned addresses go into nftables sets and policy-table routes, direct
//! DNS sockets carry the session's routing mark, and priming goes through
//! systemd-resolved.
use super::{
    EngineError,
    domains::{DomainState, LearnedRoutes},
    firewall::{DomainElements, Firewall, GuardPolicy},
    routing::LinuxRoutes,
};
use crate::names::{
    bind_to_index,
    forwarder::{Apply, Host, Upstream, Work, primed_names},
};
use mastervpn_core::domain::Placement;
use std::{io, mem::size_of, net::IpAddr, os::fd::RawFd, sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinHandle};
use uuid::Uuid;

pub(super) struct Kernel {
    /// The tunnel's interface index.
    pub index: u32,
    pub table: u32,
    pub guard: Uuid,
    pub policy: GuardPolicy,
    pub handle: rtnetlink::Handle,
}

impl Apply for Kernel {
    async fn apply(&self, work: &Work) -> bool {
        if !work.expire.is_empty() {
            let _ = self.remove_expired(&work.expire).await;
        }
        if !work.retire.is_empty() {
            let _ = self.remove_retired(&work.retire).await;
        }
        work.add.is_empty() || self.install(&work.add).await.is_ok()
    }
}

impl Host for Kernel {
    fn prepare_upstream(&self, fd: RawFd, upstream: &Upstream) -> io::Result<()> {
        bind_to_index(fd, upstream.index, upstream.target.is_ipv6())?;
        if upstream.direct {
            set_mark(fd, self.table)?;
        }
        Ok(())
    }
}

impl Kernel {
    async fn install(&self, new: &[(IpAddr, Placement)]) -> Result<(), EngineError> {
        let pick = |wanted: &[Placement]| {
            new.iter()
                .filter(|(_, placement)| wanted.contains(placement))
                .map(|(address, _)| *address)
                .collect::<Vec<_>>()
        };
        // Guard first: a tunnel-ruled address is protected before it is
        // routed, and a direct one is allowed before its route leaves the
        // tunnel.
        let (_sender, never) = watch::channel(false);
        Firewall::new(never.clone())
            .add_elements(
                self.guard,
                &self.policy,
                &DomainElements {
                    tunnel: pick(&[Placement::Tunnel, Placement::Held]),
                    direct: pick(&[Placement::Direct]),
                    ..Default::default()
                },
            )
            .await?;
        LinuxRoutes::new(self.handle.clone(), never)
            .add_learned(
                self.index,
                self.table,
                &LearnedRoutes {
                    tunnel: pick(&[Placement::Tunnel]),
                    direct: pick(&[Placement::Direct]),
                },
                false,
            )
            .await
    }

    /// Removes expired direct addresses: the reverse of [`Self::install`].
    /// The `throw` route goes first, so the address falls back into the
    /// tunnel while the guard still accepts it direct (no flow is dropped,
    /// nothing new may leave outside the tunnel); only then the guard element.
    async fn remove_expired(&self, addresses: &[IpAddr]) -> Result<(), EngineError> {
        let (_sender, never) = watch::channel(false);
        LinuxRoutes::new(self.handle.clone(), never.clone())
            .remove_learned(
                self.index,
                self.table,
                &LearnedRoutes {
                    tunnel: Vec::new(),
                    direct: addresses.to_vec(),
                },
                false,
            )
            .await?;
        Firewall::new(never)
            .remove_elements(
                self.guard,
                &self.policy,
                &DomainElements {
                    tunnel: Vec::new(),
                    direct: addresses.to_vec(),
                    ..Default::default()
                },
            )
            .await
    }

    /// Removes the routes of retired tunnel addresses. The guard keeps
    /// blocking them, so nothing sent to them leaves outside the tunnel.
    async fn remove_retired(&self, addresses: &[IpAddr]) -> Result<(), EngineError> {
        let (_sender, never) = watch::channel(false);
        LinuxRoutes::new(self.handle.clone(), never)
            .remove_learned(
                self.index,
                self.table,
                &LearnedRoutes {
                    tunnel: addresses.to_vec(),
                    direct: Vec::new(),
                },
                false,
            )
            .await
    }
}

/// The routing mark that takes a socket around the session's tunnel routes
/// (the owned rule skips marked packets) and that the guard's split-DNS
/// exception requires.
pub(super) fn set_mark(fd: RawFd, mark: u32) -> io::Result<()> {
    // SAFETY: a valid descriptor and a live u32 of the given size.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast(),
            size_of::<u32>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Clears the system resolver's cache and looks up exact ruled names, so
/// answers cached before the session are replaced by ruled ones.
pub(super) fn prime(state: Arc<DomainState>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(resolver) = super::dns::Resolved::connect().await else {
            return;
        };
        if resolver.flush_caches().await.is_err() {
            return;
        }
        for name in primed_names(state.rules(), &state.lookup().routes) {
            let _ =
                tokio::time::timeout(Duration::from_secs(3), resolver.resolve_hostname(name)).await;
        }
    })
}

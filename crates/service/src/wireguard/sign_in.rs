//! The Linux side of a web sign-in: while it is open, the session's blocking
//! guard also lets the page's sites out (`firewall::sign_in`), and a link of
//! its own sends their lookups, and no others, to this service. Nothing here
//! outlives the process: the link goes with its descriptor, and the kernel
//! ends the passes by itself.
use super::{
    Backend, EngineError,
    backend::LinuxBackend,
    firewall::{
        Firewall, GuardPolicy,
        sign_in::{LINK_ADDRESS, Passes},
    },
    names_host::set_mark,
    routing,
};
use crate::{
    clock::boot_time,
    names::{
        bind_to_index,
        forwarder::{Apply, Host, Upstream, Work},
        sign_in::{Names, Resolver},
    },
    sign_in::Sites,
};
use std::{
    io,
    net::IpAddr,
    os::fd::{OwnedFd, RawFd},
    sync::Arc,
    time::Duration,
};
use tokio::sync::watch;
use uuid::Uuid;

/// An open sign-in window.
pub(super) struct Window {
    passes: Arc<Passes>,
    _resolver: Resolver,
    /// Its link lasts as long as this.
    _link: OwnedFd,
}

impl Window {
    pub fn passes(&self) -> &Passes {
        &self.passes
    }
}

fn link_name(id: Uuid) -> String {
    format!("mvpw{}", &id.simple().to_string()[..11])
}

fn remaining(ends: Duration) -> Duration {
    boot_time().map_or(Duration::ZERO, |now| ends.saturating_sub(now))
}

impl LinuxBackend {
    pub(super) async fn open_sign_in(
        &mut self,
        id: Uuid,
        policy: &GuardPolicy,
        sites: Sites,
        ends: Duration,
    ) -> Result<(), EngineError> {
        let excluded = self.other_links.clone();
        let (servers, advertised) = self.resolver.get().await?.ordinary(&excluded).await?;
        if servers.is_empty() {
            crate::log_warn!(
                "dns",
                "This network has no DNS server to find the sign-in page."
            );
            return Err(EngineError::DnsUnavailable);
        }
        let servers: Vec<(IpAddr, u32)> = servers
            .iter()
            .map(|server| (server.address, server.index))
            .collect();
        let listen = super::domains::forwarder_address();
        let passes = Arc::new(Passes::new(
            listen,
            servers.iter().map(|(address, _)| *address).collect(),
        ));
        let (link, index) = self.create_named_tun(&link_name(id), 1280).await?;
        self.address(index, LINK_ADDRESS.into(), 32).await?;
        self.activate(index).await?;
        let names = sites.domains(&advertised);
        let resolver = Resolver::start(
            Names {
                sites,
                others: self.others.clone().unwrap_or_default(),
                servers,
                host: Door {
                    id,
                    mark: routing::table_id(id).get(),
                    passes: passes.clone(),
                    ends,
                },
            },
            listen,
            index,
        )
        .await
        .map_err(|_| EngineError::DnsUnavailable)?;
        // From here on the guard may be the window's, so closing must see it.
        self.sign_in = Some(Window {
            passes: passes.clone(),
            _resolver: resolver,
            _link: link,
        });
        let state = self.domains.clone();
        let learned = match &state {
            Some(state) => Some(state.lock().await),
            None => None,
        };
        self.firewall(learned.as_deref())
            .open_sign_in(id, policy, &passes, remaining(ends))
            .await?;
        drop(learned);
        let cancelled = self.cancelled.clone();
        self.resolver
            .apply_names(index, listen, names, &cancelled)
            .await?;
        self.verify_guard(id, policy, None).await
    }

    pub(super) async fn close_sign_in(
        &mut self,
        id: Uuid,
        policy: &GuardPolicy,
    ) -> Result<(), EngineError> {
        if self.sign_in.is_none() {
            return Ok(());
        }
        self.block_guard(id, policy, None).await?;
        self.verify_guard(id, policy, None).await
    }

    pub(super) async fn end_left_sign_in(&mut self, id: Uuid, policy: &GuardPolicy) {
        Firewall::new(self.cancelled.clone())
            .restore_after_sign_in(id, policy)
            .await;
    }
}

/// Opens the guard for the addresses the window's sites resolve to.
struct Door {
    id: Uuid,
    mark: u32,
    passes: Arc<Passes>,
    ends: Duration,
}

impl Apply for Door {
    async fn apply(&self, work: &Work) -> bool {
        let addresses: Vec<IpAddr> = work.add.iter().map(|(address, _)| *address).collect();
        let (_sender, never) = watch::channel(false);
        Firewall::new(never)
            .admit_sign_in(self.id, &self.passes, &addresses, remaining(self.ends))
            .await
            .is_ok()
    }
}

impl Host for Door {
    fn prepare_upstream(&self, fd: RawFd, upstream: &Upstream) -> io::Result<()> {
        bind_to_index(fd, upstream.index, upstream.target.is_ipv6())?;
        set_mark(fd, self.mark)
    }
}

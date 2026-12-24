//! The Windows side of a web sign-in: the window that lets the page's sites
//! out through the session's guard while the user signs in.
//!
//! What it does and in which order is [`crate::sign_in_windows`]'s: the shared
//! resolver ([`crate::names::sign_in`]) answers on [`LISTEN`], filters of a
//! dynamic session let its lookups and the sites' addresses out
//! ([`SignInPasses`]), and a name rule makes Windows ask it for the sites.
//!
//! A thread of its own holds the filters and removes them at the deadline, so
//! a service that hangs leaves only the name rule, whose names then fail. A
//! service that ends loses the filters at once; the rule goes when the service
//! starts again, before it answers anyone.
use super::{
    name_rules,
    names::{self, LISTEN},
    wfp::{self, SignInPasses},
};
use crate::{
    names::{
        forwarder::{Apply, Host, RawSock, Upstream, Work},
        sign_in::{Names, Resolver},
    },
    other_vpns::OtherVpns,
    sign_in::Sites,
    sign_in_windows::{Door, Keeper, Machine},
};
use std::{io, net::IpAddr, sync::Arc};
use tokio::sync::watch;

pub(super) type Window = crate::sign_in_windows::Window<Computer>;

/// This computer, for a session beside `others`.
pub(super) struct Computer {
    others: Arc<OtherVpns>,
}

impl Computer {
    pub fn new(others: Arc<OtherVpns>) -> Self {
        Self { others }
    }
}

/// Removes the name rule of a window whose service ended before it closed it;
/// the filters went with that service.
pub(super) async fn remove_left() -> io::Result<()> {
    if name_rules::verify_sign_in(&[])? {
        return Ok(());
    }
    name_rules::remove_sign_in()?;
    if let Err(error) = names::reread_rules().await {
        crate::log_warn!(
            "dns",
            "Windows may still use an earlier sign-in's name rule: {error}"
        );
    }
    Ok(())
}

/// Lookups leave by the interface that leads to their server.
struct Sockets;

impl Apply for Sockets {
    /// The [`Door`] lets addresses through.
    async fn apply(&self, _: &Work) -> bool {
        false
    }
}

impl Host for Sockets {
    fn prepare_upstream(&self, socket: RawSock, upstream: &Upstream) -> io::Result<()> {
        names::bind_to_index(socket, upstream.index, upstream.target.is_ipv6())
    }
}

impl Machine for Computer {
    type Resolver = Resolver;
    type Filters = SignInPasses;

    fn policy_rules(&mut self) -> io::Result<bool> {
        name_rules::policy_has_rules()
    }

    fn servers(&mut self) -> io::Result<Vec<(IpAddr, u32)>> {
        let (servers, _) = names::ordinary(&names::own_adapters())?;
        Ok(servers
            .into_iter()
            .map(|server| (server.address, server.index))
            .collect())
    }

    async fn resolve(
        &mut self,
        sites: Sites,
        servers: Vec<(IpAddr, u32)>,
        keeper: Keeper,
        closed: watch::Receiver<bool>,
    ) -> io::Result<Resolver> {
        let names = Names {
            sites,
            others: self.others.clone(),
            servers,
            host: Door::new(keeper, closed, Sockets),
        };
        // Windows does not say where a query arrived: no index to compare.
        Resolver::start(names, IpAddr::V4(LISTEN), 0).await
    }

    fn filters(
        &mut self,
        servers: Vec<IpAddr>,
    ) -> io::Result<impl FnOnce() -> io::Result<SignInPasses> + Send + 'static> {
        let service = names::application_id()?;
        Ok(move || SignInPasses::open(&servers, service))
    }

    fn send_names(&mut self, names: &[String]) -> io::Result<()> {
        name_rules::claim_sign_in(names)
    }

    fn names_sent(&mut self, names: &[String]) -> io::Result<bool> {
        name_rules::verify_sign_in(names)
    }

    fn withdraw_names(&mut self) -> io::Result<()> {
        name_rules::remove_sign_in()
    }

    async fn refresh(&mut self) -> io::Result<()> {
        names::reread_rules().await
    }

    async fn listener_gone(&mut self) -> io::Result<()> {
        names::listener_gone().await
    }

    fn filters_left(&mut self) -> io::Result<bool> {
        wfp::sign_in_passes_left()
    }
}

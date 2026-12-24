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
    other_vpns,
    wfp::{self, Guard, SignInPasses},
};
use crate::{
    clock::boot_time,
    held_sign_in,
    names::{
        forwarder::{Apply, Host, RawSock, Upstream, Work},
        sign_in::{Names, Resolver},
    },
    other_vpns::OtherVpns,
    sign_in::Sites,
    sign_in_windows::{Door, Health, Keeper, Machine},
};
use mastervpn_core::connection::model::FailureCode;
use std::{io, net::IpAddr, sync::Arc, time::Duration};
use tokio::sync::watch;

pub(super) type Window = crate::sign_in_windows::Window<Computer>;

/// A session's guard and the window beside it.
pub(super) struct Gate<'a> {
    pub window: &'a mut Option<Window>,
    pub guard: Option<&'a mut Guard>,
    pub others: &'a Arc<OtherVpns>,
}

impl Gate<'_> {
    fn guarded(&self) -> Result<(), FailureCode> {
        if wfp::intact(self.guard.as_deref()) {
            Ok(())
        } else {
            Err(FailureCode::ProtectionLost)
        }
    }
}

impl held_sign_in::Gate for Gate<'_> {
    async fn check(&mut self) -> Result<(), FailureCode> {
        self.guarded()?;
        other_vpns::pin_found(self.others, self.guard.as_deref_mut())?;
        let Some(window) = self.window else {
            return Ok(());
        };
        match window.check().await {
            Ok(Health::Intact) => Ok(()),
            // Its thread ends it at the sign-in's deadline.
            Ok(Health::Over) => Err(FailureCode::SignInTimedOut),
            Ok(Health::Changed) => {
                crate::log_error!("dns", "Something else changed the sign-in window.");
                Err(FailureCode::PolicyVerificationFailed)
            }
            Err(error) => {
                crate::log_error!("dns", "The sign-in window could not be read: {error}");
                Err(FailureCode::PolicyVerificationFailed)
            }
        }
    }

    async fn open(&mut self, sites: Sites, ends: Duration) -> Result<(), FailureCode> {
        self.guarded()?;
        let window = Window::new(Computer {
            others: self.others.clone(),
        });
        let opened = self
            .window
            .insert(window)
            .open(sites, ends, boot_time)
            .await;
        opened.map_err(|code| {
            // Time that ran out meanwhile is no fault of the window.
            if boot_time().is_none_or(|now| now >= ends) {
                FailureCode::SignInTimedOut
            } else {
                code
            }
        })?;
        self.guarded()
    }

    async fn close(&mut self) -> Result<(), FailureCode> {
        if self.window.is_none() {
            return Ok(());
        }
        close_window(self.window).await.map_err(|error| {
            crate::log_error!("dns", "The sign-in window could not be closed: {error}");
            FailureCode::PolicyVerificationFailed
        })?;
        self.guarded()
    }
}

/// Kept after an error, so that cleanup tries again.
pub(super) async fn close_window(window: &mut Option<Window>) -> io::Result<()> {
    if let Some(open) = window {
        open.close().await?;
        *window = None;
    }
    Ok(())
}

/// This computer, for a session beside `others`.
pub(super) struct Computer {
    others: Arc<OtherVpns>,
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

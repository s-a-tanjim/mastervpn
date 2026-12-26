//! A remote-access server that holds an attempt until the user has signed in
//! at a web page. As for OpenVPN (`wireguard::openvpn`), nothing opens before
//! the user asks for it.
use super::{Engine, EngineError, FailureCode, Host, LinkBackend, PageRefusal};
use std::time::Duration;

/// How often the routes are read again while the server waits for the user.
const ROUTE_CHECK: Duration = Duration::from_secs(1);

impl<E: Engine, B: LinkBackend> Host<E, B> {
    /// Whether the server's page waits for the user, who has until the
    /// sign-in's own end.
    pub(super) fn waits_for_sign_in(&self) -> bool {
        self.sign_in
            .as_ref()
            .is_some_and(|sign_in| sign_in.waiting())
    }

    /// Whether the user has had their time, which counts while the computer
    /// sleeps. Nothing the server said since is an answer to them.
    pub(super) fn sign_in_expired(&self) -> bool {
        self.sign_in
            .as_ref()
            .is_some_and(|sign_in| sign_in.expired())
    }

    /// One look at an attempt that is not up yet.
    pub(super) async fn await_sign_in(&mut self) -> Result<(), EngineError> {
        let Some(page) = self.engine.as_mut().and_then(Engine::page) else {
            return Ok(());
        };
        let ended = |code| Err(EngineError::RemoteFailure(code));
        let Some(sign_in) = self.sign_in.clone() else {
            return ended(FailureCode::SignInUnsupported);
        };
        if !self.signing_in {
            let page = match page {
                Ok(page) => page,
                Err(reason) => {
                    crate::log_warn!("engine", "The server's sign-in page was refused: {reason}.");
                    return ended(match reason {
                        PageRefusal::Method | PageRefusal::Mode => FailureCode::SignInUnsupported,
                        _ => FailureCode::SignInPageRefused,
                    });
                }
            };
            self.signing_in = true;
            sign_in.begin(page, None).ok_or(EngineError::Timeout)?;
        }
        // Another VPN that takes every name, or the Internet, ends a sign-in
        // as it refuses Connect.
        self.backend.dns_available().await?;
        if self
            .routes_checked
            .is_none_or(|at| at.elapsed() >= ROUTE_CHECK)
        {
            self.backend
                .routes_available(self.mark(), &self.routes)
                .await?;
            self.routes_checked = Some(tokio::time::Instant::now());
        }
        // The checks above take time, and nothing opens late.
        if sign_in.expired() {
            return ended(FailureCode::SignInTimedOut);
        }
        if let Some(request) = sign_in.requested() {
            if !request.open {
                self.current()?;
                self.backend
                    .open_sign_in(self.id, &self.policy, request.sites, request.ends)
                    .await?;
            }
            sign_in.opened(request.reply);
        }
        Ok(())
    }

    /// Ends an open window. The guard is the ordinary one, verified, before
    /// anything of the tunnel is made.
    pub(super) async fn close_sign_in(&mut self) -> Result<(), EngineError> {
        if !self.waits_for_sign_in() {
            return Ok(());
        }
        self.end_sign_in();
        self.backend.close_sign_in(self.id, &self.policy).await
    }

    /// Forgets the page. The caller blocks the guard, which ends the window.
    pub(super) fn end_sign_in(&mut self) {
        self.signing_in = false;
        self.routes_checked = None;
        if let Some(sign_in) = &self.sign_in {
            sign_in.end();
        }
    }
}

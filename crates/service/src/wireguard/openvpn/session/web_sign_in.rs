//! The server holds an attempt until the user has signed in at a web page.
//! Nothing opens before the user asks for it: until then, and after it ends,
//! the guard is the attempt's ordinary one.
use super::*;
use mastervpn_core::openvpn::web_sign_in::{PageRefusal, SignInRequest};

/// A server names the page at once after it says to wait.
const PAGE_WAIT: Duration = Duration::from_secs(10);

fn ended(code: FailureCode) -> EngineError {
    EngineError::OpenVpnFailure(code)
}

impl<S: ObservedEngine, B: TunBackend, F: FnMut(&Configuration) -> Result<S, EngineError>>
    Session<S, B, F>
{
    /// One look at an attempt the server holds.
    pub(super) async fn await_sign_in(&mut self) -> Result<EngineObservation, EngineError> {
        let Some(sign_in) = self.sign_in.clone() else {
            return Err(ended(FailureCode::SignInDisabled));
        };
        let since = *self.signing_in.get_or_insert_with(Instant::now);
        // Another VPN that takes every name ends a sign-in as it refuses
        // Connect; the routes are checked with the guard below.
        if !self.host.freshness.valid(None) {
            self.host.backend.dns_available().await?;
        }
        let engine = self.host.engine.as_mut().ok_or(EngineError::NotRunning)?;
        let request = SignInRequest::read(&engine.sign_in_offer()?)
            .map_err(|_| ended(FailureCode::PolicyVerificationFailed))?;
        match request {
            SignInRequest::None | SignInRequest::Pending => {
                if since.elapsed() >= PAGE_WAIT {
                    crate::log_warn!("engine", "The server waits for a sign-in without a page.");
                    return Err(ended(FailureCode::SignInUnsupported));
                }
            }
            SignInRequest::Refused(reason) => {
                crate::log_warn!("engine", "The server's sign-in page was refused: {reason}.");
                return Err(ended(match reason {
                    PageRefusal::Method | PageRefusal::Mode => FailureCode::SignInUnsupported,
                    _ => FailureCode::SignInPageRefused,
                }));
            }
            SignInRequest::Page { page, timeout } => {
                if !sign_in.waiting() {
                    sign_in.begin(page, timeout).ok_or(EngineError::Timeout)?;
                }
            }
        }
        if sign_in.expired() {
            return Err(ended(FailureCode::SignInTimedOut));
        }
        if let Some(request) = sign_in.requested() {
            if !request.open {
                self.host.current()?;
                self.host
                    .backend
                    .open_sign_in(self.host.id, &self.host.policy, request.sites, request.ends)
                    .await?;
                self.host.freshness.expire();
            }
            sign_in.opened(request.reply);
        }
        self.host.approve_inner().await?;
        self.host.observe_inner().await
    }

    /// Ends an open window. The guard is the ordinary one, verified, before
    /// anything of the tunnel is made.
    pub(super) async fn close_sign_in(&mut self) -> Result<(), EngineError> {
        let Some(sign_in) = self.sign_in.as_ref().filter(|sign_in| sign_in.waiting()) else {
            return Ok(());
        };
        sign_in.end();
        self.host.freshness.expire();
        self.host
            .backend
            .close_sign_in(self.host.id, &self.host.policy)
            .await
    }

    /// However the attempt ended, its sign-in ends too.
    pub(super) async fn end_sign_in(
        &mut self,
        result: Result<Event, FailureCode>,
    ) -> Result<Event, FailureCode> {
        let waited = self.signing_in.take().is_some();
        self.close_sign_in().await.map_err(|error| {
            crate::log_error!(
                "firewall",
                "The sign-in window could not be closed: {error}"
            );
            FailureCode::PolicyVerificationFailed
        })?;
        match result {
            Err(FailureCode::AuthenticationRejected) if waited => Err(FailureCode::SignInRejected),
            result => result,
        }
    }
}

//! Carries a web sign-in from the server's first word to its end, for the
//! OpenVPN and OpenConnect engines of Windows and macOS. What happens next is
//! [`crate::web_sign_in_step`]'s; what that does to the computer is the
//! platform's [`Gate`]. The engine says what its server asks for.
use crate::{
    sign_in::{SignIn, Sites},
    web_sign_in_step::{Event, Standing, Step, step},
};
use mastervpn_core::{connection::model::FailureCode, openvpn::web_sign_in::SignInRequest};
use std::time::{Duration, Instant};

/// How often the [`Gate`] is checked while the server holds an attempt.
const CHECK: Duration = Duration::from_secs(1);

/// The guard of a session, and the window in it that lets the page's sites
/// out. There is never one beside a tunnel.
pub(crate) trait Gate {
    /// The guard and an open window are as they were made, and no other VPN
    /// has come that would refuse Connect.
    async fn check(&mut self) -> Result<(), FailureCode>;
    /// From a verified blocking guard to a verified open window. What a
    /// failure leaves of it is [`Self::close`]'s.
    async fn open(&mut self, sites: Sites, ends: Duration) -> Result<(), FailureCode>;
    /// Closes the window, if there is one, and verifies the ordinary guard.
    /// After a failure it can be tried again.
    async fn close(&mut self) -> Result<(), FailureCode>;
}

/// When the server held an attempt; the engine keeps it between looks.
#[derive(Default)]
pub(crate) struct Held {
    /// Since when, also once it no longer does.
    since: Option<Instant>,
    checked: Option<Instant>,
}

impl Held {
    /// The server held this attempt at some time.
    pub fn ever(&self) -> bool {
        self.since.is_some()
    }
}

/// An attempt that its server may hold for a web sign-in.
pub(crate) struct Attempt<'a, G> {
    /// `None` when the profile allows none.
    pub sign_in: Option<&'a SignIn>,
    pub held: &'a mut Held,
    pub gate: G,
}

impl<G: Gate> Attempt<'_, G> {
    /// Read just before each decision, since time passes meanwhile.
    fn decide(&self, event: Event<'_>) -> Step {
        let held = self.held.since.map(|since| since.elapsed());
        step(Standing::of(self.sign_in, held), event)
    }

    /// One look at an attempt the server holds with `request`.
    pub async fn wait(&mut self, request: SignInRequest) -> Result<(), FailureCode> {
        self.held.since.get_or_insert_with(Instant::now);
        if self.held.checked.is_none_or(|at| at.elapsed() >= CHECK) {
            self.gate.check().await?;
            self.held.checked = Some(Instant::now());
        }
        let refused = match &request {
            SignInRequest::Refused(reason) => {
                crate::log_warn!("engine", "The server's sign-in page was refused: {reason}.");
                true
            }
            _ => false,
        };
        match self.decide(Event::Held(&request)) {
            Step::End(code) => {
                if code == FailureCode::SignInUnsupported && !refused {
                    crate::log_warn!("engine", "The server waits for a sign-in without a page.");
                }
                return Err(code);
            }
            Step::Show => {
                if let (Some(sign_in), SignInRequest::Page { page, timeout }) =
                    (self.sign_in, request)
                {
                    sign_in.begin(page, timeout).ok_or(FailureCode::Transport)?;
                }
            }
            _ => {}
        }
        self.answer().await
    }

    /// Hands the page to a user who asked for it, once its window is open.
    async fn answer(&mut self) -> Result<(), FailureCode> {
        let Some(sign_in) = self.sign_in else {
            return Ok(());
        };
        let Some(asked) = sign_in.requested() else {
            return Ok(());
        };
        match self.decide(Event::Asked) {
            Step::Open => {
                self.gate.open(asked.sites, asked.ends).await?;
                // Opening takes time, and no page is handed out late.
                if sign_in.expired() {
                    return Err(FailureCode::SignInTimedOut);
                }
            }
            Step::Answer => {}
            Step::End(code) => return Err(code),
            _ => return Ok(()),
        }
        sign_in.opened(asked.reply);
        Ok(())
    }

    /// The server goes on to the tunnel: the sign-in and its window end before
    /// anything of that is made.
    pub async fn leave(&mut self) -> Result<(), FailureCode> {
        match self.decide(Event::Released) {
            Step::Close => self.close().await,
            Step::End(code) => Err(code),
            _ => Ok(()),
        }
    }

    /// However the attempt ended, its sign-in ends too. Returns what the
    /// attempt came to.
    pub async fn end<T>(&mut self, result: Result<T, FailureCode>) -> Result<T, FailureCode> {
        let result = result.map_err(|code| match self.decide(Event::Ended(code)) {
            Step::End(code) => code,
            _ => code,
        });
        *self.held = Held::default();
        self.close().await?;
        result
    }

    async fn close(&mut self) -> Result<(), FailureCode> {
        if let Some(sign_in) = self.sign_in {
            sign_in.end();
        }
        self.gate.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::Error;
    use FailureCode::*;
    use mastervpn_core::openvpn::web_sign_in::{PageRefusal, SignInPage};
    use tokio::sync::oneshot;

    const HOST: &str = "login.example.com";
    const USER: u32 = 1000;

    /// Writes down what is done to it, and fails where it is told to.
    #[derive(Default)]
    struct Fake<'a> {
        steps: Vec<&'static str>,
        fails: Option<(&'static str, FailureCode)>,
        /// Opening takes until this sign-in is over.
        outlasts: Option<&'a SignIn>,
    }

    impl Fake<'_> {
        fn step(&mut self, name: &'static str) -> Result<(), FailureCode> {
            self.steps.push(name);
            match self.fails {
                Some((step, code)) if step == name => Err(code),
                _ => Ok(()),
            }
        }
    }

    impl Gate for &mut Fake<'_> {
        async fn check(&mut self) -> Result<(), FailureCode> {
            self.step("check")
        }
        async fn open(&mut self, sites: Sites, _: Duration) -> Result<(), FailureCode> {
            assert_eq!(sites.host, HOST);
            if let Some(sign_in) = self.outlasts {
                sign_in.sleep(Duration::from_secs(60));
            }
            self.step("open")
        }
        async fn close(&mut self) -> Result<(), FailureCode> {
            self.step("close")
        }
    }

    fn sign_in() -> SignIn {
        let sign_in = SignIn::new(&[HOST.into()], Duration::from_secs(60), None).unwrap();
        sign_in.started_by(USER);
        sign_in
    }

    fn page() -> SignInRequest {
        SignInRequest::Page {
            page: SignInPage::from_url("https://login.example.com/start").unwrap(),
            timeout: None,
        }
    }

    fn ask(sign_in: &SignIn) -> oneshot::Receiver<Result<SignInPage, Error>> {
        let (reply, answer) = oneshot::channel();
        sign_in.ask(USER, HOST, false, reply);
        answer
    }

    fn attempt<'a, 'f>(
        sign_in: Option<&'a SignIn>,
        held: &'a mut Held,
        gate: &'a mut Fake<'f>,
    ) -> Attempt<'a, &'a mut Fake<'f>> {
        Attempt {
            sign_in,
            held,
            gate,
        }
    }

    #[tokio::test]
    async fn a_page_opens_when_asked_for_and_its_window_closes_before_the_tunnel() {
        let (sign_in, mut held, mut gate) = (sign_in(), Held::default(), Fake::default());
        let mut attempt = attempt(Some(&sign_in), &mut held, &mut gate);
        // An attempt that is not held goes straight on.
        attempt.leave().await.unwrap();
        attempt.wait(SignInRequest::Pending).await.unwrap();
        assert!(!sign_in.waiting());
        attempt.wait(page()).await.unwrap();
        assert!(sign_in.waiting());
        let mut first = ask(&sign_in);
        attempt.wait(page()).await.unwrap();
        assert_eq!(first.try_recv().unwrap().unwrap().host(), HOST);
        // Handed out again without another window.
        let mut second = ask(&sign_in);
        attempt.wait(page()).await.unwrap();
        assert!(second.try_recv().unwrap().is_ok());
        attempt.leave().await.unwrap();
        assert!(!sign_in.waiting());
        // The next look finds nothing to close.
        attempt.leave().await.unwrap();
        assert!(held.ever());
        assert_eq!(gate.steps, ["check", "open", "close"]);
    }

    #[tokio::test]
    async fn no_page_is_handed_out_without_a_whole_window_in_time() {
        for (fails, late, expected) in [
            (Some(("open", ProtectionLost)), false, ProtectionLost),
            (None, true, SignInTimedOut),
        ] {
            let (sign_in, mut held) = (sign_in(), Held::default());
            let mut gate = Fake {
                fails,
                outlasts: late.then_some(&sign_in),
                ..Fake::default()
            };
            let mut attempt = attempt(Some(&sign_in), &mut held, &mut gate);
            attempt.wait(page()).await.unwrap();
            let mut answer = ask(&sign_in);
            let ended = attempt.wait(page()).await;
            assert_eq!(ended, Err(expected));
            assert_eq!(attempt.end(ended).await, Err(expected));
            assert!(answer.try_recv().is_err());
            assert_eq!(gate.steps, ["check", "open", "close"]);
        }
    }

    /// Also one whose profile allows no sign-in, which ends at once.
    #[tokio::test]
    async fn a_gate_that_changed_ends_the_attempt_before_its_page_shows() {
        let sign_in = sign_in();
        for allowed in [Some(&sign_in), None] {
            let (mut held, mut gate) = (Held::default(), Fake::default());
            gate.fails = Some(("check", ProtectionLost));
            let mut attempt = attempt(allowed, &mut held, &mut gate);
            assert_eq!(attempt.wait(page()).await, Err(ProtectionLost));
            assert!(!sign_in.waiting());
        }
    }

    #[tokio::test]
    async fn a_server_that_asks_for_what_is_not_carried_is_refused() {
        let sign_in = sign_in();
        for (allowed, request, expected) in [
            (None, SignInRequest::Pending, SignInDisabled),
            (
                Some(&sign_in),
                SignInRequest::Refused(PageRefusal::Method),
                SignInUnsupported,
            ),
            (
                Some(&sign_in),
                SignInRequest::Refused(PageRefusal::Scheme),
                SignInPageRefused,
            ),
        ] {
            let (mut held, mut gate) = (Held::default(), Fake::default());
            let mut attempt = attempt(allowed, &mut held, &mut gate);
            assert_eq!(attempt.wait(request).await, Err(expected));
        }
    }

    #[tokio::test]
    async fn every_end_closes_the_window_and_a_window_that_stays_is_the_failure() {
        for (was_held, code, stays, expected) in [
            (true, AuthenticationRejected, false, SignInRejected),
            (false, AuthenticationRejected, false, AuthenticationRejected),
            (true, Transport, false, Transport),
            (true, Transport, true, PolicyVerificationFailed),
        ] {
            let (sign_in, mut held, mut gate) = (sign_in(), Held::default(), Fake::default());
            if stays {
                gate.fails = Some(("close", PolicyVerificationFailed));
            }
            let mut attempt = attempt(Some(&sign_in), &mut held, &mut gate);
            if was_held {
                attempt.wait(page()).await.unwrap();
            }
            assert_eq!(attempt.end::<()>(Err(code)).await, Err(expected));
            assert!(!sign_in.waiting() && !held.ever());
            assert_eq!(gate.steps.last(), Some(&"close"));
        }
        // A verified tunnel does not hide it either.
        let (mut held, mut gate) = (Held::default(), Fake::default());
        gate.fails = Some(("close", ProtectionLost));
        let mut attempt = attempt(None, &mut held, &mut gate);
        assert_eq!(attempt.end(Ok(())).await, Err(ProtectionLost));
    }
}

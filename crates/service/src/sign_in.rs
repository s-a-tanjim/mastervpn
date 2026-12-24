//! One connection's web sign-in, shared by its engine, which learns the page
//! and opens the window, and the executor, which shows it and passes on that
//! the user wants it opened. The macOS engine refuses the sign-in.
#![cfg_attr(target_os = "macos", allow(dead_code))]
use crate::{Account, clock::boot_time, executor::Error};
use mastervpn_core::{
    connection::{
        ControlError,
        model::{FailureCode, WebSignInStatus},
    },
    domain::DomainPattern,
    openvpn::web_sign_in::{MAX_WINDOW, ProviderError, SignInPage, covers, providers},
};
use std::{
    sync::{Mutex, MutexGuard, OnceLock, PoisonError},
    time::Duration,
};
use tokio::sync::{Notify, oneshot};

/// A server names the page at once after it says to wait.
pub(crate) const PAGE_WAIT: Duration = Duration::from_secs(10);

type Reply = oneshot::Sender<Result<SignInPage, Error>>;

pub(crate) struct SignIn {
    /// Who started the session. Only that user approves a host for it, and only
    /// they get the page's address, which can hold a one-time code.
    user: OnceLock<Account>,
    /// The profile's sites.
    sites: Vec<DomainPattern>,
    /// The longest a sign-in may take, and how long one does when the server
    /// does not say.
    limit: Duration,
    usual: Duration,
    waiting: Mutex<Option<Waiting>>,
    /// Tells the executor that the window opened, so Status says so at once.
    window: Notify,
}

struct Waiting {
    page: SignInPage,
    /// By [`crate::clock::boot_time`], which counts while the computer sleeps.
    ends: Duration,
    open: bool,
    asked: Option<Reply>,
}

/// What a window lets through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sites {
    /// The page's host, and no name under it.
    pub host: String,
    /// The profile's sites.
    pub listed: Vec<DomainPattern>,
}

impl Sites {
    pub fn cover(&self, name: &str) -> bool {
        name == self.host || self.listed.iter().any(|site| covers(site, name))
    }
    /// The domains whose lookups the window takes; it answers fewer. The
    /// system's resolver asks only the link with the longest one, so those
    /// the local network advertised below a listed site are taken as well.
    #[cfg_attr(windows, allow(dead_code))]
    pub fn domains(&self, advertised: &[String]) -> Vec<String> {
        let mut domains: Vec<String> = self.listed.iter().map(|site| site.name().into()).collect();
        domains.push(self.host.clone());
        let advertised = advertised.iter().map(|name| name.to_ascii_lowercase());
        domains.extend(advertised.filter(|name| self.cover(name)));
        let mut seen = std::collections::BTreeSet::new();
        domains.retain(|name| seen.insert(name.clone()));
        domains
    }
}

/// The user wants the page opened.
pub(crate) struct Request {
    /// It is open already.
    #[cfg_attr(windows, allow(dead_code))]
    pub open: bool,
    pub sites: Sites,
    pub ends: Duration,
    pub reply: Reply,
}

impl SignIn {
    /// `attempt` is how long the engine waits when the server does not say.
    /// Like the engine, half the time between key renewals is the most.
    pub fn new(
        sites: &[String],
        attempt: Duration,
        renegotiate_seconds: Option<u32>,
    ) -> Result<Self, ProviderError> {
        let renewal = renegotiate_seconds
            .filter(|seconds| *seconds > 0)
            .map_or(MAX_WINDOW, |seconds| {
                Duration::from_secs(u64::from(seconds) / 2)
            });
        let limit = MAX_WINDOW.min(renewal);
        Ok(Self {
            user: OnceLock::new(),
            sites: providers(sites)?,
            limit,
            usual: attempt.min(limit),
            waiting: Mutex::default(),
            window: Notify::new(),
        })
    }

    /// Set once, when the session is requested.
    pub fn started_by(&self, user: impl Into<Account>) {
        let _ = self.user.set(user.into());
    }

    fn state(&self) -> MutexGuard<'_, Option<Waiting>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn covered(&self, host: &str) -> bool {
        self.sites.iter().any(|site| covers(site, host))
    }

    /// `None` when the clock cannot be read.
    pub fn begin(&self, page: SignInPage, timeout: Option<Duration>) -> Option<()> {
        let ends = boot_time()? + timeout.unwrap_or(self.usual).min(self.limit);
        *self.state() = Some(Waiting {
            page,
            ends,
            open: false,
            asked: None,
        });
        Some(())
    }

    pub fn waiting(&self) -> bool {
        self.state().is_some()
    }

    pub fn expired(&self) -> bool {
        self.state()
            .as_ref()
            .is_some_and(|waiting| waiting.remaining().is_zero())
    }

    /// As if the computer had slept for `time`.
    #[cfg(test)]
    pub fn sleep(&self, time: Duration) {
        if let Some(waiting) = self.state().as_mut() {
            waiting.ends = waiting.ends.saturating_sub(time);
        }
    }

    /// Whoever still waits for the page is told the sign-in is gone.
    pub fn end(&self) {
        *self.state() = None;
    }

    pub fn status(&self) -> Option<WebSignInStatus> {
        self.state().as_ref().map(|waiting| WebSignInStatus {
            host: waiting.page.host().to_owned(),
            remaining_seconds: u32::try_from(waiting.remaining().as_secs()).unwrap_or(u32::MAX),
            site_count: u32::try_from(self.sites.len()).unwrap_or(u32::MAX),
            needs_approval: !waiting.open && !self.covered(waiting.page.host()),
            open: waiting.open,
        })
    }

    /// `user` asks for the page on `host`. The engine answers through `reply`
    /// once the window is open.
    pub fn ask(&self, user: impl Into<Account>, host: &str, approve: bool, reply: Reply) {
        let user = user.into();
        let refusal = match self.state().as_mut() {
            _ if self.user.get() != Some(&user) => Error::Control(ControlError::PermissionDenied),
            Some(waiting) if waiting.page.host() == host => {
                if waiting.open || approve || self.covered(host) {
                    waiting.asked = Some(reply);
                    return;
                }
                Error::SignInNotApproved
            }
            // Nothing waits, or it is another page than the user saw.
            _ => Error::Control(ControlError::StaleChallenge),
        };
        let _ = reply.send(Err(refusal));
    }

    pub fn requested(&self) -> Option<Request> {
        let mut state = self.state();
        let waiting = state.as_mut()?;
        let reply = waiting.asked.take()?;
        Some(Request {
            open: waiting.open,
            sites: Sites {
                host: waiting.page.host().to_owned(),
                listed: self.sites.clone(),
            },
            ends: waiting.ends,
            reply,
        })
    }

    /// Returns when a window opened since the last call.
    pub async fn window_opened(&self) {
        self.window.notified().await
    }

    pub fn opened(&self, reply: Reply) {
        if let Some(waiting) = self.state().as_mut() {
            waiting.open = true;
            self.window.notify_one();
            let _ = reply.send(Ok(waiting.page.clone()));
        }
    }
}

/// What an attempt that ended with `code` after the sign-in's end failed of.
/// The user was too late, whatever the server or the engine said since; only a
/// guard or a cleanup that failed matters more.
pub(crate) fn late(code: FailureCode) -> FailureCode {
    match code {
        FailureCode::PolicyVerificationFailed
        | FailureCode::ProtectionLost
        | FailureCode::CleanupIncomplete => code,
        _ => FailureCode::SignInTimedOut,
    }
}

impl Waiting {
    /// Nothing is left when the clock cannot be read.
    fn remaining(&self) -> Duration {
        boot_time().map_or(Duration::ZERO, |now| self.ends.saturating_sub(now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_site_is_one_host_and_a_wildcard_the_names_under_it() {
        let listed = ["login.example.com", "*.idp.example"].map(String::from);
        let sites = Sites {
            host: "page.example.net".into(),
            listed: providers(&listed).unwrap(),
        };
        let sign_in = SignIn::new(&listed, Duration::from_secs(60), None).unwrap();
        for (name, listed) in [
            ("login.example.com", true),
            ("evil.login.example.com", false),
            ("example.com", false),
            ("a.idp.example", true),
            ("idp.example", false),
        ] {
            assert_eq!(sites.cover(name), listed, "{name}");
            assert_eq!(sign_in.covered(name), listed, "{name}");
        }
        assert!(sites.cover("page.example.net") && !sites.cover("a.page.example.net"));
    }

    /// The user SID of account `rid` in the domain or computer `authority`.
    fn sid(authority: u32, rid: u32) -> Account {
        let mut bytes = vec![1, 5, 0, 0, 0, 0, 0, 5];
        for part in [21, authority, 2, 3, rid] {
            bytes.extend(part.to_le_bytes());
        }
        Account::Sid(crate::Sid::new(&bytes).unwrap())
    }

    /// A local account and a domain's can end in the same number.
    #[test]
    fn an_account_that_shares_the_last_part_of_the_sid_is_another_user() {
        let (local, domain) = (sid(1, 1001), sid(9, 1001));
        for (starter, others) in [
            (local, [domain, Account::Uid(1001), sid(1, 1002)]),
            (domain, [local, Account::Uid(1001), sid(9, 1002)]),
        ] {
            let sign_in =
                SignIn::new(&["login.example.com".into()], Duration::from_secs(60), None).unwrap();
            sign_in.started_by(starter);
            let page = SignInPage::from_url("https://login.example.com/start").unwrap();
            sign_in.begin(page, None).unwrap();
            for other in others {
                let (reply, mut answer) = oneshot::channel();
                sign_in.ask(other, "login.example.com", true, reply);
                assert!(matches!(
                    answer.try_recv(),
                    Ok(Err(Error::Control(ControlError::PermissionDenied)))
                ));
                assert!(sign_in.requested().is_none());
            }
            let (reply, _answer) = oneshot::channel();
            sign_in.ask(starter, "login.example.com", false, reply);
            assert!(sign_in.requested().is_some());
        }
    }

    #[test]
    fn the_local_networks_domains_are_taken_only_below_a_listed_site() {
        let sites = Sites {
            host: "login.example.com".into(),
            listed: providers(&["*.idp.example".into()]).unwrap(),
        };
        let advertised = [
            "CDN.idp.example",
            "example.com",
            "sub.login.example.com",
            "example",
            "login.example.com",
        ]
        .map(String::from);
        assert_eq!(
            sites.domains(&advertised),
            ["idp.example", "login.example.com", "cdn.idp.example"]
        );
    }
}

//! What an OpenVPN attempt does next while its server may hold it for a web
//! sign-in: decided here for the Windows and macOS engines, which carry it
//! out. Linux decides the same in `wireguard/openvpn/session/web_sign_in.rs`.
//!
//! The engine asks [`step`] on every look at an attempt that is not up yet,
//! with a [`Standing`] read just before: time passes while a step is carried
//! out, and nothing may open late. Two things stay with the engine:
//!
//! - While [`SignIn::waiting`], the attempt's own time limit does not run; it
//!   starts anew when the sign-in ends.
//! - Once the server has held the attempt, the engine's latest event can still
//!   be the request for this sign-in, which is then no failure.
#![allow(
    dead_code,
    reason = "the Windows and macOS engines refuse a web sign-in so far"
)]
use crate::sign_in::{SignIn, late};
use mastervpn_core::{
    connection::model::FailureCode,
    openvpn::web_sign_in::{PageRefusal, SignInRequest},
};
use std::time::Duration;

/// A server names the page at once after it says to wait.
pub(crate) const PAGE_WAIT: Duration = Duration::from_secs(10);

/// What happened to the attempt.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Event<'a> {
    /// The server holds it, and this is what it asks for.
    Held(&'a SignInRequest),
    /// The user wants the page opened ([`SignIn::requested`]).
    Asked,
    /// The server holds it no longer and goes on to the tunnel.
    Released,
    /// It is over: the server or the engine ended it, a check of ours failed,
    /// or the user disconnected.
    Ended(FailureCode),
}

/// How far the server's page has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Page {
    /// None waits for the user.
    Absent,
    /// Status shows its host; the guard is the ordinary one.
    Shown,
    /// The user has it, and the guard lets its sites out.
    Open,
}

/// Where the attempt stands.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Standing {
    /// The profile allows a web sign-in.
    pub allowed: bool,
    /// How long ago the server first held the attempt, also once it no longer
    /// does; `None` if it never did.
    pub held: Option<Duration>,
    pub page: Page,
    /// The user has had their time.
    pub expired: bool,
}

impl Standing {
    pub fn of(sign_in: Option<&SignIn>, held: Option<Duration>) -> Self {
        Self {
            allowed: sign_in.is_some(),
            held,
            page: match sign_in.and_then(SignIn::status) {
                None => Page::Absent,
                Some(status) if status.open => Page::Open,
                Some(_) => Page::Shown,
            },
            expired: sign_in.is_some_and(SignIn::expired),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Look again.
    Wait,
    /// Show the page ([`SignIn::begin`]).
    Show,
    /// From a verified blocking guard, open the window and verify the guard
    /// again; only then hand out the page ([`SignIn::opened`]).
    Open,
    /// Hand out the page again; its window is open.
    Answer,
    /// No sign-in is in the way of the tunnel.
    Proceed,
    /// End the sign-in ([`SignIn::end`]), close its window and verify the
    /// ordinary guard; only then go on to the tunnel.
    Close,
    /// Close as for [`Step::Close`], then fail with this code, or with
    /// `PolicyVerificationFailed` if the window does not close.
    End(FailureCode),
}

pub(crate) fn step(at: Standing, event: Event<'_>) -> Step {
    if at.expired {
        return Step::End(match event {
            Event::Ended(code) => late(code),
            _ => FailureCode::SignInTimedOut,
        });
    }
    match event {
        Event::Held(_) if !at.allowed => Step::End(FailureCode::SignInDisabled),
        Event::Held(SignInRequest::None | SignInRequest::Pending) => {
            if at.held.is_some_and(|held| held >= PAGE_WAIT) {
                Step::End(FailureCode::SignInUnsupported)
            } else {
                Step::Wait
            }
        }
        Event::Held(SignInRequest::Refused(PageRefusal::Method | PageRefusal::Mode)) => {
            Step::End(FailureCode::SignInUnsupported)
        }
        Event::Held(SignInRequest::Refused(_)) => Step::End(FailureCode::SignInPageRefused),
        Event::Held(SignInRequest::Page { .. }) => match at.page {
            Page::Absent => Step::Show,
            // One page per sign-in: another changes nothing.
            Page::Shown | Page::Open => Step::Wait,
        },
        Event::Asked => match at.page {
            Page::Absent => Step::Wait,
            Page::Shown => Step::Open,
            Page::Open => Step::Answer,
        },
        Event::Released => match at.page {
            Page::Absent => Step::Proceed,
            Page::Shown | Page::Open => Step::Close,
        },
        Event::Ended(FailureCode::AuthenticationRejected) if at.held.is_some() => {
            Step::End(FailureCode::SignInRejected)
        }
        Event::Ended(code) => Step::End(code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::openvpn::{abi::SignInOffer, web_sign_in::SignInPage};
    use tokio::sync::oneshot;

    const URL: &str = "https://login.example.com/start?code=synthetic";
    const LINUX: &str = include_str!("wireguard/openvpn/session/web_sign_in.rs");

    fn secs(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    /// The server's words as the engine hands them over.
    fn asks(request: &str) -> SignInRequest {
        let mut offer = SignInOffer {
            state: if request.is_empty() { 1 } else { 2 },
            timeout_seconds: 60,
            length: request.len() as u32,
            ..Default::default()
        };
        offer.text[..request.len()].copy_from_slice(request.as_bytes());
        SignInRequest::read(&offer).unwrap()
    }

    fn page() -> SignInRequest {
        asks(&format!("WEB_AUTH::{URL}"))
    }

    fn at(page: Page, held: u64, expired: bool) -> Standing {
        Standing {
            allowed: true,
            held: Some(secs(held)),
            page,
            expired,
        }
    }

    #[test]
    fn linux_waits_as_long_for_a_page() {
        let seconds = PAGE_WAIT.as_secs();
        let line = format!("const PAGE_WAIT: Duration = Duration::from_secs({seconds});");
        assert!(LINUX.contains(&line));
    }

    /// The cases of `wireguard/openvpn/tests/web_sign_in.rs`, with what the
    /// Linux engine does in each.
    #[test]
    fn each_case_of_the_linux_tests_ends_the_same() {
        use FailureCode::*;
        use Page::*;
        let disabled = Standing {
            allowed: false,
            ..at(Absent, 0, false)
        };
        let (named, pending) = (page(), asks(""));
        // The page goes away; the engine reads an empty record.
        let gone = SignInRequest::None;
        // every_other_ending_has_its_reason_closes_the_window_and_is_not_repeated
        assert_eq!(
            step(disabled, Event::Held(&named)),
            Step::End(SignInDisabled)
        );
        for (request, expected) in [
            ("CR_TEXT:R,E:Code".to_owned(), SignInUnsupported),
            (format!("WEB_AUTH:hidden:{URL}"), SignInUnsupported),
            ("OPEN_URL:http://example.com/".into(), SignInPageRefused),
            ("OPEN_URL:https://192.0.2.1/".into(), SignInPageRefused),
        ] {
            let request = asks(&request);
            let step = step(at(Absent, 0, false), Event::Held(&request));
            assert_eq!(step, Step::End(expected), "{request:?}");
        }
        for (standing, event, expected) in [
            // The page arrives, is shown once, and waits for the user.
            (at(Absent, 0, false), Event::Held(&pending), Step::Wait),
            (at(Absent, 0, false), Event::Held(&named), Step::Show),
            (at(Shown, 30, false), Event::Held(&named), Step::Wait),
            (at(Open, 30, false), Event::Held(&named), Step::Wait),
            // a_page_opens_only_for_its_owner_its_host_and_an_approved_site
            (at(Shown, 1, false), Event::Asked, Step::Open),
            (at(Open, 1, false), Event::Asked, Step::Answer),
            // the_tunnel_follows_a_finished_sign_in_once_the_window_is_closed
            (at(Open, 5, false), Event::Released, Step::Close),
            (at(Shown, 5, false), Event::Released, Step::Close),
            (at(Absent, 5, false), Event::Released, Step::Proceed),
            // The engine's or the server's end, with the window open.
            (
                at(Open, 1, false),
                Event::Ended(SignInTimedOut),
                Step::End(SignInTimedOut),
            ),
            (
                at(Open, 1, false),
                Event::Ended(SignInRejected),
                Step::End(SignInRejected),
            ),
            (
                at(Open, 1, false),
                Event::Ended(AuthenticationRejected),
                Step::End(SignInRejected),
            ),
            // after_its_end_a_sign_in_timed_out_whatever_the_server_said
            (
                at(Open, 72, true),
                Event::Held(&gone),
                Step::End(SignInTimedOut),
            ),
            (
                at(Open, 72, true),
                Event::Ended(AuthenticationRejected),
                Step::End(SignInTimedOut),
            ),
            (
                at(Open, 72, true),
                Event::Ended(SignInRejected),
                Step::End(SignInTimedOut),
            ),
            (
                at(Open, 72, true),
                Event::Released,
                Step::End(SignInTimedOut),
            ),
            (
                at(Open, 11, false),
                Event::Held(&gone),
                Step::End(SignInUnsupported),
            ),
            (
                at(Open, 41, false),
                Event::Ended(AuthenticationRejected),
                Step::End(SignInRejected),
            ),
            // a_window_ends_when_the_computer_wakes_too_late_or_another_vpn_takes_every_name
            (
                at(Open, 3660, true),
                Event::Held(&named),
                Step::End(SignInTimedOut),
            ),
            (
                at(Open, 1, false),
                Event::Ended(OtherDns),
                Step::End(OtherDns),
            ),
            // a_disconnect_or_a_stop_closes_an_open_window
            (
                at(Open, 1, false),
                Event::Ended(Transport),
                Step::End(Transport),
            ),
            // The user asked in time and the window would open late.
            (at(Shown, 72, true), Event::Asked, Step::End(SignInTimedOut)),
            // Refused after the window closed: still the sign-in's answer.
            (
                at(Absent, 90, false),
                Event::Ended(AuthenticationRejected),
                Step::End(SignInRejected),
            ),
        ] {
            assert_eq!(step(standing, event), expected, "{standing:?} {event:?}");
        }
        // Without a web sign-in a rejection is an ordinary one.
        let never = Standing {
            held: None,
            ..at(Absent, 0, false)
        };
        let rejected = step(never, Event::Ended(AuthenticationRejected));
        assert_eq!(rejected, Step::End(AuthenticationRejected));
    }

    #[test]
    fn a_page_has_until_the_page_wait_and_not_longer() {
        let just_before = Standing {
            held: Some(PAGE_WAIT - Duration::from_millis(1)),
            ..at(Page::Absent, 0, false)
        };
        for request in [SignInRequest::None, SignInRequest::Pending] {
            assert_eq!(step(just_before, Event::Held(&request)), Step::Wait);
            assert_eq!(
                step(
                    at(Page::Absent, PAGE_WAIT.as_secs(), false),
                    Event::Held(&request)
                ),
                Step::End(FailureCode::SignInUnsupported)
            );
        }
        // A page that comes at the last moment counts.
        let late_page = at(Page::Absent, PAGE_WAIT.as_secs(), false);
        assert_eq!(step(late_page, Event::Held(&page())), Step::Show);
    }

    /// Every combination: what may never happen, whatever the state.
    #[test]
    fn nothing_opens_unasked_or_late_and_no_window_stays_beside_a_tunnel() {
        use PageRefusal::*;
        let mut requests = vec![SignInRequest::None, SignInRequest::Pending, page()];
        requests.extend(
            [
                Method, Mode, Length, Characters, Scheme, UserInfo, Host, Port,
            ]
            .map(SignInRequest::Refused),
        );
        let mut events = vec![Event::Asked, Event::Released];
        events.extend(requests.iter().map(Event::Held));
        let kept = [
            FailureCode::PolicyVerificationFailed,
            FailureCode::ProtectionLost,
            FailureCode::CleanupIncomplete,
        ];
        let codes = [
            FailureCode::AuthenticationRejected,
            FailureCode::SignInRejected,
            FailureCode::SignInTimedOut,
            FailureCode::OtherDns,
            FailureCode::Transport,
            FailureCode::ControllerStopped,
        ];
        events.extend(kept.iter().chain(&codes).copied().map(Event::Ended));
        for allowed in [true, false] {
            for held in [None, Some(secs(0)), Some(PAGE_WAIT), Some(secs(3600))] {
                for page in [Page::Absent, Page::Shown, Page::Open] {
                    for expired in [true, false] {
                        for event in &events {
                            let at = Standing {
                                allowed,
                                held,
                                page,
                                expired,
                            };
                            let step = step(at, *event);
                            let case = format!("{at:?} {event:?} {step:?}");
                            let ends = matches!(step, Step::End(_));
                            assert!(ends || !expired, "{case}");
                            if let Event::Ended(code) = event {
                                assert!(ends, "{case}");
                                // A guard or cleanup that failed is never hidden.
                                if kept.contains(code) {
                                    assert_eq!(step, Step::End(*code), "{case}");
                                }
                            }
                            match step {
                                Step::Show => assert!(
                                    allowed
                                        && page == Page::Absent
                                        && matches!(event, Event::Held(SignInRequest::Page { .. })),
                                    "{case}"
                                ),
                                Step::Open | Step::Answer => {
                                    assert!(matches!(event, Event::Asked), "{case}");
                                    assert_eq!(step == Step::Answer, page == Page::Open, "{case}");
                                }
                                Step::Proceed | Step::Close => {
                                    assert!(matches!(event, Event::Released), "{case}");
                                    assert_eq!(
                                        step == Step::Proceed,
                                        page == Page::Absent,
                                        "{case}"
                                    );
                                }
                                Step::Wait | Step::End(_) => {}
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_standing_follows_the_sign_in() {
        let read = |sign_in: &SignIn| {
            let at = Standing::of(Some(sign_in), Some(Duration::ZERO));
            assert!(at.allowed);
            (at.page, at.expired)
        };
        assert!(!Standing::of(None, None).allowed);
        let sign_in = SignIn::new(&["login.example.com".into()], secs(60), None).unwrap();
        sign_in.started_by(1000);
        assert_eq!(read(&sign_in), (Page::Absent, false));
        sign_in.begin(SignInPage::from_url(URL).unwrap(), None);
        assert_eq!(read(&sign_in), (Page::Shown, false));
        let (reply, mut answer) = oneshot::channel();
        sign_in.ask(1000, "login.example.com", false, reply);
        // Asking opens nothing by itself.
        assert_eq!(read(&sign_in), (Page::Shown, false));
        sign_in.opened(sign_in.requested().unwrap().reply);
        assert_eq!(answer.try_recv().unwrap().unwrap().url(), URL);
        assert_eq!(read(&sign_in), (Page::Open, false));
        sign_in.sleep(secs(60));
        assert_eq!(read(&sign_in), (Page::Open, true));
        sign_in.end();
        assert_eq!(read(&sign_in), (Page::Absent, false));
    }
}

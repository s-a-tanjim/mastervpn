use super::super::controller::ControllerPlatform;
use super::session::phase;
use super::*;
use crate::wireguard::tests::no_window_outlives_its_attempt;
use crate::{
    executor::{Error, Executor, Handle},
    sign_in::SignIn,
};
use mastervpn_core::{
    connection::{
        ControlError,
        model::{
            ConnectionPhase, ConnectionSnapshot, FailureCode, ProtectionMode, ProtectionState,
            WebSignInStatus,
        },
    },
    model::OpenVpnWebSignIn,
    openvpn::web_sign_in::SignInPage,
};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// Under shared access, no user's. Sessions here are started by 1000.
const OWNER: u32 = crate::SHARED_OWNER;
const URL: &str = "https://login.example.com/start?code=synthetic";

fn asks(request: &str, timeout_seconds: u32) -> SignInOffer {
    let mut offer = SignInOffer {
        state: if request.is_empty() { 1 } else { 2 },
        timeout_seconds,
        length: request.len() as u32,
        ..Default::default()
    };
    offer.text[..request.len()].copy_from_slice(request.as_bytes());
    offer
}

fn allowing(sites: Option<&[&str]>) -> Configuration {
    Configuration::parse(mastervpn_ipc::OpenVpnInput {
        source: include_str!("../../../../../../experiments/openvpn/fixture.ovpn")
            .replace("proto udp", "proto tcp-client")
            .into(),
        web_sign_in: sites.map(|sites| OpenVpnWebSignIn {
            sites: sites.iter().map(ToString::to_string).collect(),
        }),
        ..serde_json::from_value(serde_json::json!({
            "source": "", "remote": 0, "destinations": ["0.0.0.0/0", "::/0"],
            "username": "synthetic-user", "password": "synthetic-password"
        }))
        .unwrap()
    })
    .unwrap()
}

struct Attempt {
    handle: Handle<Configuration>,
    engine: Rc<RefCell<Observed>>,
    /// The names of the open window.
    window: Arc<Mutex<Option<Vec<String>>>>,
    sign_in: Option<Arc<SignIn>>,
    /// Another VPN answers every name.
    other_dns: Arc<AtomicBool>,
}

impl Attempt {
    fn session(&self) -> String {
        self.handle
            .snapshots
            .borrow()
            .session
            .as_ref()
            .unwrap()
            .id
            .clone()
    }
    async fn waiting(&self) -> WebSignInStatus {
        let mut snapshots = self.handle.snapshots.clone();
        let snapshot = snapshots.wait_for(|snapshot| snapshot.web_sign_in.is_some());
        let snapshot = tokio::time::timeout(Duration::from_secs(5), snapshot).await;
        snapshot.unwrap().unwrap().web_sign_in.clone().unwrap()
    }
    async fn open(&self, uid: u32, host: &str, approve: bool) -> Result<SignInPage, Error> {
        self.handle
            .open_sign_in(OWNER, uid, self.session(), host.into(), approve)
            .await
    }
    fn names(&self) -> Option<Vec<String>> {
        self.window.lock().unwrap().clone()
    }
    async fn failed(&self) -> Option<FailureCode> {
        phase(&self.handle, ConnectionPhase::Failed).await;
        let snapshot = self.handle.snapshots.borrow().clone();
        assert_eq!(snapshot.web_sign_in, None);
        assert_eq!(self.names(), None);
        snapshot.failure
    }
}

/// Runs `controls` over an attempt the server holds with `offer`, then
/// disconnects.
async fn held(sites: Option<&[&str]>, offer: SignInOffer, controls: impl AsyncFnOnce(&Attempt)) {
    let directory = Directory::new();
    let last = until_stopped(&directory, sites, offer, async |attempt| {
        controls(attempt).await;
        attempt
            .handle
            .disconnect(OWNER, attempt.session())
            .await
            .unwrap();
        phase(&attempt.handle, ConnectionPhase::Disconnected).await;
        assert_eq!(attempt.names(), None);
    })
    .await;
    assert_eq!(last.protection, ProtectionState::Off);
    assert!(!directory.path.join("device.json").exists());
}

/// Runs `controls` over an attempt the server holds with `offer`, then stops
/// the controller.
async fn until_stopped(
    directory: &Directory,
    sites: Option<&[&str]>,
    offer: SignInOffer,
    controls: impl AsyncFnOnce(&Attempt),
) -> ConnectionSnapshot {
    let (host, engine, _cancel) = fixture(directory);
    engine.borrow_mut().auth_state = 3;
    engine.borrow_mut().snapshot.event = 2;
    engine.borrow_mut().sign_in = offer;
    let window = host.backend.sign_in.clone();
    let other_dns = host.backend.other_dns.clone();
    let configuration = allowing(sites);
    if let Some(sign_in) = configuration.sign_in() {
        sign_in.started_by(1000);
    }
    // A web sign-in is never repeated without the user.
    let platform = super::super::session::Session::new(host, OWNER, |_: &Configuration| {
        panic!("a second attempt")
    });
    let (handle, executor) = Executor::new(OWNER, platform).unwrap();
    let watched = no_window_outlives_its_attempt(handle.snapshots.clone(), window.clone());
    let attempt = Attempt {
        handle,
        engine,
        window,
        sign_in: configuration.sign_in().cloned(),
        other_dns,
    };
    let run = async {
        attempt
            .handle
            .connect(
                OWNER,
                profile_ref(),
                ProtectionMode::WhileActive,
                configuration,
            )
            .await
            .unwrap();
        attempt.engine.borrow_mut().connect_on_tun = true;
        controls(&attempt).await;
        drop(attempt);
    };
    let (_, last, _) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(run, executor.run(), watched)
    })
    .await
    .unwrap();
    last
}

#[tokio::test]
async fn a_disconnect_or_a_stop_closes_an_open_window() {
    let opened = async |attempt: &Attempt| {
        attempt.waiting().await;
        let host = "login.example.com";
        attempt.open(1000, host, true).await.unwrap();
        assert!(attempt.names().is_some());
    };
    let offer = || asks(&format!("WEB_AUTH::{URL}"), 60);
    held(Some(&[]), offer(), opened).await;
    let directory = Directory::new();
    let last = until_stopped(&directory, Some(&[]), offer(), opened).await;
    assert_eq!(last.protection, ProtectionState::Blocking);
    assert_eq!(last.web_sign_in, None);
}

#[tokio::test]
async fn a_window_left_by_a_crash_is_closed_before_the_saved_session_is_shown() {
    let directory = Directory::new();
    let (mut host, _, _cancel) = fixture(&directory);
    host.prepare(OWNER, Uuid::new_v4(), &profile_ref())
        .await
        .unwrap();
    host.arm().await.unwrap();
    let backend = std::mem::take(&mut host.backend);
    drop(host);
    let window = backend.sign_in.clone();
    *window.lock().unwrap() = Some(vec!["login.example.com".into()]);
    let journal = Journal::open_transport(&directory.path).unwrap();
    let (platform, manager) = ControllerPlatform::new(
        OWNER,
        backend,
        journal,
        |_: &Configuration| -> Result<Engine, EngineError> { panic!("recovery starts nothing") },
    )
    .await
    .unwrap();
    let (handle, _executor) = Executor::with_manager(OWNER, platform, manager).unwrap();
    assert_eq!(
        handle.snapshots.borrow().phase,
        ConnectionPhase::Failed,
        "the executor has not run"
    );
    assert_eq!(*window.lock().unwrap(), None);
}

#[tokio::test]
async fn a_page_opens_only_for_its_owner_its_host_and_an_approved_site() {
    held(
        Some(&["*.idp.example"]),
        asks(&format!("WEB_AUTH::{URL}"), 60),
        async |attempt| {
            let status = attempt.waiting().await;
            assert_eq!(status.host, "login.example.com");
            assert!((1..=60).contains(&status.remaining_seconds));
            assert_eq!(status.site_count, 1);
            assert!(status.needs_approval && !status.open);
            assert_eq!(attempt.names(), None);
            let host = "login.example.com";
            for (uid, host, approve, refusal) in [
                (1001, host, true, "PermissionDenied"),
                (0, host, true, "PermissionDenied"),
                (OWNER, host, true, "PermissionDenied"),
                (1000, "other.example.com", true, "StaleChallenge"),
                (1000, host, false, "SignInNotApproved"),
            ] {
                let error = attempt.open(uid, host, approve).await.unwrap_err();
                assert!(format!("{error:?}").contains(refusal), "{error:?}");
                assert_eq!(attempt.names(), None);
            }
            assert!(matches!(
                attempt
                    .handle
                    .open_sign_in(OWNER, 1000, Uuid::new_v4().to_string(), host.into(), true)
                    .await,
                Err(Error::Control(ControlError::StaleSession))
            ));
            let page = attempt.open(1000, host, true).await.unwrap();
            assert_eq!(page.url(), URL);
            // Status says so once the caller has the page.
            let snapshot = attempt.handle.snapshots.borrow().clone();
            assert!(snapshot.web_sign_in.is_some_and(|status| status.open));
            assert_eq!(attempt.names().unwrap(), ["idp.example", host]);
            // Again: the same page, without another window or approval.
            attempt.open(1000, host, false).await.unwrap();
            let mut snapshots = attempt.handle.snapshots.clone();
            let open = |status: &WebSignInStatus| status.open && !status.needs_approval;
            snapshots
                .wait_for(|snapshot| snapshot.web_sign_in.as_ref().is_some_and(open))
                .await
                .unwrap();
            // The address, which can hold a one-time code, is never in Status.
            let snapshot = serde_json::to_string(&*attempt.handle.snapshots.borrow()).unwrap();
            assert!(!snapshot.contains("synthetic"));
        },
    )
    .await;
}

#[tokio::test]
async fn the_tunnel_follows_a_finished_sign_in_once_the_window_is_closed() {
    held(
        Some(&["*.example.com"]),
        asks(&format!("OPEN_URL:{URL}"), 60),
        async |attempt| {
            assert!(!attempt.waiting().await.needs_approval);
            attempt
                .open(1000, "login.example.com", false)
                .await
                .unwrap();
            // One listed name covers the host, and both stay in the window.
            assert_eq!(
                attempt.names().unwrap(),
                ["example.com", "login.example.com"]
            );
            {
                // The fake backend refuses a tunnel while the window is open.
                let mut engine = attempt.engine.borrow_mut();
                let target = configuration().target().unwrap();
                engine.tun_offer = tun_offer(&target);
                engine.auth_state = 0;
                engine.sign_in = SignInOffer::default();
            }
            phase(&attempt.handle, ConnectionPhase::Connected).await;
            assert_eq!(attempt.names(), None);
            assert_eq!(attempt.handle.snapshots.borrow().web_sign_in, None);
        },
    )
    .await;
}

#[tokio::test]
async fn every_other_ending_has_its_reason_closes_the_window_and_is_not_repeated() {
    for (sites, request, expected) in [
        (
            None,
            format!("WEB_AUTH::{URL}"),
            FailureCode::SignInDisabled,
        ),
        (
            Some(&[][..]),
            "CR_TEXT:R,E:Code".into(),
            FailureCode::SignInUnsupported,
        ),
        (
            Some(&[]),
            format!("WEB_AUTH:hidden:{URL}"),
            FailureCode::SignInUnsupported,
        ),
        (
            Some(&[]),
            "OPEN_URL:http://example.com/".into(),
            FailureCode::SignInPageRefused,
        ),
        (
            Some(&[]),
            "OPEN_URL:https://192.0.2.1/".into(),
            FailureCode::SignInPageRefused,
        ),
    ] {
        held(sites, asks(&request, 60), async |attempt| {
            assert_eq!(attempt.failed().await, Some(expected));
        })
        .await;
    }
    // The engine says the time is up, the server refuses, or our own limit
    // passes, all with the window open.
    for (failure, timeout, expected) in [
        (12, 60, FailureCode::SignInTimedOut),
        (13, 60, FailureCode::SignInRejected),
        (2, 60, FailureCode::SignInRejected),
        (0, 3, FailureCode::SignInTimedOut),
    ] {
        held(
            Some(&["*.example.com"]),
            asks(&format!("WEB_AUTH::{URL}"), timeout),
            async |attempt| {
                attempt.waiting().await;
                attempt
                    .open(1000, "login.example.com", false)
                    .await
                    .unwrap();
                if failure > 0 {
                    let mut engine = attempt.engine.borrow_mut();
                    engine.snapshot.failure = failure;
                    engine.snapshot.phase = 4;
                }
                assert_eq!(attempt.failed().await, Some(expected));
            },
        )
        .await;
    }
}

/// What the user finds after the computer slept past the end, or just not.
#[tokio::test(start_paused = true)]
async fn after_its_end_a_sign_in_timed_out_whatever_the_server_said() {
    enum Found {
        PageGone,
        PageGoneMeanwhile,
        Failure(u32),
        Accepted,
    }
    for (slept, found, expected) in [
        (61, Found::PageGone, FailureCode::SignInTimedOut),
        (0, Found::PageGoneMeanwhile, FailureCode::SignInTimedOut),
        (61, Found::Failure(2), FailureCode::SignInTimedOut),
        (61, Found::Failure(13), FailureCode::SignInTimedOut),
        (61, Found::Accepted, FailureCode::SignInTimedOut),
        (0, Found::PageGone, FailureCode::SignInUnsupported),
        (30, Found::Failure(2), FailureCode::SignInRejected),
        (30, Found::Failure(13), FailureCode::SignInRejected),
    ] {
        held(
            Some(&["*.example.com"]),
            asks(&format!("WEB_AUTH::{URL}"), 60),
            async |attempt| {
                attempt.waiting().await;
                attempt
                    .open(1000, "login.example.com", false)
                    .await
                    .unwrap();
                // The server names no other page for longer than we wait for one.
                tokio::time::advance(Duration::from_secs(11)).await;
                let sign_in = attempt.sign_in.clone().unwrap();
                sign_in.sleep(Duration::from_secs(slept));
                {
                    let mut engine = attempt.engine.borrow_mut();
                    match found {
                        Found::PageGone => engine.sign_in = SignInOffer::default(),
                        Found::PageGoneMeanwhile => engine.sleeps_through = Some(sign_in),
                        Found::Failure(code) => {
                            engine.snapshot.failure = code;
                            engine.snapshot.phase = 4;
                        }
                        Found::Accepted => {
                            let target = configuration().target().unwrap();
                            engine.tun_offer = tun_offer(&target);
                            engine.auth_state = 0;
                            engine.sign_in = SignInOffer::default();
                        }
                    }
                }
                assert_eq!(attempt.failed().await, Some(expected));
            },
        )
        .await;
    }
}

#[tokio::test]
async fn a_window_ends_when_the_computer_wakes_too_late_or_another_vpn_takes_every_name() {
    for slept in [true, false] {
        held(
            Some(&["*.example.com"]),
            asks(&format!("WEB_AUTH::{URL}"), 120),
            async |attempt| {
                attempt.waiting().await;
                attempt
                    .open(1000, "login.example.com", false)
                    .await
                    .unwrap();
                let expected = if slept {
                    let sign_in = attempt.sign_in.as_ref().unwrap();
                    sign_in.sleep(Duration::from_secs(60));
                    assert!(!sign_in.expired());
                    sign_in.sleep(Duration::from_secs(3600));
                    FailureCode::SignInTimedOut
                } else {
                    attempt.other_dns.store(true, Ordering::Relaxed);
                    FailureCode::OtherDns
                };
                assert_eq!(attempt.failed().await, Some(expected));
            },
        )
        .await;
    }
}

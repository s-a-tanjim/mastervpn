//! Real-ABI checks of the same owning Rust adapter used by the guarded lab.
use super::native::Native;
use mastervpn_core::openvpn::auth::{AuthState, AuthStatus};
use mastervpn_service::openvpn::{Configuration, ObservedEngine, TransportEngine};
use std::{
    ffi::c_void,
    time::{Duration, Instant},
};

// SAFETY, of every call here: the handle is live and owned by the test, or null
// where that is the case tested; buffers outlive the call; records are the ABI's.
unsafe extern "C" {
    fn mvp_ovpn_test_prepare_auth(handle: *mut c_void, fixture: u32) -> i32;
    fn mvp_ovpn_test_auth_credentials(handle: *mut c_void, fixture: u32) -> i32;
    fn mvp_ovpn_cancel(handle: *mut c_void) -> i32;
}
fn configuration(remote: u32, changed: bool, static_challenge: bool) -> Configuration {
    let mut source = format!(
        "{}\nremote 198.51.100.2 1194\n",
        include_str!("fixture.ovpn")
    );
    if changed {
        source.push_str("remote 198.51.100.3 1194\n");
    }
    if static_challenge {
        source.push_str("static-challenge 'Initial code' 0\n");
    }
    Configuration::parse(mastervpn_ipc::OpenVpnInput {
        dns: None,
        source: source.into(),
        remote: Some(remote),
        allow_bootstrap_dns: false,
        allow_legacy_crypto: false,
        destinations: vec!["0.0.0.0/0".into(), "::/0".into()],
        allow_lan: false,
        allow_incoming: false,
        other_vpns: Vec::new(),
        app_rules: None,
        apps: Vec::new(),
        username: "synthetic-user".to_owned().into(),
        password: "synthetic-password".to_owned().into(),
        response: if static_challenge {
            "initial-static-response".to_owned().into()
        } else {
            Default::default()
        },
        domains: None,
        allow_proxy_basic: false,
        web_sign_in: None,
        proxy_username: Default::default(),
        proxy_password: Default::default(),
    })
    .unwrap()
}
fn read(source: &mut Native) -> AuthStatus {
    AuthStatus::read(&source.auth_offer().unwrap()).unwrap()
}
fn begin(config: &Configuration, fixture: u32) -> Native {
    let mut source = Native::configured(config).unwrap();
    assert!(source.join_authentication(1).is_err());
    assert_eq!(
        unsafe { mvp_ovpn_test_prepare_auth(source.ptr().unwrap(), fixture) },
        0
    );
    source.start().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while source.snapshot().unwrap().phase == 1 {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(read(&mut source).state(), AuthState::Dynamic);
    source
}
pub(super) fn check() {
    let unresolved = Configuration::parse(mastervpn_ipc::OpenVpnInput {
        dns: None,
        source: format!(
            "{}static-challenge 'Code' 0\n",
            include_str!("fixture.ovpn").replace("198.51.100.1", "vpn.example.com")
        )
        .into(),
        remote: Some(0),
        allow_bootstrap_dns: true,
        allow_legacy_crypto: false,
        destinations: vec!["0.0.0.0/0".into(), "::/0".into()],
        allow_lan: false,
        allow_incoming: false,
        other_vpns: Vec::new(),
        app_rules: None,
        apps: Vec::new(),
        username: "synthetic-user".to_owned().into(),
        password: "synthetic-password".to_owned().into(),
        response: "synthetic-code".to_owned().into(),
        domains: None,
        allow_proxy_basic: false,
        web_sign_in: None,
        proxy_username: Default::default(),
        proxy_password: Default::default(),
    })
    .unwrap();
    assert!(Native::configured(&unresolved).is_err());
    assert_eq!(&*unresolved.take_response().unwrap(), "synthetic-code");
    // Through a proxy the server's name needs no lookup, and only the proxy is pinned.
    let proxied = |username: &str| {
        Configuration::parse(mastervpn_ipc::OpenVpnInput {
            dns: None,
            source: format!(
                "http-proxy 198.51.100.8 3128 auto-nct\n{}",
                include_str!("fixture.ovpn")
                    .replace("198.51.100.1", "vpn.example.com")
                    .replace("proto udp", "proto tcp")
            )
            .into(),
            remote: Some(0),
            allow_bootstrap_dns: false,
            allow_legacy_crypto: false,
            destinations: vec!["0.0.0.0/0".into(), "::/0".into()],
            allow_lan: false,
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
            username: "synthetic-user".to_owned().into(),
            password: "synthetic-password".to_owned().into(),
            response: Default::default(),
            domains: None,
            allow_proxy_basic: false,
            web_sign_in: None,
            proxy_username: username.to_owned().into(),
            proxy_password: "proxy-password".to_owned().into(),
        })
    };
    assert!(proxied("").is_err());
    let config = proxied("proxy-user").unwrap();
    assert_eq!(
        config.target().unwrap().address().to_string(),
        "198.51.100.8:3128"
    );
    assert_eq!(
        Native::configured(&config)
            .unwrap()
            .snapshot()
            .unwrap()
            .phase,
        0
    );
    let config = configuration(0, false, false);
    // The standalone numeric lab also uses this constructor directly.
    let mut direct = Native::new(
        config.profile(),
        &config.target().unwrap().to_abi(),
        config.username(),
        config.password(),
        "",
        false,
    )
    .unwrap();
    assert_eq!(direct.snapshot().unwrap().phase, 0);
    direct.stop_join();
    let mut running = Native::configured(&config).unwrap();
    assert_eq!(
        unsafe { mvp_ovpn_test_prepare_auth(running.ptr().unwrap(), 6) },
        0
    );
    running.start().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while read(&mut running).state() != AuthState::Dynamic {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    let generation = read(&mut running).generation();
    assert_eq!(running.snapshot().unwrap().phase, 1);
    assert!(running.join_authentication(generation).is_err());
    assert!(
        running
            .continue_authentication(&config, generation, "123456")
            .is_err()
    );
    assert_eq!(running.snapshot().unwrap().phase, 1);
    running.stop_join();
    for static_challenge in [false, true] {
        for fixture in [1, 2] {
            let config = configuration(0, false, static_challenge);
            let mut source = begin(&config, fixture);
            let status = read(&mut source);
            let generation = status.generation();
            let answer = if fixture == 1 { "123456" } else { "" };
            assert!(
                source
                    .continue_authentication(&config, generation, answer)
                    .is_err()
            );
            assert!(source.join_authentication(generation + 1).is_err());
            source.join_authentication(generation).unwrap();
            source.join_authentication(generation).unwrap();
            assert_eq!(read(&mut source).generation(), generation);
            assert!(
                source
                    .continue_authentication(
                        &configuration(1, false, static_challenge),
                        generation,
                        answer
                    )
                    .is_err()
            );
            assert!(
                source
                    .continue_authentication(
                        &configuration(0, true, static_challenge),
                        generation,
                        answer
                    )
                    .is_err()
            );
            assert!(
                source
                    .continue_authentication(&config, generation, "bad\0response")
                    .is_err()
            );
            assert!(
                source
                    .continue_authentication(&config, generation, &"x".repeat(4097))
                    .is_err()
            );
            if fixture == 1 {
                assert!(
                    source
                        .continue_authentication(&config, generation, "")
                        .is_err()
                );
            }
            let mut next = source
                .continue_authentication(&config, generation, answer)
                .unwrap();
            assert_eq!(next.snapshot().unwrap().phase, 0);
            assert_eq!(
                unsafe { mvp_ovpn_test_auth_credentials(next.ptr().unwrap(), fixture) },
                0
            );
            assert!(
                source
                    .continue_authentication(&config, generation, answer)
                    .is_err()
            );
            assert_eq!(read(&mut source).state(), AuthState::Consumed);
            if static_challenge {
                assert!(config.take_response().is_err());
            }
            source.stop_join();
            assert!(source.snapshot().is_err());
            next.start().unwrap();
            assert_eq!(next.snapshot().unwrap().phase, 1);
            next.stop_join();
        }
    }
    let config = configuration(0, false, false);
    let mut cancelled = begin(&config, 1);
    let generation = read(&mut cancelled).generation();
    cancelled.join_authentication(generation).unwrap();
    assert_eq!(unsafe { mvp_ovpn_cancel(cancelled.ptr().unwrap()) }, 0);
    assert!(
        cancelled
            .continue_authentication(&config, generation, "123456")
            .is_err()
    );
    assert_eq!(read(&mut cancelled).state(), AuthState::Cancelled);
    println!(
        "OpenVPN owning adapter: joined native continuations, endpoint/profile binding, static-response non-replay, and cancellation passed."
    );
}

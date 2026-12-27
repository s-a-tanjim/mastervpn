use super::*;
use mastervpn_core::config::parse_profile;
use std::sync::Mutex;

struct Fake {
    calls: Mutex<Vec<String>>,
    addresses: Vec<IpAddr>,
    cancel: Option<watch::Sender<bool>>,
}
impl Lookup for Fake {
    async fn addresses(&self, hostname: &str) -> Result<Vec<IpAddr>, EngineError> {
        self.calls.lock().unwrap().push(hostname.to_owned());
        if let Some(cancel) = &self.cancel {
            cancel.send_replace(true);
        }
        Ok(self.addresses.clone())
    }
}
fn config(host: &str) -> WireGuardConfig {
    parse_profile(
        include_str!("../../../../../tests/fixtures/wireguard-test.conf")
            .replace("vpn.example.com", host)
            .into(),
    )
    .unwrap()
    .wireguard
}

#[tokio::test]
async fn exact_names_and_ports_are_bound_and_numeric_profiles_need_no_lookup() {
    let lookup = Fake {
        calls: Mutex::new(vec![]),
        addresses: vec![
            "192.0.2.42".parse().unwrap(),
            "2001:db8::42".parse().unwrap(),
        ],
        cancel: None,
    };
    let (_sender, cancel) = watch::channel(false);
    let profile = config("vpn.example.com");
    let endpoints = resolve(&profile, &lookup, &cancel).await.unwrap();
    assert_eq!(
        endpoints,
        [SocketAddr::new(
            lookup.addresses[0],
            profile.peers()[0].endpoint().port()
        )]
    );
    assert_eq!(*lookup.calls.lock().unwrap(), ["vpn.example.com"]);
    lookup.calls.lock().unwrap().clear();
    let profile = config("192.0.2.7");
    assert_eq!(
        resolve(&profile, &lookup, &cancel).await.unwrap(),
        [profile.peers()[0].endpoint().socket_addr().unwrap()]
    );
    assert!(lookup.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn empty_oversized_and_unsafe_answers_never_produce_transport_endpoints() {
    let (_sender, cancel) = watch::channel(false);
    let mut responses = vec![vec![], vec!["192.0.2.42".parse().unwrap(); 65]];
    for bad in [
        "0.0.0.0",
        "127.0.0.1",
        "169.254.1.1",
        "255.255.255.255",
        "224.0.0.1",
        "::",
        "::1",
        "fe80::1",
        "ff02::1",
        "::ffff:192.0.2.42",
    ] {
        responses.push(vec!["192.0.2.42".parse().unwrap(), bad.parse().unwrap()]);
    }
    for addresses in responses {
        let lookup = Fake {
            calls: Mutex::new(vec![]),
            addresses,
            cancel: None,
        };
        assert!(
            resolve(&config("vpn.example.com"), &lookup, &cancel)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn cancellation_before_or_during_lookup_cannot_pin_an_answer() {
    for already_cancelled in [false, true] {
        let (sender, cancel) = watch::channel(already_cancelled);
        let lookup = Fake {
            calls: Mutex::new(vec![]),
            addresses: vec!["192.0.2.42".parse().unwrap()],
            cancel: Some(sender),
        };
        assert!(matches!(
            resolve(&config("vpn.example.com"), &lookup, &cancel).await,
            Err(EngineError::Cancelled)
        ));
        assert_eq!(
            lookup.calls.lock().unwrap().len(),
            usize::from(!already_cancelled)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_unresponsive_lookup_is_bounded() {
    struct Pending;
    impl Lookup for Pending {
        async fn addresses(&self, _: &str) -> Result<Vec<IpAddr>, EngineError> {
            std::future::pending().await
        }
    }
    let (_sender, cancel) = watch::channel(false);
    let start = tokio::time::Instant::now();
    assert!(matches!(
        resolve(&config("vpn.example.com"), &Pending, &cancel).await,
        Err(EngineError::DnsUnavailable)
    ));
    assert_eq!(tokio::time::Instant::now() - start, Duration::from_secs(5));
}

#[tokio::test]
async fn openvpn_uses_only_the_selected_name_and_first_compatible_family() {
    use mastervpn_core::openvpn::profile::OpenVpnProfile;
    let source = format!(
        "{}remote vpn.example.com 443 tcp6-client\n",
        include_str!("../../../../../experiments/openvpn/fixture.ovpn")
    );
    let profile = OpenVpnProfile::parse(source.into()).unwrap();
    let mut lookup = Fake {
        calls: Mutex::new(vec![]),
        addresses: vec![
            "192.0.2.42".parse().unwrap(),
            "2001:db8::42".parse().unwrap(),
        ],
        cancel: None,
    };
    let (_sender, cancel) = watch::channel(false);
    let target = resolve_remote(
        &profile.remotes()[1],
        profile.remotes()[1].endpoint().host(),
        &lookup,
        &cancel,
    )
    .await
    .unwrap();
    assert_eq!(target.address().to_string(), "[2001:db8::42]:443");
    assert_eq!(
        target.protocol(),
        mastervpn_core::openvpn::remote::TransportProtocol::Tcp
    );
    assert_eq!(*lookup.calls.lock().unwrap(), ["vpn.example.com"]);
    lookup.calls.lock().unwrap().clear();
    resolve_remote(
        &profile.remotes()[0],
        profile.remotes()[0].endpoint().host(),
        &lookup,
        &cancel,
    )
    .await
    .unwrap();
    assert!(lookup.calls.lock().unwrap().is_empty());
    lookup.addresses.pop();
    assert!(
        resolve_remote(
            &profile.remotes()[1],
            profile.remotes()[1].endpoint().host(),
            &lookup,
            &cancel
        )
        .await
        .is_err()
    );
    lookup.addresses = vec!["2001:db8::42".parse().unwrap(), "::1".parse().unwrap()];
    assert!(
        resolve_remote(
            &profile.remotes()[1],
            profile.remotes()[1].endpoint().host(),
            &lookup,
            &cancel
        )
        .await
        .is_err()
    );
}

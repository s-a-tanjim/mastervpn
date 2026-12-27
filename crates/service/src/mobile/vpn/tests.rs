use super::*;
use crate::mobile::tests::{FakeHost, networks};

const SESSION: Uuid = Uuid::from_u128(1);

fn vpn(host: &Arc<FakeHost>) -> (Vpn, watch::Receiver<Option<Uuid>>) {
    let (ended, sessions) = watch::channel(None);
    (Vpn::new(host.clone(), ended), sessions)
}

fn first() -> TunnelSettings {
    placeholder(&networks(&["10.0.0.0/8"]), Vec::new(), None)
}

fn second() -> TunnelSettings {
    TunnelSettings {
        addresses: networks(&["10.9.0.2/32"]),
        dns_servers: vec!["10.9.0.1".parse().unwrap()],
        mtu: 1400,
        ..first()
    }
}

#[test]
fn a_placeholder_has_an_address_and_a_dead_dns_server_for_each_family() {
    let of = |routes: &[&str]| placeholder(&networks(routes), networks(&["::/1"]), None);
    let ipv4 = of(&["0.0.0.0/0"]);
    assert_eq!(ipv4.addresses, networks(&["192.0.0.8/32"]));
    assert_eq!(ipv4.routes, networks(&["0.0.0.0/0"]));
    assert_eq!(ipv4.blocked, networks(&["::/1"]));
    let both = of(&["10.0.0.0/8", "2001:db8::/32"]);
    assert_eq!(
        both.addresses,
        networks(&["192.0.0.8/32", "fdb3:5c1e:9a47::1/128"])
    );
    for settings in [ipv4, both] {
        let addresses: Vec<IpAddr> = settings.addresses.iter().map(IpNet::addr).collect();
        assert_eq!(settings.dns_servers, addresses);
        // Enough for IPv6, on every system.
        assert_eq!(settings.mtu, 1280);
    }
}

#[tokio::test]
async fn settings_are_replaced_without_a_moment_between_and_only_if_they_differ() {
    let host = FakeHost::new();
    let (mut vpn, _) = vpn(&host);
    assert!(vpn.current().is_err());
    assert!(vpn.replace(second()).await.is_err(), "nothing is up");
    vpn.arm(SESSION, first()).await.unwrap();
    let apps = host.apps();
    vpn.replace(first()).await.unwrap();
    assert_eq!(host.system().established.len(), 1);

    vpn.replace(second()).await.unwrap();
    assert_eq!(*vpn.current().unwrap().1, second());
    // The first TUN was closed after the second was up.
    assert!(apps.send(b"closed").await.is_err());
    host.apps().send(b"open").await.unwrap();
    // Another attempt takes what is up.
    vpn.arm(SESSION, first()).await.unwrap();
    let kept = vpn.reconcile(false).await;
    assert_eq!(kept, Ok(ProtectionState::Blocking));
    let system = host.system();
    assert_eq!(system.established, [first(), second()]);
    assert_eq!(system.released, 0);
}

#[tokio::test]
async fn a_tun_in_use_is_not_replaced() {
    let host = FakeHost::new();
    let (mut vpn, _) = vpn(&host);
    vpn.arm(SESSION, first()).await.unwrap();
    let user = vpn.current().unwrap().0.clone();
    assert_eq!(vpn.replace(second()).await, Err(FailureCode::EngineFailed));
    assert_eq!(host.system().established.len(), 1);
    drop(user);
    assert_eq!(vpn.replace(second()).await, Ok(()));
}

#[tokio::test]
async fn after_a_refusal_the_system_says_what_is_in_force() {
    for (ends_vpn, left) in [
        (false, ProtectionState::Blocking),
        (true, ProtectionState::Off),
    ] {
        let host = FakeHost::new();
        host.system().refuses_after = Some(1);
        host.system().refusal_ends_vpn = ends_vpn;
        let (mut vpn, ended) = vpn(&host);
        vpn.arm(SESSION, first()).await.unwrap();
        let refused = vpn.replace(second()).await;
        assert_eq!(refused, Err(FailureCode::ProtectionLost));
        assert_eq!(vpn.is_up(), !ends_vpn);
        assert_eq!(vpn.reconcile(false).await, Ok(left));
        // The attempt failed: the user did not turn the VPN off.
        assert!(!ended.has_changed().unwrap());
    }
}

#[tokio::test]
async fn a_vpn_that_the_system_ended_is_told_to_the_controller() {
    let host = FakeHost::new();
    let (mut vpn, ended) = vpn(&host);
    vpn.arm(SESSION, first()).await.unwrap();
    host.system().applied = Some(second());
    assert_eq!(
        vpn.require_in_force().await,
        Err(FailureCode::ProtectionLost)
    );
    assert_eq!(vpn.reconcile(false).await, Ok(ProtectionState::Degraded));
    assert_eq!(*ended.borrow(), None);
    host.system().applied = None;
    assert_eq!(
        vpn.require_in_force().await,
        Err(FailureCode::ProtectionLost)
    );
    assert_eq!(*ended.borrow(), Some(SESSION));
    assert_eq!(vpn.reconcile(false).await, Ok(ProtectionState::Off));
}

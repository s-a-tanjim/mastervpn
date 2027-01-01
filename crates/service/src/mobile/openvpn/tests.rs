//! OpenVPN through the whole phone controller, on an engine that follows a
//! script. It stands behind the same table of C functions as the real one,
//! which `live.rs` runs.
use super::*;
use crate::{
    Controller,
    mobile::{
        names::tests::{a_tunnel_name_works, a_tunnel_names_ipv6, tunnel_names},
        tests::{ask, *},
    },
    openvpn_engine::{Handle, Info},
};
use fake::{Attempt, Late, Office, Step};
use pyxis_core::{
    app_rules::PackageRules,
    connection::model::ConnectionPhase,
    model::{DnsChoice, OpenVpnWebSignIn, Protocol, UnavailableProtocol, UnavailableReason},
    openvpn::abi,
};
use pyxis_ipc::{AppMode, Command, DomainSelection, ErrorCode, OpenVpnInput, Reply};
use std::net::IpAddr;

mod fake;
#[cfg(phone_openvpn)]
mod live;

const FIXTURE: &str = include_str!("../../../../../experiments/openvpn/fixture.ovpn");
/// What the script's server assigns.
const ADDRESS: &str = "10.9.0.2";
const DNS: &str = "192.0.2.53";
/// Behind the server.
const HOST: &str = "10.1.2.3";
const EVERYTHING: &[&str] = &["0.0.0.0/0", "::/0"];

fn input(source: &str, destinations: &[&str]) -> OpenVpnInput {
    OpenVpnInput {
        source: source.to_owned().into(),
        remote: Some(0),
        allow_bootstrap_dns: false,
        allow_legacy_crypto: false,
        allow_proxy_basic: false,
        web_sign_in: None,
        allow_lan: false,
        allow_incoming: false,
        other_vpns: Vec::new(),
        app_rules: None,
        apps: Vec::new(),
        destinations: destinations.iter().map(|one| (*one).into()).collect(),
        domains: None,
        dns: None,
        username: "alice".to_owned().into(),
        password: "secret".to_owned().into(),
        response: Default::default(),
        proxy_username: Default::default(),
        proxy_password: Default::default(),
    }
}

fn command(configuration: OpenVpnInput) -> Command {
    Command::ConnectOpenVpn {
        profile_id: PROFILE.into(),
        profile_revision: 1,
        configuration,
    }
}

/// A phone whose engine follows `attempts`, the last one for all later ones.
fn phone(attempts: Vec<Attempt>) -> (Arc<FakeHost>, Arc<Office>, Controller) {
    let host = FakeHost::new();
    let office = Office::new(host.clone(), attempts);
    let controller = Controller::in_app_with(host.clone(), OWNER, Ok(office.library())).unwrap();
    (host, office, controller)
}

async fn start(controller: &Controller, destinations: &[&str]) {
    ask(controller, command(input(FIXTURE, destinations)))
        .await
        .unwrap();
}

fn pushed(routes: &[&str], blocked: &[&str]) -> TunnelSettings {
    TunnelSettings {
        addresses: networks(&["10.9.0.2/32"]),
        routes: networks(routes),
        blocked: networks(blocked),
        dns_servers: vec![DNS.parse().unwrap()],
        search_domains: vec!["corp.example".into()],
        mtu: 1400,
        apps: None,
    }
}

fn is_placeholder(settings: &TunnelSettings) -> bool {
    settings.addresses[0] == "192.0.0.8/32".parse().unwrap()
        && settings.dns_servers[0] == "192.0.0.8".parse::<IpAddr>().unwrap()
        && settings.mtu == 1280
}

#[tokio::test]
async fn a_session_blocks_from_a_placeholder_then_carries_only_what_it_may() {
    let (host, office, controller) = phone(vec![Attempt::good()]);
    start(&controller, &["10.0.0.0/8"]).await;
    let snapshot = wait_for(&controller, connected).await;
    assert_eq!(snapshot.protection, ProtectionState::Enforcing);
    {
        let system = host.system();
        let [first, second] = &system.established[..] else {
            panic!("{:?}", system.established);
        };
        assert!(is_placeholder(first));
        assert_eq!(first.routes, networks(&["10.0.0.0/8"]));
        // The server's own routes are not taken; its DNS server is reached
        // through the tunnel.
        assert_eq!(*second, pushed(&["10.0.0.0/8", "192.0.2.53/32"], &[]));
        // Unconnected, and behind the placeholder.
        assert_eq!(system.at_protect.len(), 1);
        let (was_connected, settings) = &system.at_protect[0];
        assert!(!was_connected && is_placeholder(settings.as_ref().unwrap()));
    }
    assert_eq!(
        office.steps(),
        [
            // The placeholder is in force when the engine starts.
            Step::Created,
            Step::Started { established: 1 },
            Step::Lent,
            Step::Approved,
            // The pushed settings are when it gets packets.
            Step::Packets { established: 2 },
        ]
    );

    let (apps, engine) = (host.apps(), office.packets());
    apps.send(&packet(ADDRESS, "198.51.100.7", b"blocked"))
        .await
        .unwrap();
    let allowed = packet(ADDRESS, HOST, b"request");
    apps.send(&allowed).await.unwrap();
    // In order, so the blocked one would have come first.
    assert_eq!(receive(&engine).await, allowed);
    let foreign = packet(HOST, "10.9.0.3", b"foreign");
    engine.send(&foreign).await.unwrap();
    let answer = packet(HOST, ADDRESS, b"answer");
    engine.send(&answer).await.unwrap();
    assert_eq!(receive(&apps).await, answer);

    disconnect(&controller).await;
    wait_for(&controller, idle).await;
    // It wrote more than fits into the socket while it ended.
    assert_eq!(
        office.steps().last(),
        Some(&Step::Destroyed { drained: true })
    );
    assert!(apps.send(&allowed).await.is_err(), "the TUN is closed");
    assert!(engine.send(&answer).await.is_err(), "the pump stopped");
    assert_eq!(host.system().released, 1);
}

/// The server's DNS server and address are known only once it answered.
#[tokio::test]
async fn names_work_with_what_the_server_pushed_also_after_it_was_gone() {
    let (host, office, controller) = phone(vec![Attempt::good()]);
    host.system().sets_apps_apart = true;
    let mut named = input(FIXTURE, &["10.0.0.0/8"]);
    named.domains = tunnel_names(&["example.com"]);
    ask(&controller, command(named)).await.unwrap();
    wait_for(&controller, connected).await;
    {
        let system = host.system();
        let [first, second] = &system.established[..] else {
            panic!("{:?}", system.established);
        };
        // Lookups fail behind the placeholder, which holds the range too.
        assert!(is_placeholder(first));
        assert_eq!(first.routes, networks(&["10.0.0.0/8", "198.18.0.0/15"]));
        assert_eq!(
            second.dns_servers,
            ["198.18.0.1".parse::<IpAddr>().unwrap()]
        );
        assert!(second.routes.contains(&"198.18.0.0/15".parse().unwrap()));
    }
    let apps = host.apps();
    let dns = "192.0.2.53:53";
    let told = a_tunnel_name_works(&apps, &office.packets(), ADDRESS, dns).await;
    office.fail(1);
    wait_for(&controller, |snapshot| {
        connected(snapshot) && snapshot.retry_count == 1
    })
    .await;
    let again = a_tunnel_name_works(&apps, &office.packets(), ADDRESS, dns).await;
    assert_eq!(told, again);
    assert_eq!(host.system().established.len(), 2);
}

#[tokio::test]
async fn a_family_the_server_does_not_carry_stays_blocked() {
    let (host, _office, controller) = phone(vec![Attempt::good()]);
    start(&controller, EVERYTHING).await;
    wait_for(&controller, connected).await;
    let settings = host.system().established[1].clone();
    assert_eq!(settings.routes, networks(&["0.0.0.0/0"]));
    for outside in ["2001:db8::7", "fd00::7"] {
        let outside: IpAddr = outside.parse().unwrap();
        assert!(settings.blocked.iter().any(|one| one.contains(&outside)));
    }
}

#[tokio::test]
async fn before_the_server_answers_the_placeholder_blocks_and_is_never_enforcing() {
    let (host, office, controller) = phone(vec![Attempt {
        tun: None,
        ..Attempt::good()
    }]);
    start(&controller, EVERYTHING).await;
    wait_for(&controller, |snapshot| {
        assert_ne!(snapshot.protection, ProtectionState::Enforcing);
        office.steps().contains(&Step::Approved)
    })
    .await;
    host.apps()
        .send(&packet(ADDRESS, HOST, b"held"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let snapshot = snapshot(&controller).await;
    assert_eq!(snapshot.protection, ProtectionState::Blocking);
    let system = host.system();
    assert_eq!(system.established.len(), 1);
    assert!(is_placeholder(&system.established[0]));
}

#[tokio::test]
async fn a_server_in_a_denied_local_network_is_refused_before_anything_starts() {
    let (host, office, controller) = phone(vec![Attempt::good()]);
    host.system().underlying.local_network_denied = true;
    let remote = FIXTURE.lines().find(|line| line.starts_with("remote "));
    let source = FIXTURE.replace(remote.unwrap(), "remote 192.168.7.50 1194");
    ask(&controller, command(input(&source, EVERYTHING)))
        .await
        .unwrap();
    let refused = wait_for(&controller, failed).await;
    assert_eq!(refused.failure, Some(FailureCode::LocalNetworkDenied));
    assert_eq!(refused.protection, ProtectionState::Off);
    assert!(office.steps().is_empty());
    assert!(host.system().established.is_empty());
}

#[tokio::test]
async fn an_unprotected_socket_is_given_up_and_never_connects() {
    let (host, office, controller) = phone(vec![Attempt::good()]);
    host.system().protects = false;
    start(&controller, EVERYTHING).await;
    let snapshot = wait_for(&controller, failed).await;
    assert_eq!(snapshot.failure, Some(FailureCode::EngineFailed));
    assert_eq!(snapshot.protection, ProtectionState::Blocking);
    assert_eq!(
        office.steps()[2..4],
        [Step::Lent, Step::Rejected],
        "{:?}",
        office.steps()
    );
    assert!(!office.steps().contains(&Step::Approved));
}

#[tokio::test]
async fn every_socket_of_an_attempt_is_protected() {
    // A proxy that asks for a sign-in closes the first connection.
    let (host, office, controller) = phone(vec![Attempt {
        sockets: 3,
        ..Attempt::good()
    }]);
    start(&controller, EVERYTHING).await;
    wait_for(&controller, connected).await;
    assert_eq!(office.steps()[2..8], [Step::Lent, Step::Approved].repeat(3));
    assert_eq!(host.system().at_protect.len(), 3);
}

#[tokio::test]
async fn a_socket_for_another_server_is_not_even_lent() {
    let (host, office, controller) = phone(vec![Attempt {
        redirected: true,
        ..Attempt::good()
    }]);
    start(&controller, EVERYTHING).await;
    let snapshot = wait_for(&controller, failed).await;
    assert_eq!(
        snapshot.failure,
        Some(FailureCode::PolicyVerificationFailed)
    );
    assert!(host.system().at_protect.is_empty());
    assert!(!office.steps().contains(&Step::Lent));
}

#[tokio::test]
async fn no_packet_passes_under_settings_the_system_does_not_have() {
    for refused in [false, true] {
        let (host, office, controller) = phone(vec![Attempt::good()]);
        if refused {
            host.system().refuses_after = Some(1);
        } else {
            host.system().reports_first = true;
        }
        start(&controller, EVERYTHING).await;
        let snapshot = wait_for(&controller, failed).await;
        let gave = |step: &Step| matches!(step, Step::Packets { .. });
        assert!(!office.steps().iter().any(gave), "refused: {refused}");
        // Refused settings leave the placeholder, which still blocks. Of
        // others than it was given the controller knows nothing.
        let left = if refused {
            (FailureCode::ProtectionLost, ProtectionState::Blocking)
        } else {
            (FailureCode::CleanupIncomplete, ProtectionState::Degraded)
        };
        assert_eq!((snapshot.failure.unwrap(), snapshot.protection), left);
    }
}

#[tokio::test]
async fn a_lost_connection_is_retried_behind_the_settings_in_force() {
    let (host, office, controller) = phone(vec![Attempt::good()]);
    start(&controller, EVERYTHING).await;
    wait_for(&controller, connected).await;
    let apps = host.apps();
    office.fail(1);
    wait_for(&controller, |snapshot| snapshot.retry_count == 1).await;
    let snapshot = wait_for(&controller, |snapshot| {
        assert_ne!(snapshot.protection, ProtectionState::Off);
        connected(snapshot)
    })
    .await;
    assert_eq!(snapshot.protection, ProtectionState::Enforcing);
    {
        let system = host.system();
        // The server pushed the same again.
        assert_eq!((system.established.len(), system.released), (2, 0));
        assert_eq!(system.at_protect.len(), 2);
    }
    let steps = office.steps();
    let created = steps.iter().filter(|step| **step == Step::Created).count();
    assert_eq!(created, 2);
    // The same TUN carries packets again.
    let engine = office.packets();
    let request = packet(ADDRESS, HOST, b"again");
    apps.send(&request).await.unwrap();
    assert_eq!(receive(&engine).await, request);
}

#[tokio::test]
async fn other_settings_of_the_next_attempt_replace_those_in_force() {
    let moved = Attempt {
        tun: Some(fake::offer("10.9.0.7", &[DNS], 1400)),
        ..Attempt::good()
    };
    let (host, office, controller) = phone(vec![Attempt::good(), moved]);
    start(&controller, EVERYTHING).await;
    wait_for(&controller, connected).await;
    office.fail(1);
    wait_for(&controller, |snapshot| {
        connected(snapshot) && snapshot.retry_count == 1
    })
    .await;
    let system = host.system();
    assert_eq!((system.established.len(), system.released), (3, 0));
    assert_eq!(system.established[2].addresses, networks(&["10.9.0.7/32"]));
}

/// An app keeps an IPv6 address of a name. After the next attempt brings IPv4
/// alone, packets to it still enter the TUN, and end there.
#[tokio::test]
async fn an_address_told_earlier_does_not_leave_around_a_tunnel_without_its_family() {
    let mut both = fake::offer(ADDRESS, &[DNS], 1400);
    both.address_count = 2;
    both.addresses[1] = abi::Address {
        local: fake::ip("fd00:9::2"),
        prefix: 64,
        ..Default::default()
    };
    let carries_both = {
        let mut offer = both;
        offer.route_count = 2;
        offer.routes[1] = abi::Route {
            network: fake::ip("2001:db8:7::"),
            prefix: 48,
            metric: -1,
            exclude: 0,
        };
        offer
    };
    // The server assigns no IPv6 address, or one that it routes nothing to.
    for without in [fake::offer(ADDRESS, &[DNS], 1400), both] {
        let attempt = |tun| Attempt {
            tun: Some(tun),
            ..Attempt::good()
        };
        let attempts = vec![
            attempt(carries_both),
            attempt(without),
            attempt(carries_both),
        ];
        let (host, office, controller) = phone(attempts);
        host.system().sets_apps_apart = true;
        let mut named = input(FIXTURE, &["10.0.0.0/8"]);
        named.domains = tunnel_names(&["example.com"]);
        ask(&controller, command(named)).await.unwrap();
        wait_for(&controller, connected).await;
        let look_up = async || {
            let (apps, engine) = (host.apps(), office.packets());
            a_tunnel_names_ipv6(&apps, &engine, ADDRESS, "192.0.2.53:53").await
        };
        let told = look_up().await;
        assert_eq!(told, ["fdb3:5c1e:9a47:1::2".parse::<IpAddr>().unwrap()]);
        let to_it = packet("fd00:9::2", "fdb3:5c1e:9a47:1::2", b"kept");
        host.apps().send(&to_it).await.unwrap();
        let there = packet("fd00:9::2", "2001:db8:5::5", b"kept");
        assert_eq!(receive(&office.packets()).await, there);

        let again = async |retries| {
            office.fail(1);
            wait_for(&controller, |snapshot| {
                connected(snapshot) && snapshot.retry_count == retries
            })
            .await;
        };
        again(1).await;
        {
            let system = host.system();
            let settings = system.established.last().unwrap();
            let placeholder = "fdb3:5c1e:9a47::1/128".parse().unwrap();
            assert_eq!(settings.addresses[1..], [placeholder]);
            let range = "fdb3:5c1e:9a47:1::/64".parse().unwrap();
            assert!(settings.routes.contains(&range), "{settings:?}");
        }
        let (apps, engine) = (host.apps(), office.packets());
        for source in ["fdb3:5c1e:9a47::1", "fd00:9::2"] {
            let kept = packet(source, "fdb3:5c1e:9a47:1::2", b"kept");
            apps.send(&kept).await.unwrap();
        }
        // Nor does the server reach the address that only holds the range.
        let foreign = packet("2001:db8:5::5", "fdb3:5c1e:9a47::1", b"foreign");
        engine.send(&foreign).await.unwrap();
        // In order, so either would come before the lookup.
        assert_eq!(look_up().await, Vec::<IpAddr>::new());

        // With IPv6 back, the address leads where it led.
        again(2).await;
        assert_eq!(look_up().await, told);
        host.apps().send(&to_it).await.unwrap();
        assert_eq!(receive(&office.packets()).await, there);
        assert_eq!(host.system().released, 0);
    }
}

/// Core publishes why it ends just before it closes the tunnel: a look that
/// began earlier finds only that.
#[tokio::test]
async fn a_cause_published_during_a_look_is_not_taken_for_a_lost_connection() {
    for moves in [false, true] {
        let (host, office, controller) = phone(vec![Attempt::good()]);
        start(&controller, EVERYTHING).await;
        wait_for(&controller, connected).await;
        // Together with another network, which alone takes a new attempt.
        if moves {
            host.system().underlying.addresses = networks(&["203.0.113.20/24"]);
        }
        office.close_with(Late::Failure(2));
        controller.network_changed();
        let snapshot = wait_for(&controller, failed).await;
        assert_eq!(snapshot.failure, Some(FailureCode::AuthenticationRejected));
        assert_eq!((snapshot.retry_count, office.credentials().len()), (0, 1));

        let (host, office, controller) = phone(vec![Attempt::good()]);
        start(&controller, EVERYTHING).await;
        wait_for(&controller, connected).await;
        if moves {
            host.system().underlying.addresses = networks(&["203.0.113.20/24"]);
        }
        office.close_with(Late::Challenge);
        controller.network_changed();
        wait_for(&controller, |snapshot| {
            snapshot.phase == ConnectionPhase::AwaitingAuthentication
        })
        .await;
        assert_eq!(office.credentials().len(), 1);
    }
}

async fn prompt(
    controller: &Controller,
    session_id: &str,
) -> pyxis_core::model::AuthenticationPrompt {
    let command = Command::Authentication {
        session_id: session_id.into(),
    };
    match controller.handle_in_app(command).await {
        Ok(Reply::Authentication(prompt)) => prompt,
        _ => panic!("expected a prompt"),
    }
}

#[tokio::test]
async fn a_challenge_is_answered_on_a_fresh_handle_without_the_password() {
    let asks = Attempt {
        challenge: true,
        ..Attempt::good()
    };
    let (host, office, controller) = phone(vec![asks, Attempt::good()]);
    start(&controller, EVERYTHING).await;
    let waiting = wait_for(&controller, |snapshot| {
        snapshot.phase == ConnectionPhase::AwaitingAuthentication
    })
    .await;
    assert_eq!(waiting.protection, ProtectionState::Blocking);
    assert_eq!(office.credentials(), [("alice".into(), "secret".into())]);
    let session_id = waiting.session.unwrap().id;
    let asked = prompt(&controller, &session_id).await;
    assert_eq!(asked.prompt.as_str(), "Code");
    assert!(!asked.echo && asked.response_required);

    let answer = Command::AnswerAuthentication {
        session_id,
        challenge_id: asked.challenge_id,
        response: "123456".to_owned().into(),
    };
    ask(&controller, answer).await.unwrap();
    wait_for(&controller, connected).await;
    assert_eq!(office.answers(), ["123456"]);
    // The password went out once.
    assert_eq!(office.credentials().len(), 1);
    let steps = office.steps();
    let at = |wanted: &Step| steps.iter().position(|step| step == wanted).unwrap();
    // The first handle is gone before the second starts.
    let ended = at(&Step::Destroyed { drained: true });
    let starts: Vec<_> = (0..steps.len())
        .filter(|at| matches!(steps[*at], Step::Started { .. }))
        .collect();
    assert!(at(&Step::Joined) < ended && ended < starts[1], "{steps:?}");
    assert_eq!(host.system().released, 0);

    // Nothing is retried with the password once a code was asked for.
    office.fail(1);
    let over = wait_for(&controller, failed).await;
    assert_eq!(over.failure, Some(FailureCode::Transport));
    assert_eq!(office.credentials().len(), 1);
}

#[tokio::test]
async fn a_prompt_is_given_up_with_the_session() {
    let asks = Attempt {
        challenge: true,
        ..Attempt::good()
    };
    let (host, office, controller) = phone(vec![asks]);
    start(&controller, EVERYTHING).await;
    wait_for(&controller, |snapshot| {
        snapshot.phase == ConnectionPhase::AwaitingAuthentication
    })
    .await;
    disconnect(&controller).await;
    wait_for(&controller, idle).await;
    assert_eq!(
        office.steps().last(),
        Some(&Step::Destroyed { drained: true })
    );
    assert_eq!(host.system().released, 1);
}

#[tokio::test]
async fn a_static_challenges_answer_is_used_for_one_attempt() {
    let (_host, office, controller) = phone(vec![Attempt {
        failure: 1,
        ..Attempt::good()
    }]);
    let source = format!("static-challenge \"Code\" 1\n{FIXTURE}");
    let mut input = input(&source, EVERYTHING);
    input.response = "654321".to_owned().into();
    ask(&controller, command(input)).await.unwrap();
    let snapshot = wait_for(&controller, failed).await;
    assert_eq!(snapshot.failure, Some(FailureCode::Transport));
    assert_eq!(snapshot.retry_count, 0);
    assert_eq!(office.answers(), ["654321"]);
}

#[tokio::test]
async fn a_server_that_waits_for_a_web_page_is_told_apart() {
    let (_host, office, controller) = phone(vec![Attempt {
        waits: true,
        ..Attempt::good()
    }]);
    start(&controller, EVERYTHING).await;
    let snapshot = wait_for(&controller, failed).await;
    assert_eq!(snapshot.failure, Some(FailureCode::SignInUnsupported));
    // Its server was never told that this client can show one.
    assert_eq!(office.flags(), [0]);
}

#[tokio::test]
async fn settings_a_phone_cannot_have_are_refused() {
    let mut excluded = fake::offer(ADDRESS, &[DNS], 1400);
    excluded.routes[0].exclude = 1;
    for (tun, destinations, expected) in [
        (
            fake::offer(ADDRESS, &[], 1400),
            EVERYTHING,
            FailureCode::DnsMissing,
        ),
        (excluded, EVERYTHING, FailureCode::PolicyVerificationFailed),
        // The system would have to block IPv6 on a TUN too small for it.
        (
            fake::offer(ADDRESS, &[DNS], 1200),
            EVERYTHING,
            FailureCode::UnsupportedConfiguration,
        ),
    ] {
        let (host, _office, controller) = phone(vec![Attempt {
            tun: Some(tun),
            ..Attempt::good()
        }]);
        host.system().blocks_ipv6_itself = false;
        start(&controller, destinations).await;
        let snapshot = wait_for(&controller, failed).await;
        assert_eq!(snapshot.failure, Some(expected));
        assert_eq!(snapshot.protection, ProtectionState::Blocking);
        assert_eq!(host.system().established.len(), 1);
    }
}

#[tokio::test]
async fn a_vpn_that_the_system_ended_ends_the_session() {
    let (host, office, controller) = phone(vec![Attempt::good()]);
    start(&controller, EVERYTHING).await;
    wait_for(&controller, connected).await;
    let apps = host.apps();
    host.system().applied = None;
    controller.vpn_revoked();
    wait_for(&controller, idle).await;
    assert!(apps.send(b"closed").await.is_err());
    assert!(matches!(
        office.steps().last(),
        Some(Step::Destroyed { .. })
    ));
}

#[tokio::test]
async fn offline_the_session_blocks_and_starts_no_engine_until_there_is_a_network() {
    let (host, office, controller) = phone(vec![Attempt::good()]);
    host.system().underlying.online = false;
    start(&controller, EVERYTHING).await;
    wait_for(&controller, |s| s.protection == ProtectionState::Blocking).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(office.steps(), [Step::Created]);
    host.system().underlying.online = true;
    controller.network_changed();
    let snapshot = wait_for(&controller, connected).await;
    assert_eq!(snapshot.retry_count, 0);
}

#[tokio::test]
async fn only_losing_an_address_makes_another_connection() {
    let (host, _office, controller) = phone(vec![Attempt::good()]);
    start(&controller, EVERYTHING).await;
    wait_for(&controller, connected).await;
    for (addresses, sockets) in [
        (&["192.168.7.20/24", "2001:db8:5::20/64"][..], 1),
        (&["203.0.113.20/24"], 2),
    ] {
        host.system().underlying.addresses = networks(addresses);
        controller.network_changed();
        tokio::time::sleep(Duration::from_millis(300)).await;
        wait_for(&controller, |snapshot| {
            assert_ne!(snapshot.protection, ProtectionState::Off);
            connected(snapshot)
        })
        .await;
        assert_eq!(host.system().at_protect.len(), sockets);
    }
    assert_eq!(host.system().established.len(), 2);
}

#[tokio::test]
async fn the_command_hands_its_apps_to_the_system() {
    for mode in [AppMode::Direct, AppMode::TunnelOnly] {
        let (host, _office, controller) = phone(vec![Attempt::good()]);
        host.system().sets_apps_apart = true;
        let mut input = input(FIXTURE, EVERYTHING);
        input.app_rules = Some(mode);
        input.apps = vec!["org.example.maps".into()];
        ask(&controller, command(input)).await.unwrap();
        wait_for(&controller, connected).await;
        let apps = PackageRules::new(mode, vec!["org.example.maps".into()]);
        assert!(apps.is_some());
        let system = host.system();
        assert_eq!(system.established.len(), 2);
        assert!(system.established.iter().all(|one| one.apps == apps));
    }
}

#[tokio::test]
async fn what_the_command_cannot_hold_is_refused() {
    type Change = fn(&mut OpenVpnInput);
    let changes: [(Change, ErrorCode); 9] = [
        (
            |input| input.apps = vec!["org.example.maps".into()],
            ErrorCode::AppRulesUnavailable,
        ),
        // Everything else would need these destinations, and has no VPN.
        (
            |input| {
                input.app_rules = Some(AppMode::TunnelOnly);
                input.apps = vec!["org.example.maps".into()];
                input.destinations = vec!["10.0.0.0/8".into()];
            },
            ErrorCode::AppRulesUnavailable,
        ),
        (
            |input| input.other_vpns = vec!["tun9".into()],
            ErrorCode::InvalidProfile,
        ),
        // It would have to leave a tunnel that takes everything.
        (
            |input| {
                input.domains = Some(DomainSelection {
                    direct: vec!["example.com".into()],
                    ..Default::default()
                });
            },
            ErrorCode::InvalidProfile,
        ),
        (
            |input| {
                input.dns = Some(DnsChoice {
                    servers: vec!["10.0.0.53".into()],
                    ..Default::default()
                });
            },
            ErrorCode::InvalidProfile,
        ),
        (
            |input| input.web_sign_in = Some(OpenVpnWebSignIn { sites: Vec::new() }),
            ErrorCode::InvalidProfile,
        ),
        (
            |input| input.password = Default::default(),
            ErrorCode::InvalidProfile,
        ),
        // A name whose lookup nobody approved.
        (
            |input| {
                let named = input.source.replace("198.51.100.1", "vpn.example.com");
                input.source = named.into();
            },
            ErrorCode::InvalidProfile,
        ),
        (
            |input| input.source = "client\n".to_owned().into(),
            ErrorCode::InvalidProfile,
        ),
    ];
    let (host, office, controller) = phone(vec![Attempt::good()]);
    host.system().sets_apps_apart = true;
    for (index, (change, expected)) in changes.into_iter().enumerate() {
        let mut input = input(FIXTURE, EVERYTHING);
        change(&mut input);
        assert_eq!(
            ask(&controller, command(input)).await.unwrap_err(),
            expected,
            "case {index}"
        );
        pause_between_connects().await;
    }
    assert!(idle(&snapshot(&controller).await));
    assert!(host.system().established.is_empty() && office.steps().is_empty());
}

#[tokio::test]
async fn one_engine_at_a_time_holds_the_vpn() {
    let (host, _office, controller) = phone(vec![Attempt::good()]);
    start(&controller, EVERYTHING).await;
    wait_for(&controller, connected).await;
    pause_between_connects().await;
    let wireguard = connect(profile("10.8.0.2/32", 51820), Some(&["0.0.0.0/0"]), false);
    assert_eq!(
        ask(&controller, wireguard).await.unwrap_err(),
        ErrorCode::Busy
    );
    let status = ask(&controller, Command::Status {}).await.unwrap();
    assert!(connected(&status.connection));
    assert_eq!(host.system().established.len(), 2);
}

#[tokio::test]
async fn status_says_whether_the_app_has_the_engine() {
    let (_host, _office, with) = phone(vec![Attempt::good()]);
    let status = ask(&with, Command::Status {}).await.unwrap();
    assert_eq!(
        status.supported_protocols,
        [Protocol::WireGuard, Protocol::OpenVPN, Protocol::SSTP]
    );
    let mut unavailable = status.unavailable_protocols.iter();
    assert!(unavailable.all(|one| one.protocol != Protocol::OpenVPN));

    for reason in [
        UnavailableReason::NotInBuild,
        UnavailableReason::EngineNotLoaded,
    ] {
        let without = Controller::in_app_with(FakeHost::new(), OWNER, Err(reason.clone())).unwrap();
        let status = ask(&without, Command::Status {}).await.unwrap();
        assert!(!status.supported_protocols.contains(&Protocol::OpenVPN));
        assert!(status.unavailable_protocols.contains(&UnavailableProtocol {
            protocol: Protocol::OpenVPN,
            reason,
        }));
        let refused = ask(&without, command(input(FIXTURE, EVERYTHING))).await;
        assert_eq!(refused.unwrap_err(), ErrorCode::NetworkingUnavailable);
    }
}

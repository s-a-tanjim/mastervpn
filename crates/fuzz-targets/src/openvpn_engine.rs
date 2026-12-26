use crate::input::Input;
use mastervpn_core::{
    authentication::displayable,
    domain::{AutomaticNames, normalize_query_name},
    openvpn::{
        TunPlan,
        abi::{
            Address, AuthOffer, Dns, Ip, Route, SignInOffer, Snapshot, TransportOffer, TunOffer,
        },
        auth::{AuthState, AuthStatus},
        observation::EngineObservation,
        profile::OpenVpnProfile,
        remote::TransportTarget,
        transport::{InterfaceReview, NetworkNamespace, TransportReview},
        web_sign_in::{MAX_URL_BYTES, SignInPage, SignInRequest},
    },
};
use std::{net::IpAddr, num::NonZeroU32, sync::LazyLock};

const REMOTE: [u8; 4] = [198, 51, 100, 1];

/// The endpoint the user selected, from a profile that names `REMOTE`.
static SELECTED: LazyLock<TransportTarget> = LazyLock::new(|| {
    let source = include_str!("../../../experiments/openvpn/fixture.ovpn");
    let profile = OpenVpnProfile::parse(source.to_owned().into()).unwrap();
    profile.remotes()[0].numeric_target().unwrap()
});

/// An address: its family, then its bytes. Families other than 4 and 6 keep
/// all sixteen.
fn ip(input: &mut Input) -> Ip {
    let family = u32::from(input.u8());
    let mut bytes = [0; 16];
    if family == 4 {
        bytes[..4].copy_from_slice(&input.array::<4>());
    } else if family != 0 {
        bytes = input.array();
    }
    Ip { family, bytes }
}

fn signed(input: &mut Input) -> i32 {
    input.u32() as i32
}

fn tun_offer(input: &mut Input) -> TunOffer {
    let mut offer = TunOffer {
        generation: u64::from(input.u8()),
        state: u32::from(input.u8()),
        error: u32::from(input.u8()),
        mtu: input.u32(),
        route_metric: signed(input),
        redirect_ipv4: u32::from(input.u8()),
        redirect_ipv6: u32::from(input.u8()),
        redirect_flags: input.u32(),
        allow_ipv4: u32::from(input.u8()),
        allow_ipv6: u32::from(input.u8()),
        allow_local_dns: u32::from(input.u8()),
        remote: ip(input),
        address_count: u32::from(input.u8()),
        route_count: u32::from(input.u16()),
        dns_count: u32::from(input.u8()),
        domain_count: u32::from(input.u8()),
        ..Default::default()
    };
    // Entries as far as the record holds them; the counts stay as given.
    for entry in offer
        .addresses
        .iter_mut()
        .take(offer.address_count as usize)
    {
        *entry = Address {
            local: ip(input),
            prefix: u32::from(input.u8()),
            gateway: ip(input),
            net30: u32::from(input.u8()),
        };
    }
    for entry in offer.routes.iter_mut().take(offer.route_count as usize) {
        *entry = Route {
            network: ip(input),
            prefix: u32::from(input.u8()),
            metric: signed(input),
            exclude: u32::from(input.u8()),
        };
    }
    for entry in offer.dns.iter_mut().take(offer.dns_count as usize) {
        *entry = Dns {
            address: ip(input),
            priority: signed(input),
        };
    }
    for entry in offer.domains.iter_mut().take(offer.domain_count as usize) {
        let length = usize::from(input.u8());
        let name = input.take(length);
        entry[..name.len()].copy_from_slice(name);
        // 255 stands for a name without its terminator.
        if length == 255 {
            entry[255] = b'x';
        }
    }
    offer
}

/// Input: what the engine reports of a server's pushed options, for four
/// selections. (`experiments/openvpn/fuzz_push.cpp` covers the options'
/// text.)
pub fn openvpn_tun_offer(data: &[u8]) -> bool {
    let offer = tun_offer(&mut Input::new(data));
    let remote = IpAddr::from(REMOTE);
    let mut accepted = false;
    for selection in [
        &["0.0.0.0/0", "::/0"][..],
        &["0.0.0.0/0"],
        &["203.0.113.0/24", "2001:db8::/32"],
        &[],
    ] {
        let selected: Vec<_> = selection.iter().map(|text| text.parse().unwrap()).collect();
        let Ok(plan) = TunPlan::compile(&offer, &selected, remote) else {
            continue;
        };
        accepted = true;
        assert_eq!(plan.remote(), remote);
        assert!((576..=9000).contains(&plan.mtu()));
        assert!((1..=2).contains(&plan.addresses().len()));
        for assigned in plan.addresses() {
            assert_ne!(assigned.address.addr(), remote);
            if let Some(gateway) = assigned.gateway {
                assert!(assigned.address.contains(&gateway) && gateway != remote);
            }
        }
        // The server never widens the user's selection.
        for network in plan.destinations() {
            assert!(selected.contains(network));
            assert!(plan.carries(network.addr().is_ipv4()));
        }
        plan.dns().usable().unwrap();
        for server in plan.dns().servers() {
            assert!(plan.carries(server.is_ipv4()));
        }
        for pattern in AutomaticNames::new(plan.domains(), &[]).vpn() {
            assert_eq!(
                normalize_query_name(pattern.name()).as_deref(),
                Some(pattern.name())
            );
        }
        let _ = plan.unoffered();
    }
    accepted
}

/// Input: one of the engine's other records.
pub fn openvpn_records(data: &[u8]) -> bool {
    let mut input = Input::new(data);
    match input.u8() % 3 {
        0 => authentication(&mut input),
        1 => observation(&mut input),
        _ => transport(&mut input),
    }
}

fn authentication(input: &mut Input) -> bool {
    let offer = AuthOffer {
        generation: u64::from(input.u8()),
        state: u32::from(input.u8()),
        echo: u32::from(input.u8()),
        response_required: u32::from(input.u8()),
        prompt_length: u32::from(input.u16()),
        prompt: input.array(),
    };
    let Ok(status) = AuthStatus::read(&offer) else {
        return false;
    };
    let prompted = matches!(status.state(), AuthState::Static | AuthState::Dynamic);
    assert_eq!(status.challenge().is_some(), prompted);
    if let Some(challenge) = status.challenge() {
        assert!((1..=1024).contains(&challenge.prompt().len()));
        assert!(displayable(challenge.prompt()));
    }
    true
}

fn observation(input: &mut Input) -> bool {
    let snapshot = Snapshot {
        phase: u32::from(input.u8()),
        event: u32::from(input.u8()),
        failure: u32::from(input.u8()),
        connected: u32::from(input.u8()),
        stats_available: u32::from(input.u8()),
        reserved: u32::from(input.u8()),
        connection_generation: u64::from(input.u8()),
        event_count: input.u64(),
        tun_bytes_in: input.u64(),
        tun_bytes_out: input.u64(),
        transport_bytes_in: input.u64(),
        transport_bytes_out: input.u64(),
    };
    let Ok(observation) = EngineObservation::compile(&snapshot) else {
        return false;
    };
    if observation.connected() {
        assert!(observation.failure().is_none() && observation.generation() != 0);
    }
    true
}

fn transport(input: &mut Input) -> bool {
    let mut offer = TransportOffer {
        generation: u64::from(input.u8()),
        state: u32::from(input.u8()),
        error: u32::from(input.u8()),
        mark: u32::from(input.u8()),
        socket_cookie: u64::from(input.u8()),
        namespace_device: u64::from(input.u8()),
        namespace_inode: u64::from(input.u8()),
        ..Default::default()
    };
    offer.target.remote = ip(input);
    offer.target.port = u32::from(input.u16());
    offer.target.protocol = u32::from(input.u8());
    let namespace = NetworkNamespace {
        device: 1,
        inode: 1,
    };
    let one = NonZeroU32::MIN;
    let linux = TransportReview::compile(&offer, &SELECTED, namespace, one).is_ok();
    let other = InterfaceReview::compile(&offer, &SELECTED, one).is_ok();
    if linux || other {
        assert_eq!(offer.target.remote.bytes[..4], REMOTE);
        assert_eq!(offer.target.port, 1194);
        assert_ne!(linux, other);
    }
    linux || other
}

/// Input: the record of a web sign-in: its state, the seconds the server
/// holds the attempt, how many bytes more than the text its length claims,
/// and the server's text.
pub fn openvpn_sign_in(data: &[u8]) -> bool {
    let mut input = Input::new(data);
    let mut offer = SignInOffer {
        state: u32::from(input.u8()),
        timeout_seconds: input.u32(),
        length: u32::from(input.u8()),
        ..Default::default()
    };
    let text = input.take(offer.text.len());
    offer.text[..text.len()].copy_from_slice(text);
    offer.length += text.len() as u32;
    let Ok(SignInRequest::Page { page, .. }) = SignInRequest::read(&offer) else {
        return false;
    };
    // What a browser opens is https to exactly the host that is shown.
    let (url, host) = (page.url(), page.host());
    assert!(url.len() <= MAX_URL_BYTES);
    assert!(url.bytes().all(|byte| byte.is_ascii_graphic()));
    let rest = url.strip_prefix("https://").unwrap();
    assert!(rest.strip_prefix(host).unwrap().starts_with('/'));
    assert_eq!(normalize_query_name(host).as_deref(), Some(host));
    assert!(host.contains('.') && host.parse::<IpAddr>().is_err());
    // The desktop reads the address again and gets the same page.
    assert!(SignInPage::from_url(url).unwrap() == page);
    true
}

//! The bounded negotiation POD, copied across ABI version 11 for this experiment.
use super::{Session, Snapshot};
use pyxis_core::openvpn::{TunPlan, TunPolicyError, abi::TunOffer as Offer};
use std::{
    ffi::c_void,
    time::{Duration, Instant},
};
#[path = "rust_fd.rs"]
mod fd;

// SAFETY, of every call here: the handle is live and owned by the test, or null
// where that is the case tested; buffers outlive the call; records are the ABI's.
unsafe extern "C" {
    fn pyxis_ovpn_test_prepare_tun(handle: *mut c_void, fixture: u32) -> i32;
    fn pyxis_ovpn_tun_read(handle: *mut c_void, out: *mut Offer) -> i32;
    fn pyxis_ovpn_tun_reject(handle: *mut c_void, generation: u64) -> i32;
}
fn read(session: &Session) -> Offer {
    let mut offer = Offer::default();
    assert_eq!(
        unsafe { pyxis_ovpn_tun_read(session.handle.as_ptr(), &mut offer) },
        0
    );
    offer
}
fn begin(fixture: u32) -> (Session, Offer) {
    let mut session = Session::new();
    // This fixture entry point exists only in the separate test library.
    assert_eq!(
        unsafe { pyxis_ovpn_test_prepare_tun(session.handle.as_ptr(), fixture) },
        0
    );
    session.start();
    let deadline = Instant::now() + Duration::from_secs(2);
    let offer = loop {
        let offer = read(&session);
        if offer.state == 2 {
            break offer;
        }
        assert!(offer.state == 0 || offer.state == 1);
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(
        (offer.address_count, offer.route_count, offer.dns_count),
        (2, if fixture == 1 { 3 } else { 2 }, 2)
    );
    assert_eq!((offer.mtu, offer.route_metric), (1400, 20));
    assert_eq!(
        (offer.addresses[0].local.family, offer.addresses[0].prefix),
        (4, 24)
    );
    assert_eq!(offer.addresses[0].local.bytes[..4], [10, 8, 0, 2]);
    assert_eq!(
        (offer.addresses[1].local.family, offer.addresses[1].prefix),
        (6, 64)
    );
    assert_eq!(offer.addresses[1].local.bytes[15], 2);
    assert_eq!(offer.remote.bytes[..4], [198, 51, 100, 1]);
    assert_eq!(
        (
            offer.redirect_ipv4,
            offer.redirect_ipv6,
            offer.allow_local_dns
        ),
        (1, 1, 0)
    );
    assert_eq!(
        offer.routes[..offer.route_count as usize]
            .iter()
            .any(|route| route.exclude == 1 && route.network.bytes[..4] == [192, 0, 2, 0]),
        fixture == 1
    );
    assert!(
        offer.dns[..offer.dns_count as usize]
            .iter()
            .any(|dns| dns.address.family == 6 && dns.address.bytes[15] == 1)
    );
    (session, offer)
}
pub(super) fn check() {
    fd::check();
    let (session, offer) = begin(1);
    let selected = ["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
    let endpoint = "198.51.100.1".parse().unwrap();
    assert_eq!(
        TunPlan::compile(&offer, &selected, endpoint).err(),
        Some(TunPolicyError::Unsupported)
    );
    assert_eq!(
        unsafe { pyxis_ovpn_tun_reject(session.handle.as_ptr(), offer.generation + 1) },
        4
    );
    assert_eq!(read(&session).state, 2);
    assert_eq!(
        unsafe { pyxis_ovpn_tun_reject(session.handle.as_ptr(), offer.generation) },
        0
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let Snapshot { phase, .. } = session.snapshot();
        if phase == 4 {
            break;
        }
        assert_eq!(phase, 1);
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    let closed = read(&session);
    assert_eq!(
        (
            closed.state,
            closed.address_count,
            closed.route_count,
            closed.dns_count
        ),
        (3, 0, 0, 0)
    );
    assert_eq!(offer.addresses[0].local.bytes[..4], [10, 8, 0, 2]);
    drop(session);
    for _ in 0..4 {
        let (session, offer) = begin(2);
        let plan = TunPlan::compile(&offer, &selected, endpoint).unwrap();
        assert_eq!(plan.generation(), offer.generation);
        assert_eq!(plan.destinations(), &selected);
        assert_eq!(plan.addresses()[0].address.to_string(), "10.8.0.2/24");
        assert_eq!(plan.dns().servers().len(), 2);
        // The selection decides the routes; a narrower one keeps exactly its own.
        let narrower = ["10.0.0.0/8".parse().unwrap(), "::/0".parse().unwrap()];
        assert_eq!(
            TunPlan::compile(&offer, &narrower, endpoint)
                .unwrap()
                .destinations(),
            &narrower
        );
        drop(session); // Must wake the pending builder and join before freeing its buffers.
        assert_eq!(
            plan.addresses()[0].gateway,
            Some("10.8.0.1".parse().unwrap())
        );
    }
    println!(
        "OpenVPN Rust TUN ABI: copied proposals, user-policy validation, stale rejection, and Drop during negotiation passed."
    );
}

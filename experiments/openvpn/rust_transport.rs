//! Real ABI and owning-handle proof; test-only pipes stand in for socket syscalls.
use super::Session;
use pyxis_core::openvpn::{
    abi::{TransportOffer, TransportTarget as RawTarget},
    profile::OpenVpnProfile,
    remote::TransportTarget,
    transport::{NetworkNamespace, TransportPolicyError, TransportReview},
};
use std::{
    ffi::c_void,
    num::NonZeroU32,
    time::{Duration, Instant},
};

// SAFETY, of every call here: the handle is live and owned by the test, or null
// where that is the case tested; buffers outlive the call; records are the ABI's.
unsafe extern "C" {
    fn pyxis_ovpn_transport_pin(handle: *mut c_void, target: *const RawTarget) -> i32;
    fn pyxis_ovpn_transport_read(handle: *mut c_void, out: *mut TransportOffer) -> i32;
    fn pyxis_ovpn_transport_reject(handle: *mut c_void, generation: u64) -> i32;
    fn pyxis_ovpn_transport_approve(handle: *mut c_void, generation: u64, mark: u32) -> i32;
    fn pyxis_ovpn_test_prepare_transport(handle: *mut c_void) -> i32;
    fn pyxis_ovpn_cancel(handle: *mut c_void) -> i32;
}
fn read(session: &Session) -> TransportOffer {
    let mut out = TransportOffer::default();
    assert_eq!(
        unsafe { pyxis_ovpn_transport_read(session.handle.as_ptr(), &mut out) },
        0
    );
    out
}
struct ReviewedTransport<'a> {
    session: &'a Session,
    review: TransportReview,
}
impl<'a> ReviewedTransport<'a> {
    fn new(session: &'a Session, target: &TransportTarget) -> Result<Self, TransportPolicyError> {
        Ok(Self {
            session,
            review: TransportReview::compile(
                &read(session),
                target,
                NetworkNamespace {
                    device: 6,
                    inode: 7,
                },
                NonZeroU32::new(42).unwrap(),
            )?,
        })
    }
    fn approve(self) -> i32 {
        // Test-only fixture has no real socket/guard. A production caller must
        // verify the selected policy's owned OS protection before this call.
        unsafe {
            pyxis_ovpn_transport_approve(
                self.session.handle.as_ptr(),
                self.review.generation(),
                self.review.mark().get(),
            )
        }
    }
}
pub(super) fn check() {
    assert_eq!(std::mem::size_of::<TransportOffer>(), 72);
    assert_eq!(std::mem::offset_of!(TransportOffer, target), 16);
    assert_eq!(std::mem::offset_of!(TransportOffer, mark), 44);
    assert_eq!(std::mem::offset_of!(TransportOffer, socket_cookie), 48);
    assert_eq!(std::mem::offset_of!(TransportOffer, namespace_inode), 64);
    let mut invalid = TransportOffer {
        generation: 9,
        state: 1,
        ..Default::default()
    };
    assert_eq!(
        unsafe { pyxis_ovpn_transport_read(std::ptr::null_mut(), &mut invalid) },
        1
    );
    assert_eq!((invalid.generation, invalid.state), (0, 0));
    let profile = OpenVpnProfile::parse(include_str!("fixture.ovpn").to_owned().into()).unwrap();
    let target = profile.remotes()[0].numeric_target().unwrap();
    for mode in 0..4 {
        let mut session = Session::new();
        assert_eq!(
            unsafe { pyxis_ovpn_test_prepare_transport(session.handle.as_ptr()) },
            4
        );
        assert_eq!(
            unsafe { pyxis_ovpn_transport_pin(session.handle.as_ptr(), &target.to_abi()) },
            0
        );
        assert_eq!(
            unsafe { pyxis_ovpn_test_prepare_transport(session.handle.as_ptr()) },
            0
        );
        session.start();
        let deadline = Instant::now() + Duration::from_secs(2);
        let offer = loop {
            let offer = read(&session);
            if offer.state == 1 {
                break offer;
            }
            assert_eq!(offer.state, 0);
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        };
        let review = ReviewedTransport::new(&session, &target).unwrap();
        let mut tampered = offer;
        tampered.target.port = 443;
        assert!(matches!(
            TransportReview::compile(
                &tampered,
                &target,
                NetworkNamespace {
                    device: 6,
                    inode: 7
                },
                NonZeroU32::new(42).unwrap()
            ),
            Err(TransportPolicyError::Endpoint)
        ));
        assert_eq!(
            unsafe {
                pyxis_ovpn_transport_approve(session.handle.as_ptr(), offer.generation + 1, 42)
            },
            4
        );
        let unrelated = Session::new();
        assert_eq!(
            unsafe {
                pyxis_ovpn_transport_approve(unrelated.handle.as_ptr(), offer.generation, 42)
            },
            4
        );
        match mode {
            0 => assert_eq!(review.approve(), 0),
            1 => assert_eq!(
                unsafe { pyxis_ovpn_transport_reject(session.handle.as_ptr(), offer.generation) },
                0
            ),
            2 => {
                assert_eq!(unsafe { pyxis_ovpn_cancel(session.handle.as_ptr()) }, 0);
                assert_eq!(review.approve(), 4);
            }
            _ => {
                drop(session);
                continue;
            } // Drop joins a blocked callback.
        }
        while session.snapshot().phase == 1 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        let done = read(&session);
        assert_eq!(
            done.state,
            if mode == 0 {
                8
            } else if mode == 1 {
                4
            } else {
                5
            }
        );
        assert_eq!(
            (done.target.port, done.socket_cookie, done.namespace_inode),
            (0, 0, 0)
        );
        assert_eq!(
            unsafe { pyxis_ovpn_transport_approve(session.handle.as_ptr(), offer.generation, 42) },
            4
        );
        assert_eq!(session.snapshot().transport_bytes_out, 0);
    }
    println!(
        "OpenVPN transport ABI: exact metadata review, owning-handle approval, stale rejection, cancellation, and joined Drop passed; no real socket sent traffic."
    );
}

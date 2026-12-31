//! Authentication handoff through the real ABI; fixture events use Core's reactor.
use super::{Session, pyxis_ovpn_create};
use pyxis_core::openvpn::{
    abi::AuthOffer,
    auth::{AuthState, AuthStatus},
};
use std::{
    ffi::c_void,
    time::{Duration, Instant},
};

// SAFETY, of every call here: the handle is live and owned by the test, or null
// where that is the case tested; buffers outlive the call; records are the ABI's.
unsafe extern "C" {
    fn pyxis_ovpn_auth_read(handle: *mut c_void, out: *mut AuthOffer) -> i32;
    fn pyxis_ovpn_auth_join(handle: *mut c_void, generation: u64) -> i32;
    fn pyxis_ovpn_auth_reply(
        source: *mut c_void,
        generation: u64,
        target: *mut c_void,
        response: *const u8,
        length: usize,
    ) -> i32;
    fn pyxis_ovpn_test_prepare_auth(handle: *mut c_void, fixture: u32) -> i32;
    fn pyxis_ovpn_test_auth_credentials(handle: *mut c_void, fixture: u32) -> i32;
    fn pyxis_ovpn_cancel(handle: *mut c_void) -> i32;
}

fn read(session: &Session) -> AuthStatus {
    let mut raw = AuthOffer::default();
    assert_eq!(
        unsafe { pyxis_ovpn_auth_read(session.handle.as_ptr(), &mut raw) },
        0
    );
    AuthStatus::read(&raw).unwrap() // Raw prompt storage is wiped on drop.
}
fn begin(fixture: u32) -> Session {
    let mut session = Session::new();
    assert_eq!(
        unsafe { pyxis_ovpn_test_prepare_auth(session.handle.as_ptr(), fixture) },
        0
    );
    session.start();
    let deadline = Instant::now() + Duration::from_secs(2);
    while session.snapshot().phase == 1 {
        if fixture == 4 && read(&session).state() == AuthState::Waiting {
            return session;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(session.snapshot().phase, 4);
    session
}

fn reply(source: &Session, generation: u64, target: &Session, answer: &[u8]) -> i32 {
    unsafe {
        pyxis_ovpn_auth_reply(
            source.handle.as_ptr(),
            generation,
            target.handle.as_ptr(),
            answer.as_ptr(),
            answer.len(),
        )
    }
}

// The owned metadata cannot be redirected to another source handle. Keeping a
// source borrow also prevents its destruction before the reply call finishes.
struct PendingChallenge<'session> {
    source: &'session Session,
    metadata: AuthStatus,
}
impl<'session> PendingChallenge<'session> {
    fn read(source: &'session Session) -> Self {
        let metadata = read(source);
        assert_eq!(metadata.state(), AuthState::Dynamic);
        assert_eq!(
            unsafe { pyxis_ovpn_auth_join(source.handle.as_ptr(), metadata.generation()) },
            0
        );
        Self { source, metadata }
    }
    fn reply(self, target: &Session, answer: &[u8]) -> Result<(), (Self, i32)> {
        let result = reply(self.source, self.metadata.generation(), target, answer);
        if result == 0 {
            Ok(())
        } else {
            Err((self, result))
        }
    }
}

pub(super) fn check() {
    assert_eq!(std::mem::size_of::<AuthOffer>(), 1048);
    assert_eq!(std::mem::offset_of!(AuthOffer, prompt), 24);
    let source = begin(1);
    let offer = read(&source);
    assert_eq!(offer.state(), AuthState::Dynamic);
    assert_eq!(offer.challenge().unwrap().prompt(), "One-time code");
    assert!(offer.challenge().unwrap().echo() && offer.challenge().unwrap().response_required());
    let generation = offer.generation();
    let target = Session::new();
    assert_eq!(reply(&source, generation, &target, b"123456"), 4);
    assert_eq!(
        unsafe { pyxis_ovpn_auth_join(source.handle.as_ptr(), generation + 1) },
        4
    );
    assert_eq!(
        unsafe { pyxis_ovpn_auth_join(source.handle.as_ptr(), generation) },
        0
    );
    assert_eq!(reply(&source, 0, &target, b"123456"), 1);
    assert_eq!(reply(&source, generation + 1, &target, b"123456"), 4);
    assert_eq!(reply(&source, generation, &source, b"123456"), 1);
    assert_eq!(reply(&source, generation, &target, b""), 1);
    assert_eq!(reply(&source, generation, &target, b"one\0two"), 1);
    assert_eq!(reply(&source, generation, &target, &vec![b'x'; 4097]), 1);
    let mut different = include_bytes!("fixture.ovpn").to_vec();
    different.extend_from_slice(b"\n# Different pinned profile\n");
    let mut info = super::ProfileInfo::default();
    let mut raw_target = std::ptr::null_mut();
    assert_eq!(
        unsafe {
            pyxis_ovpn_create(
                different.as_ptr(),
                different.len(),
                0,
                &mut info,
                &mut raw_target,
            )
        },
        0
    );
    let wrong = Session {
        handle: std::ptr::NonNull::new(raw_target).unwrap(),
        _host_thread: std::marker::PhantomData,
    };
    different.fill(0);
    assert_eq!(reply(&source, generation, &wrong, b"123456"), 2);
    assert_eq!(read(&source).state(), AuthState::Dynamic);
    let mut busy = Session::new();
    busy.start();
    assert_eq!(reply(&source, generation, &busy, b"123456"), 4);
    drop(busy);
    let cancelled_target = Session::new();
    assert_eq!(
        unsafe { pyxis_ovpn_cancel(cancelled_target.handle.as_ptr()) },
        0
    );
    assert_eq!(reply(&source, generation, &cancelled_target, b"123456"), 4);
    let pending = PendingChallenge::read(&source);
    assert!(pending.reply(&target, b"123456").is_ok());
    assert_eq!(
        unsafe { pyxis_ovpn_test_auth_credentials(target.handle.as_ptr(), 1) },
        0
    );
    assert_eq!(read(&source).state(), AuthState::Consumed);
    assert_eq!(read(&target).state(), AuthState::Consumed);
    assert_eq!(reply(&source, generation, &target, b"123456"), 4);
    drop(source); // Join the completed engine before starting the next attempt.
    assert_eq!(
        unsafe { super::pyxis_ovpn_start(target.handle.as_ptr()) },
        0
    );
    assert_eq!(target.snapshot().phase, 1);
    drop(target);

    let source = begin(2);
    let offer = read(&source);
    assert!(!offer.challenge().unwrap().response_required());
    let target = Session::new();
    assert!(PendingChallenge::read(&source).reply(&target, b"").is_ok());
    assert_eq!(
        unsafe { pyxis_ovpn_test_auth_credentials(target.handle.as_ptr(), 2) },
        0
    );
    drop(source);
    drop(target);

    for (fixture, state) in [
        (3, AuthState::Invalid),
        (4, AuthState::Waiting),
        (5, AuthState::None),
    ] {
        let source = begin(fixture);
        let offer = read(&source);
        assert_eq!(offer.state(), state);
        assert!(offer.challenge().is_none());
    }
    let source = begin(1);
    let generation = read(&source).generation();
    let target = Session::new();
    assert_eq!(unsafe { pyxis_ovpn_cancel(source.handle.as_ptr()) }, 0);
    assert_eq!(read(&source).state(), AuthState::Cancelled);
    assert_eq!(reply(&source, generation, &target, b"123456"), 4);
    println!(
        "OpenVPN Rust authentication: copied metadata, profile binding, single-use reply, native credential transfer, and cancellation passed."
    );
}

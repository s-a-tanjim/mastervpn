//! Standalone ownership/layout proof. This is not the production Rust adapter.
use std::{ffi::c_void, marker::PhantomData, ptr::NonNull, rc::Rc, time::Duration};
#[path = "rust_auth.rs"]
mod auth;
#[path = "rust_continuation.rs"]
mod continuation;
#[path = "rust_import.rs"]
mod import;
use pyxis_service::openvpn::native;
#[path = "rust_transport.rs"]
mod transport;
#[path = "rust_tun.rs"]
mod tun;

#[repr(C)]
#[derive(Default)]
struct ProfileInfo {
    requires_password: u32,
    static_challenge: u32,
    challenge_echo: u32,
}
use pyxis_core::openvpn::abi::Snapshot;
// SAFETY, of every call here: the handle is live and owned by the test, or null
// where that is the case tested; buffers outlive the call; records are the ABI's.
unsafe extern "C" {
    fn pyxis_ovpn_abi_version() -> u32;
    fn pyxis_ovpn_create(
        data: *const u8,
        size: usize,
        flags: u32,
        info: *mut ProfileInfo,
        out: *mut *mut c_void,
    ) -> i32;
    fn pyxis_ovpn_credentials(
        handle: *mut c_void,
        user: *const u8,
        user_size: usize,
        pass: *const u8,
        pass_size: usize,
        response: *const u8,
        response_size: usize,
    ) -> i32;
    fn pyxis_ovpn_start(handle: *mut c_void) -> i32;
    fn pyxis_ovpn_snapshot(handle: *mut c_void, out: *mut Snapshot) -> i32;
    fn pyxis_ovpn_destroy(handle: *mut c_void) -> i32;
}
struct Session {
    handle: NonNull<c_void>,
    // The host owns command serialization. Do not infer Send/Sync from a raw handle.
    _host_thread: PhantomData<Rc<()>>,
}
impl Session {
    fn new() -> Self {
        let mut bytes = include_bytes!("fixture.ovpn").to_vec();
        let mut info = ProfileInfo::default();
        let mut handle = std::ptr::null_mut();
        // Buffers and out parameters stay alive for this call. Success transfers ownership.
        assert_eq!(
            unsafe { pyxis_ovpn_create(bytes.as_ptr(), bytes.len(), 0, &mut info, &mut handle) },
            0
        );
        bytes.fill(0);
        drop(bytes);
        assert_eq!(
            (
                info.requires_password,
                info.static_challenge,
                info.challenge_echo
            ),
            (1, 0, 0)
        );
        Self {
            handle: NonNull::new(handle).unwrap(),
            _host_thread: PhantomData,
        }
    }
    fn start(&mut self) {
        let user = b"synthetic-user";
        let password = b"synthetic-password";
        // The native API copies these borrowed bytes before returning.
        assert_eq!(
            unsafe {
                pyxis_ovpn_credentials(
                    self.handle.as_ptr(),
                    user.as_ptr(),
                    user.len(),
                    password.as_ptr(),
                    password.len(),
                    std::ptr::null(),
                    0,
                )
            },
            0
        );
        assert_eq!(unsafe { pyxis_ovpn_start(self.handle.as_ptr()) }, 0);
    }
    fn snapshot(&self) -> Snapshot {
        let mut snapshot = Snapshot::default();
        // The session owns a live handle; the engine copies a synchronized POD snapshot.
        assert_eq!(
            unsafe { pyxis_ovpn_snapshot(self.handle.as_ptr(), &mut snapshot) },
            0
        );
        snapshot
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        // No host calls remain. Destroy cancels and joins before invalidating the pointer.
        assert_eq!(unsafe { pyxis_ovpn_destroy(self.handle.as_ptr()) }, 0);
    }
}
fn main() {
    continuation::check();
    assert_eq!(
        unsafe { pyxis_ovpn_abi_version() },
        pyxis_core::openvpn::abi::ABI_VERSION
    );
    assert_eq!(std::mem::size_of::<Snapshot>(), 72);
    assert_eq!(std::mem::offset_of!(Snapshot, connected), 52);
    assert_eq!(std::mem::offset_of!(Snapshot, connection_generation), 56);
    assert_eq!(std::mem::offset_of!(Snapshot, failure), 64);
    assert_eq!(std::mem::offset_of!(Snapshot, reserved), 68);
    for _ in 0..8 {
        let mut session = Session::new();
        assert_eq!(session.snapshot().phase, 0);
        session.start();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let snapshot = session.snapshot();
            assert_eq!(snapshot.phase, 1, "test transport must keep Core running");
            assert_eq!(snapshot.connected, 0);
            assert_eq!(snapshot.connection_generation, 0);
            if snapshot.stats_available != 0 {
                assert!(snapshot.event_count > 0);
                assert_eq!(
                    (
                        snapshot.tun_bytes_in,
                        snapshot.tun_bytes_out,
                        snapshot.transport_bytes_in,
                        snapshot.transport_bytes_out
                    ),
                    (0, 0, 0, 0)
                );
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        // Drop while running exercises cancellation/join across the real Rust/C/C++ ABI.
    }
    println!("OpenVPN Rust ABI: layout, copied inputs, snapshots, and owning Drop passed.");
    tun::check();
    auth::check();
    import::check();
    transport::check();
}

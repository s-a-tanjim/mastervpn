//! Ownership proof only. Real controller approval also requires verified OS protection.
use super::{Session, TunPlan, TunPolicyError, begin, read};
use std::{
    ffi::c_void,
    io::{ErrorKind, Read, Write, pipe},
    os::fd::{AsFd, AsRawFd, BorrowedFd},
};

// SAFETY, of every call here: the handle is live and owned by the test, or null
// where that is the case tested; buffers outlive the call; records are the ABI's.
unsafe extern "C" {
    fn pyxis_ovpn_tun_approve(handle: *mut c_void, generation: u64, fd: i32) -> i32;
    fn pyxis_ovpn_test_approve_pipe(handle: *mut c_void, generation: u64, fd: i32) -> i32;
    fn pyxis_ovpn_cancel(handle: *mut c_void) -> i32;
}

// The review keeps its exact owning session alive; matching numeric generations
// on another handle do not permit applying the reviewed policy to that handle.
struct ReviewedTun<'session> {
    session: &'session Session,
    plan: TunPlan,
}
impl<'session> ReviewedTun<'session> {
    fn full(session: &'session Session) -> Result<Self, TunPolicyError> {
        let selected = ["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        let endpoint = "198.51.100.1".parse().unwrap();
        let plan = TunPlan::compile(&read(session), &selected, endpoint)?;
        Ok(Self { session, plan })
    }
    fn approve(&self, descriptor: BorrowedFd<'_>) -> i32 {
        // The owning session and borrowed descriptor remain alive for the entire call.
        unsafe {
            pyxis_ovpn_tun_approve(
                self.session.handle.as_ptr(),
                self.plan.generation(),
                descriptor.as_raw_fd(),
            )
        }
    }
    fn approve_test_pipe(self, descriptor: BorrowedFd<'_>) -> i32 {
        // Test library only: the native duplicate follows the same ownership path.
        unsafe {
            pyxis_ovpn_test_approve_pipe(
                self.session.handle.as_ptr(),
                self.plan.generation(),
                descriptor.as_raw_fd(),
            )
        }
    }
}

pub(super) fn check() {
    let (other, _) = begin(2);
    for mode in 0..6 {
        let (session, _) = begin(2);
        let reviewed = ReviewedTun::full(&session).unwrap();
        assert_eq!(reviewed.plan.generation(), read(&other).generation);
        let (mut reader, mut writer) = pipe().unwrap();
        assert_eq!(reviewed.approve(reader.as_fd()), 3); // Ordinary API refuses a pipe.
        let cancelled = mode % 2 == 1;
        if cancelled {
            assert_eq!(unsafe { pyxis_ovpn_cancel(session.handle.as_ptr()) }, 0);
        }
        assert_eq!(
            reviewed.approve_test_pipe(reader.as_fd()),
            if cancelled { 4 } else { 0 }
        );
        writer.write_all(b"x").unwrap();
        let mut byte = [0];
        reader.read_exact(&mut byte).unwrap(); // The host descriptor was never consumed.
        assert_eq!(byte, *b"x");
        assert_eq!(read(&other).state, 2); // Same generation, different owning handle.
        drop(reader);
        drop(session); // Join finishes queued rollback or consumer ownership cleanup.
        assert_eq!(
            writer.write(b"x").unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
    }
    drop(other);
    println!(
        "OpenVPN Rust fd ownership: bound reviews, borrowed descriptors, refusal, approval/cancel, and joined cleanup passed."
    );
}

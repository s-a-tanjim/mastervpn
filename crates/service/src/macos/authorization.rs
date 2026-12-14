//! Who may change networking on macOS. UNVERIFIED on a real Mac.
//!
//! The reading of the Linux polkit rule (`allow_active`) and the Windows
//! console-session rule:
//!
//! - any local user who can open the socket may read Status;
//! - root, and the user who owns `/dev/console` (the user at the login
//!   session on the screen), may Connect, Disconnect and answer prompts;
//! - everyone else is refused. The daemon never prompts.
//!
//! Known gap: the console user is also allowed from an SSH session, where
//! Windows refuses Remote Desktop. The daemon cannot tell the two apart from a
//! UID alone.
use crate::Peer;
use std::{os::unix::fs::MetadataExt, pin::Pin};

const CONSOLE: &str = "/dev/console";

/// At the login window the console is owned by root, which grants no one.
pub(super) fn decide(caller_uid: u32, console_uid: Option<u32>) -> bool {
    caller_uid == 0 || console_uid.is_some_and(|uid| uid != 0 && uid == caller_uid)
}

fn console_owner() -> Option<u32> {
    std::fs::metadata(CONSOLE).ok().map(|m| m.uid())
}

pub(super) fn authorize(peer: Peer) -> Pin<Box<dyn std::future::Future<Output = bool> + Send>> {
    Box::pin(async move { decide(peer.uid, console_owner()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_and_the_console_user_may_control_networking() {
        assert!(decide(0, None));
        assert!(decide(0, Some(501)));
        assert!(decide(501, Some(501)));
    }

    #[test]
    fn other_users_and_the_login_window_grant_nothing() {
        assert!(!decide(502, Some(501)));
        assert!(!decide(501, None));
        // At the login window /dev/console belongs to root: no ordinary user qualifies.
        assert!(!decide(501, Some(0)));
    }
}

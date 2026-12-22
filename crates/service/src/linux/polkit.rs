//! Per-request authorization through polkit, as NetworkManager does: users at
//! the active local session may control connections; others need an
//! administrator's rule. Every failure to ask is a refusal.
use crate::{Peer, wireguard::dns::system_bus};
use std::{collections::HashMap, fs, time::Duration};
use zbus::zvariant::Value;

/// Must match `packaging/linux/app.mastervpn.network-control.policy`.
pub const ACTION: &str = "app.mastervpn.network-control";
/// Editing this computer's connections, in the same policy file.
pub(crate) const HOST_ACTION: &str = "app.mastervpn.host-network";
const SERVICE: &str = "org.freedesktop.PolicyKit1";
const PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
const INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";
// Well inside the desktop client's two-second request deadline; slower means refused.
const DEADLINE: Duration = Duration::from_secs(1);

tokio::task_local! {
    /// The caller's start time, read when its connection was accepted: see
    /// [`stamp`]. `None` when it could not be bound to the connecting user.
    pub(crate) static CALLER_START: Option<u64>;
}

/// The start time of `pid`, but only while that process's effective UID is
/// the socket peer's. Read before the request, so the process that connected
/// is the one polkit is asked about, not a later owner of a reused PID.
pub(crate) fn stamp(pid: u32, uid: u32) -> Option<u64> {
    let started = start_time(pid)?;
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    // Read again: the status must belong to the process whose start time we have.
    (parse_effective_uid(&status)? == uid && start_time(pid)? == started).then_some(started)
}

/// The process that sent a request. The start time binds a decision to it,
/// so a reused PID cannot borrow another process's authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Caller {
    pub(crate) pid: u32,
    pub(crate) started: u64,
    pub(crate) uid: u32,
}

impl Caller {
    /// Needs the start time [`stamp`]ed for this connection
    /// ([`CALLER_START`]); there is no caller without one, or outside its
    /// scope.
    pub(crate) fn of(peer: Peer) -> Option<Self> {
        Some(Self {
            pid: peer.pid?,
            started: CALLER_START.try_with(|started| *started).ok()??,
            uid: peer.uid,
        })
    }

    pub(crate) fn alive(self) -> bool {
        start_time(self.pid) == Some(self.started)
    }
}

/// Whether the peer may control connections.
pub async fn authorized(peer: Peer) -> bool {
    if peer.uid == 0 {
        return true;
    }
    match Caller::of(peer) {
        Some(caller) => check(ACTION, caller).await.is_some(),
        None => false,
    }
}

/// polkit's details when it allows `action` to the caller now, `None` when it
/// does not.
pub(crate) async fn check(action: &str, caller: Caller) -> Option<HashMap<String, String>> {
    tokio::time::timeout(DEADLINE, ask(action, caller))
        .await
        .ok()?
        // The caller still runs: its PID was not reused while polkit decided.
        .filter(|_| caller.alive())
}

async fn ask(action: &str, caller: Caller) -> Option<HashMap<String, String>> {
    let uid = i32::try_from(caller.uid).ok()?;
    let connection = system_bus().await.ok()?;
    let proxy = zbus::Proxy::new(&connection, SERVICE, PATH, INTERFACE)
        .await
        .ok()?;
    let subject: (&str, HashMap<&str, Value>) = (
        "unix-process",
        HashMap::from([
            ("pid", Value::U32(caller.pid)),
            ("start-time", Value::U64(caller.started)),
            ("uid", Value::I32(uid)),
        ]),
    );
    let details: HashMap<&str, &str> = HashMap::new();
    // No interactive prompt: requests are short and bounded; see the policy file.
    const FLAGS: u32 = 0;
    let reply: zbus::Result<(bool, bool, HashMap<String, String>)> = proxy
        .call("CheckAuthorization", &(subject, action, details, FLAGS, ""))
        .await;
    match reply {
        Ok((true, _, details)) => Some(details),
        _ => None,
    }
}

/// Field 22 of /proc/PID/stat, in clock ticks since boot.
fn start_time(pid: u32) -> Option<u64> {
    parse_start_time(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

fn parse_start_time(stat: &str) -> Option<u64> {
    // The command name may contain spaces and parentheses; fields resume after the last ')'.
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// The second (effective) UID of the `Uid:` line of /proc/PID/status.
fn parse_effective_uid(status: &str) -> Option<u32> {
    let line = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_time_skips_hostile_command_names() {
        let fields = (3..=52)
            .map(|field| field.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            parse_start_time(&format!("42 (a) b) c) {fields}")),
            Some(22)
        );
        assert_eq!(parse_start_time(&format!("42 (plain) {fields}")), Some(22));
        assert_eq!(parse_start_time("42 (cut) S 1 2"), None);
        assert_eq!(parse_start_time("no parenthesis"), None);
        // Our own process has a real start time.
        assert!(start_time(std::process::id()).is_some());
    }

    #[tokio::test]
    async fn missing_or_foreign_identity_is_refused_without_asking() {
        assert!(authorized(Peer { uid: 0, pid: None }).await);
        assert!(
            !authorized(Peer {
                uid: 1000,
                pid: None
            })
            .await
        );
        // A process that does not exist has no start time.
        assert!(
            !CALLER_START
                .scope(
                    stamp(u32::MAX, 1000),
                    authorized(Peer {
                        uid: 1000,
                        pid: Some(u32::MAX)
                    })
                )
                .await
        );
    }

    #[test]
    fn effective_uid_is_the_second_field() {
        let status =
            "Name:\tdesktop\nUmask:\t0022\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_effective_uid(status), Some(0));
        assert_eq!(
            parse_effective_uid("Uid:\t1000\t1001\t1000\t1000\n"),
            Some(1001)
        );
        assert_eq!(parse_effective_uid("Uid:\t1000\n"), None);
        assert_eq!(parse_effective_uid("Name:\tUid: 5 6\n"), None);
        assert_eq!(parse_effective_uid(""), None);
    }

    #[test]
    fn stamp_needs_the_peer_uid() {
        let pid = std::process::id();
        // SAFETY: geteuid has no arguments or pointer access.
        let uid = unsafe { libc::geteuid() };
        assert_eq!(stamp(pid, uid), start_time(pid));
        assert!(stamp(pid, uid).is_some());
        assert_eq!(stamp(pid, uid.wrapping_add(1)), None);
        assert_eq!(stamp(u32::MAX, uid), None);
    }

    #[tokio::test]
    async fn an_unstamped_caller_is_refused_without_asking() {
        // SAFETY: geteuid has no arguments or pointer access.
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            return; // root needs no stamp
        }
        let peer = Peer {
            uid,
            pid: Some(std::process::id()),
        };
        // Outside the connection's scope, and inside it without a start time.
        assert!(!authorized(peer).await);
        assert!(!CALLER_START.scope(None, authorized(peer)).await);
    }
}

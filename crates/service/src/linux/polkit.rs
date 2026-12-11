//! Per-request authorization through polkit, as NetworkManager does: users at
//! the active local session may control connections; others need an
//! administrator's rule. Every failure to ask is a refusal.
use crate::{Peer, wireguard::dns::system_bus};
use std::{collections::HashMap, fs, time::Duration};
use zbus::zvariant::Value;

/// Must match `packaging/linux/app.mastervpn.network-control.policy`.
pub const ACTION: &str = "app.mastervpn.network-control";
const SERVICE: &str = "org.freedesktop.PolicyKit1";
const PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
const INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";
// Well inside the desktop client's two-second request deadline; slower means refused.
const DEADLINE: Duration = Duration::from_secs(1);

pub async fn authorized(peer: Peer) -> bool {
    if peer.uid == 0 {
        return true;
    }
    let Some(pid) = peer.pid else {
        return false;
    };
    // The start time binds the decision to this process, so a reused PID
    // cannot borrow another process's authorization.
    let Some(start_time) = start_time(pid) else {
        return false;
    };
    let Ok(uid) = i32::try_from(peer.uid) else {
        return false;
    };
    tokio::time::timeout(DEADLINE, check(pid, start_time, uid))
        .await
        .unwrap_or(false)
}

async fn check(pid: u32, start_time: u64, uid: i32) -> bool {
    let Ok(connection) = system_bus().await else {
        return false;
    };
    let Ok(proxy) = zbus::Proxy::new(&connection, SERVICE, PATH, INTERFACE).await else {
        return false;
    };
    let subject: (&str, HashMap<&str, Value>) = (
        "unix-process",
        HashMap::from([
            ("pid", Value::U32(pid)),
            ("start-time", Value::U64(start_time)),
            ("uid", Value::I32(uid)),
        ]),
    );
    let details: HashMap<&str, &str> = HashMap::new();
    // No interactive prompt: requests are short and bounded; see the policy file.
    const FLAGS: u32 = 0;
    let reply: zbus::Result<(bool, bool, HashMap<String, String>)> = proxy
        .call("CheckAuthorization", &(subject, ACTION, details, FLAGS, ""))
        .await;
    matches!(reply, Ok((true, _, _)))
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
            !authorized(Peer {
                uid: 1000,
                pid: Some(u32::MAX)
            })
            .await
        );
    }
}

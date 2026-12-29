//! Best-effort wakeups only. Full policy inspection remains authoritative.
use futures_util::FutureExt;
use rtnetlink::sys::{AsyncSocket, SocketAddr, TokioSocket, protocols::NETLINK_ROUTE};
use std::{future::poll_fn, io, time::Duration};
use tokio::{sync::watch, task::JoinHandle};

// Group numbers are not bind() masks. Include policy rules for both IP families.
const GROUPS: u32 = (1 << (libc::RTNLGRP_LINK - 1))
    | (1 << (libc::RTNLGRP_IPV4_IFADDR - 1))
    | (1 << (libc::RTNLGRP_IPV6_IFADDR - 1))
    | (1 << (libc::RTNLGRP_IPV4_ROUTE - 1))
    | (1 << (libc::RTNLGRP_IPV6_ROUTE - 1))
    | (1 << (libc::RTNLGRP_IPV4_RULE - 1))
    | (1 << (libc::RTNLGRP_IPV6_RULE - 1));

// nfnetlink multicast group for nftables ruleset changes (NFNLGRP_NFTABLES).
const NFNLGRP_NFTABLES: u32 = 7;
/// Most notices read in one round before yielding to other work.
const DRAIN_LIMIT: usize = 4096;
/// Before a socket that failed is opened again. The periodic checks go on
/// meanwhile.
const REOPEN: Duration = Duration::from_secs(5);

pub(crate) struct Monitor {
    changes: watch::Receiver<()>,
    worker: JoinHandle<()>,
}

impl Monitor {
    /// Link, address, route and rule changes for both IP families.
    pub fn start() -> io::Result<Self> {
        Self::subscribe(NETLINK_ROUTE, GROUPS, |_| true)
    }

    /// nftables table, chain, set and rule changes. Set elements are left
    /// out: the DNS forwarder adds them for every new address it learns, and
    /// a full check each time would cost more than the periodic one.
    pub fn firewall() -> io::Result<Self> {
        Self::subscribe(
            libc::NETLINK_NETFILTER as isize,
            1 << (NFNLGRP_NFTABLES - 1),
            structural,
        )
    }

    fn subscribe(protocol: isize, groups: u32, relevant: fn(&[u8]) -> bool) -> io::Result<Self> {
        let mut socket = open(protocol, groups)?;
        let (sender, changes) = watch::channel(());
        let worker = tokio::spawn(async move {
            loop {
                forward(&socket, relevant, &sender).await;
                crate::log_warn!(
                    "network",
                    "Watching for network changes failed; starting again."
                );
                // Each notice requests an inspection: now, and for what changed
                // while nobody watched.
                sender.send_replace(());
                socket = loop {
                    tokio::time::sleep(REOPEN).await;
                    if let Ok(socket) = open(protocol, groups) {
                        break socket;
                    }
                };
                sender.send_replace(());
            }
        });
        Ok(Self { changes, worker })
    }

    pub fn changes(&self) -> watch::Receiver<()> {
        self.changes.clone()
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

fn open(protocol: isize, groups: u32) -> io::Result<TokioSocket> {
    let mut socket = TokioSocket::new(protocol)?;
    socket.socket_ref().set_rx_buf_sz(64 * 1024)?;
    socket.socket_mut().bind(&SocketAddr::new(0, groups))?;
    Ok(socket)
}

/// Passes `socket`'s notices on until it fails.
async fn forward(socket: &TokioSocket, relevant: fn(&[u8]) -> bool, sender: &watch::Sender<()>) {
    // Truncation is harmless: payloads are neither parsed nor trusted.
    // Fixed storage avoids the allocating, unbounded message stream.
    let mut storage = [0u8; 8192];
    // One datagram, judged by its message headers.
    let receive =
        |socket: &TokioSocket, storage: &mut [u8; 8192], cx: &mut std::task::Context<'_>| {
            let mut buffer = &mut storage[..];
            let polled = socket.poll_recv_from(cx, &mut buffer);
            let length = 8192 - buffer.len();
            polled.map(|result| match activity(&result) {
                Activity::Changed if result.is_ok() && !relevant(&storage[..length]) => {
                    Activity::Ignore
                }
                seen => seen,
            })
        };
    loop {
        let mut seen = poll_fn(|cx| receive(socket, &mut storage, cx)).await;
        // Drain what is already queued, so a burst of notices becomes
        // one wakeup instead of one inspection per notice.
        for _ in 0..DRAIN_LIMIT {
            if seen == Activity::Stopped {
                break;
            }
            let Some(next) = poll_fn(|cx| receive(socket, &mut storage, cx)).now_or_never() else {
                break;
            };
            seen = seen.merge(next);
        }
        match seen {
            Activity::Changed => {
                sender.send_replace(());
            }
            Activity::Ignore => {}
            Activity::Stopped => return,
        }
        // Rate-limit wakeups without delaying the first one or letting
        // notification traffic monopolize the executor/runtime.
        tokio::time::sleep(crate::changes::NOTICE_PAUSE).await;
    }
}

/// Whether a datagram from nfnetlink changes anything but set elements.
/// Unreadable or truncated headers count as a change.
fn structural(datagram: &[u8]) -> bool {
    // nfnetlink message type: subsystem << 8 | message.
    const NFT: u16 = 10 << 8;
    const IGNORED: [u16; 3] = [
        NFT | 12, // NFT_MSG_NEWSETELEM
        NFT | 14, // NFT_MSG_DELSETELEM
        NFT | 15, // NFT_MSG_NEWGEN, sent after every transaction
    ];
    let mut rest = datagram;
    if rest.is_empty() {
        return true;
    }
    while !rest.is_empty() {
        if rest.len() < 16 {
            return true;
        }
        let length = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes(rest[4..6].try_into().unwrap());
        if !IGNORED.contains(&kind) {
            return true;
        }
        if length < 16 {
            return true;
        }
        // Messages are 4-byte aligned; a truncated last one is judged by its header.
        rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    false
}

#[derive(Debug, PartialEq, Eq)]
enum Activity {
    Changed,
    Ignore,
    Stopped,
}

impl Activity {
    /// What a drained burst amounts to: any stop wins, then any change.
    fn merge(self, next: Self) -> Self {
        match (self, next) {
            (Self::Stopped, _) | (_, Self::Stopped) => Self::Stopped,
            (Self::Changed, _) | (_, Self::Changed) => Self::Changed,
            _ => Self::Ignore,
        }
    }
}

fn activity(result: &io::Result<SocketAddr>) -> Activity {
    match result {
        // Authenticate the recvfrom address, never a sender ID in the payload.
        Ok(address) if address.port_number() == 0 => Activity::Changed,
        Ok(_) => Activity::Ignore,
        // Dropped datagrams also require a full state inspection.
        Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => Activity::Changed,
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Activity::Ignore,
        Err(_) => Activity::Stopped,
    }
}

#[cfg(test)]
use crate::changes::changed;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_kernel_notifications_or_overflow_request_policy_inspection() {
        assert_eq!(activity(&Ok(SocketAddr::new(0, GROUPS))), Activity::Changed);
        assert_eq!(
            activity(&Ok(SocketAddr::new(1000, GROUPS))),
            Activity::Ignore
        );
        assert_eq!(
            activity(&Err(io::Error::from_raw_os_error(libc::ENOBUFS))),
            Activity::Changed
        );
        assert_eq!(
            activity(&Err(io::Error::from_raw_os_error(libc::EINTR))),
            Activity::Ignore
        );
        assert_eq!(
            activity(&Err(io::Error::from_raw_os_error(libc::EIO))),
            Activity::Stopped
        );
        assert_eq!(GROUPS, 0x405d1);
    }

    #[test]
    fn set_element_and_generation_notices_do_not_wake_a_check() {
        let message = |kind: u16, length: u32| {
            let mut bytes = length.to_ne_bytes().to_vec();
            bytes.extend(kind.to_ne_bytes());
            bytes.resize(length as usize, 0);
            bytes
        };
        let element = message(0x0a0c, 40);
        let generation = message(0x0a0f, 28);
        let rule = message(0x0a06, 64);
        assert!(!structural(&[element.clone(), generation.clone()].concat()));
        assert!(!structural(&message(0x0a0e, 20)));
        assert!(structural(&[element.clone(), rule].concat()));
        assert!(structural(&message(0x0a02, 24))); // a deleted table
        // Truncated: a whole header still decides; a partial one wakes a check.
        assert!(!structural(&element[..20]));
        assert!(structural(&element[..10]));
        assert!(structural(&[]));
        // A header claiming less than itself is malformed.
        let mut short = message(0x0a0c, 16);
        short[..4].copy_from_slice(&8u32.to_ne_bytes());
        assert!(structural(&short));
    }

    #[test]
    fn a_drained_burst_reports_its_strongest_activity() {
        use Activity::*;
        assert_eq!(Ignore.merge(Ignore), Ignore);
        assert_eq!(Ignore.merge(Changed), Changed);
        assert_eq!(Changed.merge(Ignore), Changed);
        assert_eq!(Changed.merge(Stopped), Stopped);
        assert_eq!(Stopped.merge(Ignore), Stopped);
    }

    #[tokio::test]
    async fn bursts_coalesce_and_a_closed_source_wakes_once_then_disables_itself() {
        let (sender, receiver) = watch::channel(());
        let mut receiver = Some(receiver);
        for _ in 0..10_000 {
            sender.send_replace(());
        }
        changed(&mut receiver).await;
        assert!(!receiver.as_ref().unwrap().has_changed().unwrap());
        drop(sender);
        changed(&mut receiver).await;
        assert!(receiver.is_none());
        assert!(
            tokio::time::timeout(Duration::from_millis(10), changed(&mut receiver))
                .await
                .is_err()
        );
        let (sender, channel) = watch::channel(());
        sender.send_replace(());
        drop(sender);
        let mut receiver = Some(channel);
        changed(&mut receiver).await;
        assert!(receiver.is_none());
    }

    #[tokio::test]
    #[ignore = "requires root and private mount/network namespaces on a disposable Linux VM"]
    async fn nftables_changes_reach_monitor_except_set_elements() {
        crate::wireguard::openvpn::require_isolation().expect("isolated VM namespaces required");
        let nft = |script: &str| {
            let status = std::process::Command::new("nft")
                .args(["-f", "-"])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .and_then(|mut child| {
                    use std::io::Write;
                    child.stdin.take().unwrap().write_all(script.as_bytes())?;
                    child.wait()
                })
                .unwrap();
            assert!(status.success(), "nft {script}");
        };
        let monitor = Monitor::firewall().expect("subscribe to nftables notifications");
        let mut changes = monitor.changes();
        let name = format!("mvnt{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        nft(&format!(
            "add table inet {name}\nadd set inet {name} s {{ type ipv4_addr; }}\n"
        ));
        let created = tokio::time::timeout(Duration::from_secs(2), changes.changed()).await;
        // Let the rate limit pass, then change only an element.
        tokio::time::sleep(Duration::from_millis(600)).await;
        changes.borrow_and_update();
        nft(&format!("add element inet {name} s {{ 192.0.2.1 }}\n"));
        let element = tokio::time::timeout(Duration::from_secs(1), changes.changed()).await;
        nft(&format!("delete table inet {name}\n"));
        created
            .expect("table creation notice before the deadline")
            .expect("listener still alive");
        assert!(element.is_err(), "a set element alone woke a check");
        tokio::time::timeout(Duration::from_secs(2), changes.changed())
            .await
            .expect("table deletion notice before the deadline")
            .expect("listener still alive");
    }

    #[tokio::test]
    #[ignore = "requires root and private mount/network namespaces on a disposable Linux VM"]
    async fn kernel_link_change_reaches_monitor() {
        use futures_util::TryStreamExt;
        use rtnetlink::LinkDummy;

        crate::wireguard::openvpn::require_isolation().expect("isolated VM namespaces required");
        let monitor = Monitor::start().expect("subscribe to route notifications");
        let mut changes = monitor.changes();
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        let task = tokio::spawn(connection);
        let name = format!("mvnt{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        handle
            .link()
            .add(LinkDummy::new(&name).build())
            .execute()
            .await
            .unwrap();
        let observed = tokio::time::timeout(Duration::from_secs(2), changes.changed()).await;
        // Remove the exact link created above even if the notification was lost.
        let link = handle
            .link()
            .get()
            .match_name(name)
            .execute()
            .try_next()
            .await
            .unwrap()
            .unwrap();
        handle
            .link()
            .del(link.header.index)
            .execute()
            .await
            .unwrap();
        task.abort();
        observed
            .expect("kernel link event before the deadline")
            .expect("listener still alive");
    }
}

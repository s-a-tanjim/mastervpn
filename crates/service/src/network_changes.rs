//! Best-effort wakeups only. Full policy inspection remains authoritative.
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

pub(crate) struct Monitor {
    changes: watch::Receiver<()>,
    worker: JoinHandle<()>,
}

impl Monitor {
    pub fn start() -> io::Result<Self> {
        let mut socket = TokioSocket::new(NETLINK_ROUTE)?;
        socket.socket_ref().set_rx_buf_sz(64 * 1024)?;
        socket.socket_mut().bind(&SocketAddr::new(0, GROUPS))?;
        let (sender, changes) = watch::channel(());
        let worker = tokio::spawn(async move {
            // Truncation is harmless: payloads are neither parsed nor trusted.
            // Fixed storage avoids the allocating, unbounded message stream.
            let mut storage = [0u8; 8192];
            loop {
                let result =
                    poll_fn(|cx| socket.poll_recv_from(cx, &mut storage.as_mut_slice())).await;
                match activity(&result) {
                    Activity::Changed => {
                        sender.send_replace(());
                    }
                    Activity::Ignore => {}
                    Activity::Stopped => {
                        // A closed watcher requests one final inspection, then
                        // the executor continues its ordinary periodic checks.
                        break;
                    }
                }
                // Coalesce bursts without delaying the first wakeup or allowing
                // notification traffic to monopolize the executor/runtime.
                tokio::time::sleep(Duration::from_millis(250)).await;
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

#[derive(Debug, PartialEq, Eq)]
enum Activity {
    Changed,
    Ignore,
    Stopped,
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

/// Closing a source wakes once; it must not create a busy loop or stop polling.
pub(crate) async fn changed(changes: &mut Option<watch::Receiver<()>>) {
    if let Some(receiver) = changes {
        if receiver.changed().await.is_err() || receiver.has_changed().is_err() {
            *changes = None;
        }
    } else {
        std::future::pending::<()>().await;
    }
}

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

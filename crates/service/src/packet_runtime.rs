//! A thread of its own for a userspace tunnel's packets, so that a tunnel under
//! full load does not hold up the thread that answers requests and checks the
//! guard.
use std::{future::Future, io, time::Duration};
use tokio::{
    runtime::{Builder, Handle},
    sync::oneshot,
};

/// Calls that the tunnel still has under way may take this long at the end.
const LAST_CALLS: Duration = Duration::from_secs(1);

/// Its thread, and with it every task and socket on it, ends when this is
/// dropped; [`PacketRuntime::stop`] also waits for that.
pub(crate) struct PacketRuntime {
    handle: Handle,
    /// Ends the thread once dropped.
    running: oneshot::Sender<()>,
    ended: oneshot::Receiver<()>,
}

impl PacketRuntime {
    pub(crate) fn start() -> io::Result<Self> {
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let handle = runtime.handle().clone();
        let (running, stopped) = oneshot::channel::<()>();
        let (end, ended) = oneshot::channel();
        std::thread::Builder::new()
            .name("packets".into())
            .spawn(move || {
                let _ = runtime.block_on(stopped);
                // Here, and not where the executor's own runtime runs.
                runtime.shutdown_timeout(LAST_CALLS);
                let _ = end.send(());
            })?;
        Ok(Self {
            handle,
            running,
            ended,
        })
    }

    /// Runs `work` on the thread. What it opens or spawns stays there. An error
    /// if it panicked.
    pub(crate) async fn run<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
    ) -> io::Result<T> {
        self.handle.spawn(work).await.map_err(io::Error::other)
    }

    /// Returns once everything on the thread is dropped.
    pub(crate) async fn stop(self) {
        drop(self.running);
        let _ = self.ended.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::Ipv4Addr, sync::mpsc};
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn work_runs_beside_the_caller_and_its_sockets_go_at_the_stop() {
        let packets = PacketRuntime::start().unwrap();
        let (address, thread) = packets
            .run(async {
                let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let address = socket.local_addr().unwrap();
                tokio::spawn(async move {
                    let mut buffer = [0; 16];
                    loop {
                        let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
                        socket.send_to(&buffer[..length], from).await.unwrap();
                    }
                });
                (address, std::thread::current().id())
            })
            .await
            .unwrap();
        assert_ne!(thread, std::thread::current().id());
        // Its tasks go on while this thread is blocked.
        let asker = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        asker
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        asker.send_to(b"packet", address).unwrap();
        let mut buffer = [0; 16];
        assert_eq!(asker.recv(&mut buffer).unwrap(), 6);

        packets.stop().await;
        std::net::UdpSocket::bind(address).unwrap();
    }

    #[tokio::test]
    async fn dropping_it_ends_its_tasks_and_a_panic_is_an_error() {
        let packets = PacketRuntime::start().unwrap();
        assert!(packets.run(async { panic!("on purpose") }).await.is_err());
        let (held, gone) = mpsc::channel::<()>();
        packets
            .run(async move {
                tokio::spawn(async move {
                    let _held = held;
                    std::future::pending::<()>().await
                });
            })
            .await
            .unwrap();
        drop(packets);
        assert_eq!(
            gone.recv_timeout(Duration::from_secs(10)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
    }
}

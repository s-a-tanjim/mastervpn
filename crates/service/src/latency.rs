//! Tunnel latency: the round trip of a small DNS exchange with the session's
//! own DNS server, sent out of the tunnel device.
//!
//! The session's lookups already take this path, so the guard permits it and
//! the probe reaches no one new. Any reply to the query counts, a refusal
//! included: the time is measured, not the answer.
#[cfg(target_os = "linux")]
use crate::names::bind_to_index;
use crate::names::forwarder::{raw, unspecified};
#[cfg(windows)]
use crate::windows::bind_to_index;
use mastervpn_core::connection::LatencySample;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, task::JoinHandle};

const PORT: u16 = 53;
const INTERVAL: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(2);

/// Probes for as long as it lives; dropping it stops the task.
pub(crate) struct Probe {
    latest: Arc<Mutex<Option<LatencySample>>>,
    task: JoinHandle<()>,
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Probe {
    /// `None` when the session has no DNS server to measure against.
    pub fn start(index: u32, servers: &[IpAddr]) -> Option<Self> {
        Self::start_at(
            index,
            servers
                .iter()
                .map(|server| SocketAddr::new(*server, PORT))
                .collect(),
        )
    }

    fn start_at(index: u32, targets: Vec<SocketAddr>) -> Option<Self> {
        if index == 0 || targets.is_empty() {
            return None;
        }
        let latest = Arc::new(Mutex::new(None));
        let shared = latest.clone();
        let task = tokio::spawn(async move {
            loop {
                let round_trip = measure(index, &targets).await;
                *shared.lock().unwrap() = Some(LatencySample { round_trip });
                tokio::time::sleep(INTERVAL).await;
            }
        });
        Some(Self { latest, task })
    }

    /// `None` until the first probe finishes.
    pub fn latest(&self) -> Option<LatencySample> {
        *self.latest.lock().unwrap()
    }
}

/// The first server that answers decides; the others are fallbacks.
async fn measure(index: u32, targets: &[SocketAddr]) -> Option<Duration> {
    for target in targets {
        if let Ok(Ok(time)) = tokio::time::timeout(TIMEOUT, exchange(index, *target)).await {
            return Some(time);
        }
    }
    None
}

async fn exchange(index: u32, target: SocketAddr) -> io::Result<Duration> {
    let socket = UdpSocket::bind(SocketAddr::new(unspecified(target.ip()), 0)).await?;
    bind_to_index(raw(&socket), index, target.is_ipv6())?;
    socket.connect(target).await?;
    let random = uuid::Uuid::new_v4();
    let id = [random.as_bytes()[0], random.as_bytes()[1]];
    let sent = Instant::now();
    socket.send(&query(id)).await?;
    let mut buffer = [0u8; 512];
    loop {
        let length = socket.recv(&mut buffer).await?;
        if is_reply(&buffer[..length], id) {
            return Ok(sent.elapsed());
        }
    }
}

/// `. IN NS` with recursion desired: every resolver holds or refuses it at once.
fn query(id: [u8; 2]) -> [u8; 17] {
    [
        id[0], id[1], // identifier
        0x01, 0x00, // flags: recursion desired
        0, 1, 0, 0, 0, 0, 0, 0, // one question, no other records
        0, // the root name
        0, 2, // type NS
        0, 1, // class IN
    ]
}

fn is_reply(message: &[u8], id: [u8; 2]) -> bool {
    message.len() >= 12 && message[..2] == id && message[2] & 0x80 != 0
}

/// On Linux only: they bind to its loopback interface.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn loopback() -> u32 {
        // SAFETY: a NUL-terminated static name.
        unsafe { libc::if_nametoindex(c"lo".as_ptr()) }
    }

    async fn wait(probe: &Probe) -> LatencySample {
        loop {
            if let Some(sample) = probe.latest() {
                return sample;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn times_the_matching_reply_and_ignores_other_datagrams() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 64];
            let (length, client) = server.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[2..length], &query([0, 0])[2..]);
            let mut reply = buffer[..length].to_vec();
            reply[2] |= 0x80;
            let mut stray = reply.clone();
            stray[0] ^= 0xff;
            // A wrong identifier and an echoed query are not the answer.
            server.send_to(&stray, client).await.unwrap();
            server.send_to(&buffer[..length], client).await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            server.send_to(&reply, client).await.unwrap();
        });
        let probe = Probe::start_at(loopback(), vec![target]).unwrap();
        assert!(probe.latest().is_none());
        let time = wait(&probe).await.round_trip.unwrap();
        assert!(time >= Duration::from_millis(30) && time < TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn reports_no_reply_separately_from_not_measured() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = silent.local_addr().unwrap();
        let probe = Probe::start_at(loopback(), vec![target]).unwrap();
        assert_eq!(wait(&probe).await, LatencySample { round_trip: None });
        assert!(Probe::start(loopback(), &[]).is_none());
        assert!(Probe::start(0, &[target.ip()]).is_none());
    }
}

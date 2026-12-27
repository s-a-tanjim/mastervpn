//! The ordinary connection the Routing page calls "Direct": the default
//! route of the main routing table and the address of its interface. Read
//! from local kernel state only; nothing is sent anywhere.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use mastervpn_core::{
    connection::model::LatencyStatistics,
    model::{DirectNetwork, DirectStatistics},
};
use std::{
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
pub fn read() -> Option<DirectNetwork> {
    // VPN sessions route through their own tables, so the main table keeps
    // describing the direct path while one is connected.
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    let (interface, gateway) = default_route(&table)?;
    Some(DirectNetwork {
        address: interface_address(&interface).map(|address| address.to_string()),
        gateway: gateway.map(|gateway| gateway.to_string()),
        interface,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn read() -> Option<DirectNetwork> {
    None
}

/// Rates between successive readings further apart than this are not shown.
const RATE_WINDOW: Duration = Duration::from_secs(5);
/// How often the gateway is probed, however often the page asks.
const PROBE_INTERVAL: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// What the previous readings left: counters for rates, the latest probe.
#[derive(Default)]
pub struct DirectMeter {
    last: Option<Reading>,
    probe: Probe,
}

struct Reading {
    interface: String,
    received: u64,
    sent: u64,
    at: Instant,
}

#[derive(Default)]
struct Probe {
    /// The interface and gateway the result below belongs to.
    target: Option<(String, Ipv4Addr)>,
    started: Option<Instant>,
    running: bool,
    /// `Some(None)`: the latest probe got no reply.
    latest: Option<Option<Duration>>,
}

pub type SharedMeter = Arc<Mutex<DirectMeter>>;

/// Reads the Direct interface's counters and starts a gateway probe when one
/// is due. The probe runs in the background; its result shows on a later call.
#[cfg(target_os = "linux")]
pub fn statistics(meter: &SharedMeter) -> Option<DirectStatistics> {
    let network = read()?;
    let counters = counters(&network.interface);
    let gateway = network.gateway.as_deref().and_then(|g| g.parse().ok());
    let now = Instant::now();
    let mut state = meter.lock().unwrap();
    let (download, upload) = state.rates(&network.interface, counters, now);
    if let Some(gateway) = gateway
        && state.probe.due(&network.interface, gateway, now)
    {
        let shared = meter.clone();
        let target = (network.interface.clone(), gateway);
        tauri::async_runtime::spawn(async move {
            let round_trip = ping(&target.0, target.1).await;
            let mut state = shared.lock().unwrap();
            if state.probe.target.as_ref() == Some(&target) {
                state.probe.running = false;
                state.probe.latest = round_trip.map(|r| r.ok());
            }
        });
    } else if gateway.is_none() {
        state.probe = Probe::default();
    }
    Some(DirectStatistics {
        interface: network.interface,
        download_bytes_per_second: download.map(|n| n.to_string()),
        upload_bytes_per_second: upload.map(|n| n.to_string()),
        latency: state.probe.latest.map(|round_trip| LatencyStatistics {
            round_trip_micros: round_trip
                .map(|time| u32::try_from(time.as_micros()).unwrap_or(u32::MAX)),
        }),
    })
}

#[cfg(not(target_os = "linux"))]
pub fn statistics(_: &SharedMeter) -> Option<DirectStatistics> {
    None
}

impl DirectMeter {
    /// Bytes per second since the previous reading of the same interface.
    fn rates(
        &mut self,
        interface: &str,
        counters: Option<(u64, u64)>,
        now: Instant,
    ) -> (Option<u64>, Option<u64>) {
        let Some((received, sent)) = counters else {
            self.last = None;
            return (None, None);
        };
        let previous = self.last.replace(Reading {
            interface: interface.to_string(),
            received,
            sent,
            at: now,
        });
        // Another uplink's counters are not comparable with the last ones.
        let Some(previous) = previous.filter(|previous| previous.interface == interface) else {
            return (None, None);
        };
        let elapsed = now.saturating_duration_since(previous.at);
        if elapsed.is_zero()
            || elapsed > RATE_WINDOW
            || received < previous.received
            || sent < previous.sent
        {
            return (None, None);
        }
        let rate =
            |bytes: u64| u64::try_from(u128::from(bytes) * 1000 / elapsed.as_millis().max(1)).ok();
        (
            rate(received - previous.received),
            rate(sent - previous.sent),
        )
    }
}

impl Probe {
    /// Whether to start a probe now; a new target forgets the old result.
    fn due(&mut self, interface: &str, gateway: Ipv4Addr, now: Instant) -> bool {
        let target = (interface.to_string(), gateway);
        if self.target.as_ref() != Some(&target) {
            *self = Probe {
                target: Some(target),
                ..Probe::default()
            };
        }
        if self.running
            || self
                .started
                .is_some_and(|started| now.saturating_duration_since(started) < PROBE_INTERVAL)
        {
            return false;
        }
        self.running = true;
        self.started = Some(now);
        true
    }
}

/// Received and sent bytes of an interface, from sysfs.
#[cfg(target_os = "linux")]
fn counters(interface: &str) -> Option<(u64, u64)> {
    let read = |name: &str| -> Option<u64> {
        std::fs::read_to_string(format!("/sys/class/net/{interface}/statistics/{name}"))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    Some((read("rx_bytes")?, read("tx_bytes")?))
}

/// One ICMP echo to `gateway`, out of `interface` only, from an unprivileged
/// ping socket. `None` when no probe can be sent (ping sockets not allowed
/// for this user, or the socket cannot be held to the interface); an inner
/// error when no reply came in time.
#[cfg(target_os = "linux")]
async fn ping(interface: &str, gateway: Ipv4Addr) -> Option<Result<Duration, ()>> {
    use std::os::fd::FromRawFd;
    // SAFETY: plain socket creation; the descriptor is owned below.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMP,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: a fresh descriptor that nothing else owns.
    let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    // Without this the echo could follow a VPN session's routes instead.
    // SAFETY: a live descriptor and a name buffer of the given length.
    let bound = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            interface.as_ptr().cast(),
            interface.len() as libc::socklen_t,
        )
    };
    if bound != 0 {
        return None;
    }
    let socket = tokio::net::UdpSocket::from_std(socket).ok()?;
    socket.connect((gateway, 0)).await.ok()?;
    let sequence = u16::from_ne_bytes(uuid::Uuid::new_v4().as_bytes()[..2].try_into().unwrap());
    let sent = Instant::now();
    socket.send(&echo_request(sequence)).await.ok()?;
    let reply = async {
        let mut buffer = [0u8; 128];
        loop {
            let length = socket.recv(&mut buffer).await?;
            if is_echo_reply(&buffer[..length], sequence) {
                return Ok::<_, std::io::Error>(sent.elapsed());
            }
        }
    };
    Some(match tokio::time::timeout(PROBE_TIMEOUT, reply).await {
        Ok(Ok(time)) => Ok(time),
        _ => Err(()),
    })
}

/// An echo request; the kernel fills in the identifier and checksum.
#[cfg(any(target_os = "linux", test))]
fn echo_request(sequence: u16) -> [u8; 16] {
    let mut packet = [0u8; 16];
    packet[0] = 8; // echo request
    packet[6..8].copy_from_slice(&sequence.to_be_bytes());
    packet[8..].copy_from_slice(b"mastervp");
    packet
}

#[cfg(any(target_os = "linux", test))]
fn is_echo_reply(packet: &[u8], sequence: u16) -> bool {
    packet.len() >= 8 && packet[0] == 0 && packet[6..8] == sequence.to_be_bytes()
}

/// The lowest-metric IPv4 default route of `/proc/net/route`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn default_route(table: &str) -> Option<(String, Option<std::net::Ipv4Addr>)> {
    const UP: u16 = 0x1;
    const GATEWAY: u16 = 0x2;
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let [
                interface,
                destination,
                gateway,
                flags,
                _,
                _,
                metric,
                mask,
                ..,
            ] = fields[..]
            else {
                return None;
            };
            let flags = u16::from_str_radix(flags, 16).ok()?;
            if destination != "00000000" || mask != "00000000" || flags & UP == 0 {
                return None;
            }
            let named = !interface.is_empty()
                && interface.len() <= 15
                && interface
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-@".contains(&byte));
            if !named {
                return None;
            }
            // The kernel prints the big-endian address as a host integer.
            let gateway = u32::from_str_radix(gateway, 16).ok()?;
            Some((
                metric.parse::<u32>().ok()?,
                interface.to_string(),
                (flags & GATEWAY != 0 && gateway != 0)
                    .then(|| std::net::Ipv4Addr::from(gateway.to_ne_bytes())),
            ))
        })
        .min_by_key(|(metric, ..)| *metric)
        .map(|(_, interface, gateway)| (interface, gateway))
}

#[cfg(target_os = "linux")]
fn interface_address(name: &str) -> Option<std::net::Ipv4Addr> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: on success `list` owns a linked list that is freed below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let mut found = None;
    let mut cursor = list;
    while !cursor.is_null() {
        // SAFETY: `cursor` is a live node of the list returned above.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        if entry.ifa_addr.is_null() || entry.ifa_name.is_null() {
            continue;
        }
        // SAFETY: the list owns a NUL-terminated name and a socket address
        // whose family says which structure it is.
        let matches = unsafe {
            std::ffi::CStr::from_ptr(entry.ifa_name).to_bytes() == name.as_bytes()
                && i32::from((*entry.ifa_addr).sa_family) == libc::AF_INET
        };
        if matches {
            // SAFETY: an AF_INET address is a sockaddr_in.
            let address = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
            found = Some(std::net::Ipv4Addr::from(
                address.sin_addr.s_addr.to_ne_bytes(),
            ));
            break;
        }
    }
    // SAFETY: `list` came from getifaddrs and is not used afterwards.
    unsafe { libc::freeifaddrs(list) };
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";

    #[test]
    fn reads_this_computer_into_addresses_or_reports_nothing() {
        if let Some(network) = read() {
            eprintln!("{network:?}");
            for value in [network.address, network.gateway].into_iter().flatten() {
                value.parse::<std::net::Ipv4Addr>().unwrap();
            }
        }
    }

    #[test]
    fn rates_need_two_close_readings_of_the_same_interface_without_a_reset() {
        let mut meter = DirectMeter::default();
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        assert_eq!(meter.rates("eth0", Some((1000, 500)), at(0)), (None, None));
        assert_eq!(
            meter.rates("eth0", Some((3000, 600)), at(2000)),
            (Some(1000), Some(50))
        );
        // A gap longer than the window, a reset, another interface, no counters.
        assert_eq!(
            meter.rates("eth0", Some((4000, 700)), at(8000)),
            (None, None)
        );
        assert_eq!(meter.rates("eth0", Some((10, 700)), at(9000)), (None, None));
        assert_eq!(
            meter.rates("wlan0", Some((20, 800)), at(9500)),
            (None, None)
        );
        assert_eq!(meter.rates("wlan0", None, at(9800)), (None, None));
        assert_eq!(
            meter.rates("wlan0", Some((20, 800)), at(9900)),
            (None, None)
        );
        assert_eq!(
            meter.rates("wlan0", Some((520, 800)), at(10_400)),
            (Some(1000), Some(0))
        );
    }

    #[test]
    fn a_probe_is_due_every_interval_and_a_new_target_starts_over() {
        let mut probe = Probe::default();
        let start = Instant::now();
        let gateway: Ipv4Addr = [192, 0, 2, 1].into();
        assert!(probe.due("eth0", gateway, start));
        assert!(
            !probe.due("eth0", gateway, start + PROBE_INTERVAL),
            "still running"
        );
        probe.running = false;
        probe.latest = Some(None);
        assert!(!probe.due("eth0", gateway, start + Duration::from_secs(1)));
        assert!(probe.due("eth0", gateway, start + PROBE_INTERVAL));
        probe.running = false;
        probe.latest = Some(Some(Duration::from_millis(3)));
        // Another gateway: the old result does not describe it.
        assert!(probe.due("eth0", [192, 0, 2, 9].into(), start + PROBE_INTERVAL));
        assert_eq!(probe.latest, None);
    }

    #[test]
    fn echo_packets_carry_the_sequence_and_only_matching_replies_count() {
        let request = echo_request(0x1234);
        assert_eq!(request[0], 8);
        assert_eq!(&request[6..8], &[0x12, 0x34]);
        let mut reply = request;
        reply[0] = 0;
        assert!(is_echo_reply(&reply, 0x1234));
        assert!(!is_echo_reply(&reply, 0x1235));
        assert!(!is_echo_reply(&request, 0x1234), "a request is not a reply");
        assert!(!is_echo_reply(&reply[..7], 0x1234));
    }

    /// Exercises the real probe where the host allows ping sockets.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn pings_loopback_when_ping_sockets_are_allowed() {
        match ping("lo", Ipv4Addr::LOCALHOST).await {
            None => eprintln!("ping sockets are not allowed for this user"),
            Some(result) => assert!(result.unwrap() < PROBE_TIMEOUT),
        }
    }

    #[test]
    fn picks_the_lowest_metric_default_route_and_decodes_its_gateway() {
        let gateway = u32::from_ne_bytes([192, 168, 1, 1]);
        let other = u32::from_ne_bytes([10, 0, 0, 1]);
        let table = format!(
            "{HEADER}wlan0\t00000000\t{other:08X}\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
             eth0\t00000000\t{gateway:08X}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
        );
        assert_eq!(
            default_route(&table),
            Some(("eth0".into(), Some([192, 168, 1, 1].into())))
        );
    }

    #[test]
    fn accepts_a_default_route_without_a_gateway_and_ignores_unusable_rows() {
        let table =
            format!("{HEADER}ppp0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\n");
        assert_eq!(default_route(&table), Some(("ppp0".into(), None)));
        for row in [
            "eth0\t00000000\t0101A8C0\t0002\t0\t0\t0\t00000000\t0\t0\t0", // down
            "eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0", // not default
            "bad name\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0",
            "eth0\t00000000\tzz\t0003\t0\t0\t0\t00000000\t0\t0\t0",
            "eth0\t00000000",
        ] {
            assert_eq!(default_route(&format!("{HEADER}{row}\n")), None, "{row}");
        }
        assert_eq!(default_route(""), None);
    }
}

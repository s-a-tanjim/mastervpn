//! Endpoint lookup before protection, for profiles that name their server.
//! Shared by the Windows, macOS and phone controllers; Linux shares only
//! [`ask_servers`]. UNVERIFIED on macOS.
//!
//! Runs only when the user approved it for this connection and only while no
//! guard or tunnel exists, through the system resolver, like the Linux
//! bootstrap path. Answers are pinned for the whole session; a later retry
//! never looks a name up again.
//!
//! While lockdown blocks everything else, the system resolver's own queries
//! are blocked too: the controller then reads this computer's hosts file
//! ([`hosts_file_addresses`]) and otherwise asks its DNS servers itself
//! ([`ask_servers`]), from sockets only its own guard lets out.
#![cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]

use mastervpn_core::{connection::model::FailureCode, wireguard::WireGuardConfig};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::sync::watch;

const PER_LOOKUP: Duration = Duration::from_secs(5);
const OVERALL: Duration = Duration::from_secs(10);

/// An address a tunnel endpoint can sensibly have.
fn usable(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && !address.is_loopback()
        && match address {
            IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().is_none() && !v6.is_unicast_link_local(),
        }
}

pub async fn resolve(
    config: &WireGuardConfig,
    cancel: &watch::Receiver<bool>,
) -> Result<Vec<SocketAddr>, FailureCode> {
    let started = tokio::time::Instant::now();
    let mut cancel = cancel.clone();
    let mut endpoints = Vec::with_capacity(config.peers().len());
    for peer in config.peers() {
        let endpoint = peer.endpoint();
        if let Some(address) = endpoint.socket_addr() {
            endpoints.push(address);
            continue;
        }
        let remaining = OVERALL
            .checked_sub(started.elapsed())
            .ok_or(FailureCode::EndpointResolutionFailed)?
            .min(PER_LOOKUP);
        let host = endpoint.host().to_owned();
        let port = endpoint.port();
        let answers = tokio::select! {
            _ = cancel.changed() => return Err(FailureCode::ControllerStopped),
            found = tokio::time::timeout(remaining, lookup(&host, port)) => {
                found
                    .map_err(|_| FailureCode::EndpointResolutionFailed)?
                    .map_err(|_| FailureCode::EndpointResolutionFailed)?
            }
        };
        if answers.is_empty()
            || answers.len() > 64
            || answers.iter().any(|answer| !usable(answer.ip()))
        {
            return Err(FailureCode::EndpointResolutionFailed);
        }
        endpoints.push(answers[0]);
    }
    Ok(endpoints)
}

/// The approved lookup, as `name`, for an OpenVPN remote or proxy: the first
/// answer the remote's transport family allows, pinned for the session.
#[cfg(any(windows, target_os = "macos", mobile, test))]
pub async fn resolve_remote(
    remote: &mastervpn_core::openvpn::remote::Remote,
    name: &str,
    cancel: &watch::Receiver<bool>,
) -> Result<mastervpn_core::openvpn::remote::TransportTarget, FailureCode> {
    if let Some(target) = remote.numeric_target() {
        return Ok(target);
    }
    let mut cancel = cancel.clone();
    let port = remote.endpoint().port();
    let answers = tokio::select! {
        _ = cancel.changed() => return Err(FailureCode::ControllerStopped),
        found = tokio::time::timeout(OVERALL, lookup(name, port)) => {
            found
                .map_err(|_| FailureCode::EndpointResolutionFailed)?
                .map_err(|_| FailureCode::EndpointResolutionFailed)?
        }
    };
    if answers.is_empty() || answers.len() > 64 || answers.iter().any(|answer| !usable(answer.ip()))
    {
        return Err(FailureCode::EndpointResolutionFailed);
    }
    answers
        .iter()
        .find_map(|answer| remote.resolved_target(answer.ip()))
        .ok_or(FailureCode::EndpointResolutionFailed)
}

/// The approved lookup for an IKEv2, L2TP, PPTP or SSTP server name: the first
/// answer `accept` allows (all but IKEv2 need IPv4), pinned for the session.
#[cfg(any(windows, target_os = "macos", mobile, test))]
pub async fn resolve_host(
    host: &str,
    accept: impl Fn(IpAddr) -> bool,
    cancel: &watch::Receiver<bool>,
) -> Result<IpAddr, FailureCode> {
    let mut cancel = cancel.clone();
    let answers = tokio::select! {
        _ = cancel.changed() => return Err(FailureCode::ControllerStopped),
        found = tokio::time::timeout(OVERALL, lookup(host, 0)) => {
            found
                .map_err(|_| FailureCode::EndpointResolutionFailed)?
                .map_err(|_| FailureCode::EndpointResolutionFailed)?
        }
    };
    if answers.is_empty() || answers.len() > 64 || answers.iter().any(|answer| !usable(answer.ip()))
    {
        return Err(FailureCode::EndpointResolutionFailed);
    }
    answers
        .iter()
        .map(SocketAddr::ip)
        .find(|address| accept(*address))
        .ok_or(FailureCode::EndpointResolutionFailed)
}

/// At most 65 answers for `host`, enough to tell more than 64 apart: from
/// the system resolver, or under lockdown from this computer's DNS servers,
/// asked directly.
async fn lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    #[cfg(windows)]
    if crate::windows::lockdown::enabled() {
        return crate::windows::lockdown::lookup(host, port).await;
    }
    #[cfg(target_os = "macos")]
    if crate::macos::lockdown::enabled() {
        return crate::macos::lockdown::lookup(host, port).await;
    }
    Ok(tokio::net::lookup_host((host, port))
        .await?
        .take(65)
        .collect())
}

/// Asking this computer's DNS servers directly, under lockdown.
#[cfg(desktop)]
mod direct {
    use crate::names::state::DirectServer;
    use mastervpn_core::domain::message::{TYPE_A, TYPE_AAAA, address_query, inspect_answer};
    use std::{
        io,
        net::{IpAddr, SocketAddr, SocketAddrV6},
        time::Duration,
    };
    use tokio::{net::UdpSocket, time::Instant};

    /// Asks `servers` in turn for `hostname` and returns the first answer
    /// with addresses. `prepare` readies each socket before it connects, so
    /// the platform's guard lets it out: bound to the server's interface,
    /// and marked where the platform needs it.
    pub(crate) async fn ask_servers(
        servers: &[DirectServer],
        hostname: &str,
        prepare: impl Fn(&UdpSocket, &DirectServer, bool) -> io::Result<()>,
    ) -> io::Result<Vec<IpAddr>> {
        for server in servers {
            let target = match server.address {
                // A link-local server is only meaningful on its own link.
                IpAddr::V6(address) if address.is_unicast_link_local() => {
                    SocketAddr::V6(SocketAddrV6::new(address, 53, 0, server.index))
                }
                address => SocketAddr::new(address, 53),
            };
            let asked = async {
                let socket = UdpSocket::bind(SocketAddr::new(
                    crate::names::forwarder::unspecified(target.ip()),
                    0,
                ))
                .await?;
                prepare(&socket, server, target.is_ipv6())?;
                socket.connect(target).await?;
                ask_server(&socket, hostname).await
            };
            if let Ok(addresses) = asked.await
                && !addresses.is_empty()
            {
                return Ok(addresses);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "No DNS server of this computer answered.",
        ))
    }

    /// Each of this computer's DNS servers gets this long, in turn.
    const DIRECT_SERVER_TIMEOUT: Duration = Duration::from_secs(2);
    /// Once one family is answered, the other gets this much longer.
    const SECOND_FAMILY_GRACE: Duration = Duration::from_millis(500);

    /// One DNS server's A and AAAA answers for `hostname`, IPv4 first, at most
    /// 64. `socket` is already connected to the server and readied so the
    /// platform's guard lets it out.
    async fn ask_server(socket: &UdpSocket, hostname: &str) -> io::Result<Vec<IpAddr>> {
        let mut queries = Vec::new();
        for qtype in [TYPE_A, TYPE_AAAA] {
            let random = uuid::Uuid::new_v4();
            let id = u16::from_be_bytes([random.as_bytes()[0], random.as_bytes()[1]]);
            let (query, message) = address_query(id, hostname, qtype)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            socket.send(&message).await?;
            queries.push(query);
        }
        let mut answers: [Option<Vec<IpAddr>>; 2] = [None, None];
        let mut deadline = Instant::now() + DIRECT_SERVER_TIMEOUT;
        let mut buffer = vec![0u8; 4096];
        while answers.iter().any(Option::is_none) {
            let Ok(received) = tokio::time::timeout_at(deadline, socket.recv(&mut buffer)).await
            else {
                break;
            };
            let length = received?;
            for (slot, query) in queries.iter().enumerate() {
                if answers[slot].is_some() {
                    continue;
                }
                // Anything that does not answer one of the two questions is ignored.
                if let Ok(answer) = inspect_answer(query, &buffer[..length]) {
                    let ipv4 = query.qtype == TYPE_A;
                    answers[slot] = Some(if answer.rcode == 0 && !answer.truncated {
                        answer
                            .addresses
                            .iter()
                            .map(|found| found.address)
                            .filter(|address| address.is_ipv4() == ipv4)
                            .collect()
                    } else {
                        Vec::new()
                    });
                    deadline = deadline.min(Instant::now() + SECOND_FAMILY_GRACE);
                    break;
                }
            }
        }
        Ok(answers.into_iter().flatten().flatten().take(64).collect())
    }
}
#[cfg(desktop)]
pub(crate) use direct::ask_servers;

/// Reading the hosts file under lockdown, as the system resolver would
/// first. Pure parsing is shared and tested on every host.
mod hosts {
    use std::{io, net::IpAddr};

    /// A larger file is not read at all (large blocklists stay well under).
    pub(crate) const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
    /// A longer line is skipped.
    const MAX_LINE_BYTES: usize = 1024;
    /// As many as one DNS answer may give.
    const MAX_ADDRESSES: usize = 64;

    /// The addresses `contents` gives `hostname`, IPv4 first; empty when no
    /// line names it. Lines ending with `ignored_suffix` (MasterVPN's own
    /// session pin) are skipped, as are lines whose first word is not an
    /// address.
    pub(crate) fn addresses_for(
        contents: &[u8],
        hostname: &str,
        ignored_suffix: Option<&str>,
    ) -> Vec<IpAddr> {
        let wanted = hostname.trim_end_matches('.');
        let contents = contents.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(contents);
        // At most 64 per family, so a huge file stays linear.
        let (mut ipv4, mut ipv6): (Vec<IpAddr>, Vec<IpAddr>) = (Vec::new(), Vec::new());
        for line in contents.split(|&byte| byte == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.len() > MAX_LINE_BYTES
                || ignored_suffix.is_some_and(|suffix| line.ends_with(suffix.as_bytes()))
            {
                continue;
            }
            let line = line.split(|&byte| byte == b'#').next().unwrap_or_default();
            let mut words = line
                .split(u8::is_ascii_whitespace)
                .filter(|word| !word.is_empty());
            let Some(address) = words
                .next()
                .and_then(|word| std::str::from_utf8(word).ok())
                .and_then(|word| word.parse::<IpAddr>().ok())
            else {
                continue;
            };
            let names_it = words.any(|name| {
                let name = name.strip_suffix(b".").unwrap_or(name);
                name.eq_ignore_ascii_case(wanted.as_bytes())
            });
            if names_it {
                let family = if address.is_ipv4() {
                    &mut ipv4
                } else {
                    &mut ipv6
                };
                if family.len() < MAX_ADDRESSES && !family.contains(&address) {
                    family.push(address);
                }
            }
        }
        // IPv4 first; each family keeps the file's order.
        ipv4.extend(ipv6);
        ipv4.truncate(MAX_ADDRESSES);
        ipv4
    }

    /// The hosts file at `path`, an ordinary file of at most
    /// [`MAX_FILE_BYTES`].
    #[cfg(unix)]
    pub(crate) fn read(path: &std::path::Path) -> io::Result<Vec<u8>> {
        use std::io::Read;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        // A FIFO in its place must not hang the lookup.
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
        let file = options.open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
            return Err(io::Error::other("not an ordinary file of at most 16 MiB"));
        }
        let mut contents = Vec::new();
        file.take(MAX_FILE_BYTES + 1).read_to_end(&mut contents)?;
        Ok(contents)
    }

    /// The addresses this computer's hosts file gives `hostname`; empty when it
    /// names none or `read` fails: the lookup then goes on to DNS, as it would
    /// without the file. Not if a program holds the file (`WouldBlock` or
    /// `TimedOut`), which would send a name that the file answers to DNS: that
    /// is an error.
    pub(crate) async fn hosts_file_addresses(
        read: impl FnOnce() -> io::Result<Vec<u8>> + Send + 'static,
        hostname: &str,
        ignored_suffix: Option<&'static str>,
    ) -> io::Result<Vec<IpAddr>> {
        let hostname = hostname.to_owned();
        let found = tokio::task::spawn_blocking(move || {
            let contents = read()?;
            if contents.len() as u64 > MAX_FILE_BYTES {
                return Err(io::Error::other("larger than 16 MiB"));
            }
            Ok(addresses_for(&contents, &hostname, ignored_suffix))
        })
        .await
        .map_err(io::Error::other)?;
        found.or_else(|error| {
            let held = matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            );
            let next = if held {
                "the lookup ends"
            } else {
                "asking DNS"
            };
            crate::log_warn!("lockdown", "The hosts file was not read ({error}); {next}.");
            if held { Err(error) } else { Ok(Vec::new()) }
        })
    }
}
#[cfg(windows)]
pub(crate) use hosts::MAX_FILE_BYTES;
#[cfg(any(windows, target_os = "macos"))]
pub(crate) use hosts::hosts_file_addresses;
#[cfg(target_os = "macos")]
pub(crate) use hosts::read as read_hosts_file;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unusable_answers_are_recognised() {
        for text in [
            "0.0.0.0",
            "127.0.0.1",
            "224.0.0.1",
            "169.254.1.1",
            "::",
            "::1",
            "ff02::1",
            "fe80::1",
            "::ffff:192.0.2.1",
        ] {
            assert!(!usable(text.parse().unwrap()), "{text}");
        }
        for text in ["192.0.2.10", "198.51.100.1", "2001:db8::1"] {
            assert!(usable(text.parse().unwrap()), "{text}");
        }
    }

    fn addresses(contents: &str, hostname: &str) -> Vec<String> {
        hosts::addresses_for(contents.as_bytes(), hostname, Some("# MasterVPN session"))
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn the_hosts_file_names_a_server() {
        let contents = "\u{feff}# comment vpn.example.test\r\n\
            2001:db8::1\tvpn.example.test\r\n\
            192.0.2.10 other.example.test VPN.Example.Test. # office\n\
            192.0.2.10 vpn.example.test\n\
            fe80::1%lo0 vpn.example.test\n\
            not-an-address vpn.example.test\n\
            198.51.100.9 vpn.example.test # MasterVPN session\n\
            203.0.113.5 vpn.example.test.extra\n";
        assert_eq!(
            addresses(contents, "vpn.example.test."),
            ["192.0.2.10", "2001:db8::1"]
        );
        assert!(addresses(contents, "missing.example.test").is_empty());
        // The session pin alone is never an answer.
        assert!(
            addresses(
                "198.51.100.9 a.example.test # MasterVPN session",
                "a.example.test"
            )
            .is_empty()
        );
    }

    #[tokio::test]
    async fn a_held_hosts_file_ends_the_lookup_and_an_unreadable_one_leads_to_dns() {
        use io::ErrorKind::{NotFound, Other, PermissionDenied, TimedOut, WouldBlock};
        let look = |read: fn() -> io::Result<Vec<u8>>| {
            hosts::hosts_file_addresses(read, "vpn.example.test", None)
        };
        let found = look(|| Ok(b"192.0.2.10 vpn.example.test".to_vec())).await;
        assert_eq!(found.unwrap().len(), 1);
        for (read, held) in [
            (
                (|| Err(WouldBlock.into())) as fn() -> io::Result<Vec<u8>>,
                true,
            ),
            (|| Err(TimedOut.into()), true),
            (|| Err(NotFound.into()), false),
            (|| Err(PermissionDenied.into()), false),
            (|| Err(Other.into()), false),
            (|| Ok(vec![b'#'; 16 * 1024 * 1024 + 1]), false),
        ] {
            let found = look(read).await;
            assert_eq!(found.is_err(), held);
            assert!(found.unwrap_or_default().is_empty());
        }
    }

    #[test]
    fn long_lines_and_large_answers_are_bounded() {
        let long = format!("192.0.2.1 {} a.example.test\n", "x".repeat(1100));
        assert!(addresses(&long, "a.example.test").is_empty());
        let many: String = (0..100)
            .map(|index| format!("198.18.0.{index} a.example.test\n"))
            .collect();
        assert_eq!(addresses(&many, "a.example.test").len(), 64);
    }
}

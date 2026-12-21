//! Endpoint lookup before protection, for profiles that name their server.
//! Shared by the Windows and macOS controllers; Linux shares only
//! [`ask_servers`]. UNVERIFIED on macOS.
//!
//! Runs only when the user approved it for this connection and only while no
//! guard or tunnel exists, through the system resolver, like the Linux
//! bootstrap path. Answers are pinned for the whole session; a later retry
//! never looks a name up again.
//!
//! While lockdown blocks everything else, the system resolver's own queries
//! are blocked too: the controller then asks this computer's DNS servers
//! itself ([`ask_servers`]), from sockets only its own guard lets out.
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

/// The approved lookup for an OpenVPN remote that names its server: the first
/// answer the remote's transport family allows, pinned for the session.
#[cfg(any(windows, target_os = "macos", test))]
pub async fn resolve_remote(
    remote: &mastervpn_core::openvpn::remote::Remote,
    cancel: &watch::Receiver<bool>,
) -> Result<mastervpn_core::openvpn::remote::TransportTarget, FailureCode> {
    if let Some(target) = remote.numeric_target() {
        return Ok(target);
    }
    let mut cancel = cancel.clone();
    let host = remote.endpoint().host().to_owned();
    let port = remote.endpoint().port();
    let answers = tokio::select! {
        _ = cancel.changed() => return Err(FailureCode::ControllerStopped),
        found = tokio::time::timeout(OVERALL, lookup(&host, port)) => {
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

/// The approved lookup for an IKEv2, L2TP or PPTP server name: the first
/// answer `accept` allows (L2TP and PPTP need IPv4), pinned for the session.
#[cfg(any(windows, target_os = "macos", test))]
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
pub(crate) use direct::ask_servers;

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
}

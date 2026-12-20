//! Endpoint lookup before protection, for profiles that name their server.
//! Shared by the Windows and macOS controllers. UNVERIFIED on both.
//!
//! Runs only when the user approved it for this connection and only while no
//! guard or tunnel exists, through the system resolver, like the Linux
//! bootstrap path. Answers are pinned for the whole session; a later retry
//! never looks a name up again.
#![cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]

use mastervpn_core::{connection::model::FailureCode, wireguard::WireGuardConfig};
use std::{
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
            found = tokio::time::timeout(remaining, tokio::net::lookup_host((host, port))) => {
                found
                    .map_err(|_| FailureCode::EndpointResolutionFailed)?
                    .map_err(|_| FailureCode::EndpointResolutionFailed)?
                    .take(65)
                    .collect::<Vec<_>>()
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
        found = tokio::time::timeout(OVERALL, tokio::net::lookup_host((host, port))) => {
            found
                .map_err(|_| FailureCode::EndpointResolutionFailed)?
                .map_err(|_| FailureCode::EndpointResolutionFailed)?
                .take(65)
                .collect::<Vec<_>>()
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
        found = tokio::time::timeout(OVERALL, tokio::net::lookup_host((host, 0))) => {
            found
                .map_err(|_| FailureCode::EndpointResolutionFailed)?
                .map_err(|_| FailureCode::EndpointResolutionFailed)?
                .take(65)
                .collect::<Vec<_>>()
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

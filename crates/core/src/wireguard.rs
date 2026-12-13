//! Validated, immutable WireGuard input. Secret-bearing types deliberately have
//! no Debug or Serialize implementation and expose no raw private-key getter.
use ipnet::IpNet;
use std::{
    fmt::{self, Write},
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
};
use thiserror::Error;
use zeroize::Zeroizing;

pub struct WireGuardConfig {
    pub(crate) private_key: Zeroizing<String>,
    pub(crate) addresses: Vec<IpNet>,
    pub(crate) dns_servers: Vec<IpAddr>,
    /// `DNS =` entries that are names: search domains looked up through
    /// the tunnel.
    pub(crate) dns_search_domains: Vec<String>,
    pub(crate) mtu: Option<u16>,
    pub(crate) listen_port: Option<u16>,
    pub(crate) peers: Vec<WireGuardPeer>,
}

pub struct WireGuardPeer {
    pub(crate) public_key: String,
    pub(crate) preshared_key: Option<Zeroizing<String>>,
    pub(crate) endpoint: Endpoint,
    pub(crate) allowed_ips: Vec<IpNet>,
    pub(crate) persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) socket: Option<SocketAddr>,
}

impl Endpoint {
    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        self.socket
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(socket) = self.socket {
            write!(f, "{socket}")
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DeviceConfigError {
    #[error("Supply one resolved IP endpoint per WireGuard peer.")]
    EndpointCount,
    #[error("A WireGuard endpoint has an unusable IP address or port.")]
    InvalidEndpoint,
}

impl WireGuardConfig {
    pub fn addresses(&self) -> &[IpNet] {
        &self.addresses
    }
    pub fn dns_servers(&self) -> &[IpAddr] {
        &self.dns_servers
    }
    pub fn dns_search_domains(&self) -> &[String] {
        &self.dns_search_domains
    }
    pub fn mtu(&self) -> Option<u16> {
        self.mtu
    }
    pub fn listen_port(&self) -> Option<u16> {
        self.listen_port
    }
    pub fn peers(&self) -> &[WireGuardPeer] {
        &self.peers
    }

    /// Emit only the upstream wg device format. Addresses, DNS, MTU, hooks, and
    /// original text never enter this payload. Pipe it to the engine; do not log it.
    pub fn device_config(
        &self,
        endpoints: &[SocketAddr],
        mark: Option<NonZeroU32>,
    ) -> Result<Zeroizing<String>, DeviceConfigError> {
        if endpoints.len() != self.peers.len() {
            return Err(DeviceConfigError::EndpointCount);
        }
        if endpoints.iter().zip(&self.peers).any(|(address, peer)| {
            address.port() != peer.endpoint.port
                || address.ip().is_unspecified()
                || address.ip().is_multicast()
        }) {
            return Err(DeviceConfigError::InvalidEndpoint);
        }
        // Reserve the worst-case formatted length before writing secrets so the
        // buffer does not leave earlier secret copies behind through reallocation.
        let capacity = 128
            + self.private_key.len()
            + self
                .peers
                .iter()
                .map(|peer| 384 + peer.allowed_ips.len() * 48)
                .sum::<usize>();
        let mut output = Zeroizing::new(String::with_capacity(capacity));
        writeln!(
            &mut *output,
            "[Interface]\nPrivateKey = {}",
            *self.private_key
        )
        .unwrap();
        if let Some(port) = self.listen_port {
            writeln!(&mut *output, "ListenPort = {port}").unwrap();
        }
        if let Some(mark) = mark {
            writeln!(&mut *output, "FwMark = {mark}").unwrap();
        }
        for (peer, endpoint) in self.peers.iter().zip(endpoints) {
            writeln!(&mut *output, "\n[Peer]\nPublicKey = {}", peer.public_key).unwrap();
            if let Some(key) = &peer.preshared_key {
                writeln!(&mut *output, "PresharedKey = {}", **key).unwrap();
            }
            writeln!(&mut *output, "Endpoint = {endpoint}").unwrap();
            output.push_str("AllowedIPs = ");
            for (index, network) in peer.allowed_ips.iter().enumerate() {
                if index > 0 {
                    output.push_str(", ");
                }
                write!(&mut *output, "{network}").unwrap();
            }
            output.push('\n');
            if let Some(keepalive) = peer.persistent_keepalive {
                writeln!(&mut *output, "PersistentKeepalive = {keepalive}").unwrap();
            }
        }
        debug_assert!(output.len() <= capacity);
        Ok(output)
    }
}

impl WireGuardPeer {
    pub fn public_key(&self) -> &str {
        &self.public_key
    }
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    pub fn allowed_ips(&self) -> &[IpNet] {
        &self.allowed_ips
    }
    pub fn persistent_keepalive(&self) -> Option<u16> {
        self.persistent_keepalive
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_profile;
    const FIXTURE: &str = include_str!("../../../tests/fixtures/wireguard-test.conf");

    #[test]
    fn preserves_device_fields_and_separates_os_policy_from_engine_input() {
        let input = FIXTURE.replace("[Peer]", "ListenPort = 51821\n[Peer]\nPresharedKey = AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=");
        let profile = parse_profile(Zeroizing::new(input)).unwrap();
        let config = &profile.wireguard;
        assert_eq!(config.mtu(), Some(1420));
        assert_eq!(config.listen_port(), Some(51821));
        assert_eq!(
            config.dns_servers(),
            &["10.8.0.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(config.addresses()[0].to_string(), "10.8.0.2/32");
        assert_eq!(config.peers()[0].persistent_keepalive(), Some(25));
        assert_eq!(config.peers()[0].endpoint().host(), "vpn.example.com");
        let output = config
            .device_config(
                &["192.0.2.10:51820".parse().unwrap()],
                NonZeroU32::new(1234),
            )
            .unwrap();
        assert!(output.contains("ListenPort = 51821\n"));
        assert!(output.contains("FwMark = 1234\n"));
        assert!(output.contains("PersistentKeepalive = 25\n"));
        assert!(output.contains("PresharedKey = AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=\n"));
        assert!(output.contains("Endpoint = 192.0.2.10:51820\n"));
        assert!(output.contains("PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n"));
        for forbidden in [
            "Address =",
            "DNS =",
            "MTU =",
            "vpn.example.com",
            "PreUp",
            "PostUp",
        ] {
            assert!(!output.contains(forbidden));
        }
    }

    #[test]
    fn requires_resolved_endpoints_without_changing_the_configured_port() {
        let profile = parse_profile(Zeroizing::new(FIXTURE.into())).unwrap();
        assert_eq!(
            profile.wireguard.device_config(&[], None).unwrap_err(),
            DeviceConfigError::EndpointCount
        );
        for endpoint in [
            "0.0.0.0:51820",
            "224.0.0.1:51820",
            "192.0.2.1:9999",
            "[::]:51820",
        ] {
            assert_eq!(
                profile
                    .wireguard
                    .device_config(&[endpoint.parse().unwrap()], None)
                    .unwrap_err(),
                DeviceConfigError::InvalidEndpoint
            );
        }
        let output = profile
            .wireguard
            .device_config(&["[2001:db8::1]:51820".parse().unwrap()], None)
            .unwrap();
        assert!(output.contains("Endpoint = [2001:db8::1]:51820"));
    }
}

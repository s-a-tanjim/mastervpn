//! Profile-authorized remote selection. No name resolution or network permission.
use super::abi;
use crate::wireguard::Endpoint;
use std::net::{IpAddr, SocketAddr};

#[derive(Clone)]
pub struct Remote {
    pub(super) endpoint: Endpoint,
    pub(super) transport: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TransportTarget {
    address: SocketAddr,
    protocol: TransportProtocol,
}

impl Remote {
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    pub fn transport(&self) -> &'static str {
        self.transport
    }
    /// Select a numeric profile remote without resolving any name.
    pub fn numeric_target(&self) -> Option<TransportTarget> {
        Some(TransportTarget {
            address: self.endpoint.socket_addr()?,
            protocol: if self.transport.starts_with("udp") {
                TransportProtocol::Udp
            } else {
                TransportProtocol::Tcp
            },
        })
    }
    /// Bind an already validated DNS result to this hostname's port and transport.
    /// This performs no lookup or authorization. The host must separately enforce
    /// DNS approval and pin the result to the same remote index at the native ABI.
    pub fn resolved_target(&self, address: IpAddr) -> Option<TransportTarget> {
        if self.endpoint.socket_addr().is_some()
            || !crate::policy::usable_unicast(address)
            || (self.transport.contains('4') && address.is_ipv6())
            || (self.transport.contains('6') && address.is_ipv4())
        {
            return None;
        }
        Some(TransportTarget {
            address: SocketAddr::new(address, self.endpoint.port()),
            protocol: if self.transport.starts_with("udp") {
                TransportProtocol::Udp
            } else {
                TransportProtocol::Tcp
            },
        })
    }
}

impl TransportTarget {
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub fn protocol(&self) -> TransportProtocol {
        self.protocol
    }
    /// The receiving native handle independently checks membership in its profile.
    /// Producing this record does not authorize transport or establish protection.
    pub fn to_abi(&self) -> abi::TransportTarget {
        let mut remote = abi::Ip::default();
        match self.address.ip() {
            IpAddr::V4(ip) => {
                remote.family = 4;
                remote.bytes[..4].copy_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                remote.family = 6;
                remote.bytes = ip.octets();
            }
        }
        abi::TransportTarget {
            remote,
            port: u32::from(self.address.port()),
            protocol: match self.protocol {
                TransportProtocol::Tcp => 6,
                TransportProtocol::Udp => 17,
            },
        }
    }
}

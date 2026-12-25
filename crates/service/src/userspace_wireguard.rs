//! What the macOS and phone controllers ask of gotatun alike: the session's
//! peers in its terms, and its counters.
use crate::session_config::{Session, key};
use gotatun::{
    device::{Device, DeviceTransports, Peer},
    noise::PresharedKey,
    x25519::PublicKey,
};
use mastervpn_core::connection::{
    CounterSample, HandshakeSample,
    model::{FailureCode, ResolverActivity, SessionDns, SessionRouting},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 1500 less the WireGuard header and IPv6 outer header.
pub(crate) const DEFAULT_MTU: u16 = 1420;
pub(crate) const HANDSHAKE_WAIT: Duration = Duration::from_secs(45);
/// How often the first handshake is looked for.
pub(crate) const HANDSHAKE_POLL: Duration = Duration::from_millis(500);

impl Session {
    pub(crate) fn peers(&self) -> Result<Vec<Peer>, FailureCode> {
        let keys = self.keys()?;
        self.wireguard
            .peers()
            .iter()
            .zip(self.endpoints()?)
            .zip(keys.preshared)
            .map(|((peer, endpoint), preshared)| {
                let mut built =
                    Peer::new(PublicKey::from(*key(peer.public_key())?)).with_endpoint(*endpoint);
                for network in peer.allowed_ips() {
                    built = built.with_allowed_ip(
                        ipnetwork::IpNetwork::new(network.addr(), network.prefix_len())
                            .map_err(|_| FailureCode::UnsupportedConfiguration)?,
                    );
                }
                if let Some(preshared) = preshared {
                    built = built.with_preshared_key(PresharedKey::copy_from(&preshared));
                }
                built.keepalive = peer.persistent_keepalive();
                Ok(built)
            })
            .collect()
    }

    /// The routing Status shows for a session without the DNS forwarder: names
    /// are asked of the profile's servers.
    pub(crate) fn routing(&self) -> SessionRouting {
        SessionRouting {
            dns: Some(SessionDns {
                tunnel: self
                    .dns
                    .iter()
                    .map(|address| ResolverActivity {
                        address: address.to_string(),
                        ..Default::default()
                    })
                    .collect(),
                vpn_names: self.wireguard.dns_search_domains().to_vec(),
                ..Default::default()
            }),
            ..self.routes.summary()
        }
    }
}

pub(crate) async fn sample<T: DeviceTransports>(device: &Device<T>) -> CounterSample {
    let peers = device.read(async |device| device.peers().await).await;
    let now = SystemTime::now();
    let latest = peers
        .iter()
        .filter_map(|p| p.stats.last_handshake)
        .filter_map(|elapsed| now.checked_sub(elapsed))
        .filter_map(|at| at.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .max();
    CounterSample {
        received_bytes: peers.iter().map(|p| p.stats.rx_bytes as u64).sum(),
        sent_bytes: peers.iter().map(|p| p.stats.tx_bytes as u64).sum(),
        handshake: Some(HandshakeSample {
            handshaken_peers: peers
                .iter()
                .filter(|p| p.stats.last_handshake.is_some())
                .count() as u32,
            peer_count: peers.len() as u32,
            latest_unix_seconds: latest,
        }),
        latency: None,
        direct: None,
    }
}

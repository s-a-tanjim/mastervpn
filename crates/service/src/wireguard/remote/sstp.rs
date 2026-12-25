//! SSTP: this service's own client ([`crate::sstp`]) on the session's TUN.
use super::{Configuration, EngineError, Report, Session, strongswan::system_authorities};
use crate::{
    sstp::{Client, Device, Framing, Settings, socket},
    wireguard::journal::ChildRecord,
};
use mastervpn_core::remote_access::ipv4_server;
use mastervpn_sstp::tls::Trust;
use std::net::IpAddr;

pub(in crate::wireguard) struct Sstp {
    settings: Option<Settings>,
    /// The profile's MTU, a limit on what PPP agrees.
    mtu: Option<u16>,
    client: Option<Client>,
}

impl Sstp {
    pub fn new(config: &Configuration) -> Result<Self, EngineError> {
        Ok(Self {
            settings: Settings::new(config, || system_authorities().map(Trust::Authorities))?,
            mtu: config.profile.mtu(),
            client: None,
        })
    }

    pub async fn start(&mut self, session: &Session<'_>) -> Result<Vec<ChildRecord>, EngineError> {
        let (Some(settings), Some(server), Some(device)) = (
            self.settings.take(),
            ipv4_server(session.server),
            &session.device,
        ) else {
            return Err(EngineError::InvalidConfiguration);
        };
        let failed = |_| EngineError::NotRunning;
        let device = Device {
            descriptor: device.try_clone().map_err(failed)?,
            framing: Framing::Bare,
        };
        let socket = socket().map_err(failed)?;
        // The guard and the routing rules know the connection by its mark, so
        // it is set before the first packet.
        socket.set_mark(session.mark).map_err(failed)?;
        let client = Client::start(settings, server, socket, device).map_err(failed)?;
        self.client = Some(client);
        // A thread of this service: there is no process to journal.
        Ok(Vec::new())
    }

    pub async fn poll(&mut self) -> Result<Option<Report>, EngineError> {
        let client = self.client.as_ref().ok_or(EngineError::NotRunning)?;
        let link = client.poll().map_err(EngineError::RemoteFailure)?;
        Ok(link.map(|link| Report {
            link: None,
            addresses: vec![link.address.into()],
            dns: link.dns.into_iter().map(IpAddr::from).collect(),
            mtu: Some(self.mtu.map_or(link.mtu, |mtu| mtu.min(link.mtu))),
            domains: Vec::new(),
        }))
    }

    pub async fn stop(&mut self) {
        if let Some(mut client) = self.client.take() {
            let _ = client.stop().await;
        }
    }
}

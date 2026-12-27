//! SSTP: this service's own client ([`crate::sstp`]) on the session's TUN.
use super::{Configuration, EngineError, Report, Session, strongswan::system_authorities};
use crate::{
    sstp::{Client, Settings},
    wireguard::journal::ChildRecord,
};
use mastervpn_core::remote_access::ipv4_server;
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
            settings: Settings::new(config, system_authorities)?,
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
        let device = device.try_clone().map_err(|_| EngineError::NotRunning)?;
        let client = Client::start(settings, server, Some(session.mark), device)
            .map_err(|_| EngineError::NotRunning)?;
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

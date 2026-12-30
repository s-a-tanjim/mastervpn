//! SSTP on a utun: this service's own client ([`crate::sstp`]).
use super::{Up, charon::system_authorities};
use crate::{
    macos::{
        guard::{self, Guard},
        net,
        utun::Utun,
    },
    remote_access::Request,
    sstp::{Client, Device, Framing, Settings, socket},
};
use mastervpn_core::connection::model::FailureCode;
use mastervpn_sstp::tls::Trust;
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
};

pub(super) struct Sstp {
    /// Dropped once the client's thread has ended, and the device with it.
    utun: Option<Utun>,
    interface: String,
    /// The profile's MTU, a limit on what PPP agrees.
    mtu: Option<u16>,
    client: Client,
    addressed: bool,
}

impl Sstp {
    /// Creates the utun and starts the call. The server must already be
    /// routed around the tunnel and passed by the guard.
    pub fn start(config: &Request, server: Ipv4Addr) -> Result<Self, FailureCode> {
        let settings = Settings::new(config, || system_authorities().map(Trust::Authorities))?
            .ok_or(FailureCode::UnsupportedConfiguration)?;
        let failed = |error: io::Error| {
            crate::log_error!("engine", "Starting the link failed: {error}");
            FailureCode::EngineFailed
        };
        let utun = Utun::create().map_err(failed)?;
        let device = Device {
            descriptor: utun.fd().try_clone().map_err(failed)?,
            framing: Framing::Utun,
        };
        let socket = socket().map_err(failed)?;
        Ok(Self {
            interface: utun.name().to_owned(),
            utun: Some(utun),
            mtu: config.profile.mtu(),
            client: Client::start(settings, server, socket, device).map_err(failed)?,
            addressed: false,
        })
    }

    /// The link once PPP is up, addressed behind `guard`'s blocks for that;
    /// `None` while negotiating.
    pub async fn poll(&mut self, guard: Option<&mut Guard>) -> Result<Option<Up>, FailureCode> {
        let Some(link) = self.client.poll()? else {
            return Ok(None);
        };
        let address = IpAddr::V4(link.address);
        if !self.addressed {
            let mtu = self.mtu.map_or(link.mtu, |mtu| mtu.min(link.mtu));
            guard::protect_link(guard, &self.interface, [address]).await?;
            net::configure_interface(&self.interface, &[address.into()], mtu)
                .await
                .map_err(|error| {
                    crate::log_error!("engine", "Addressing {} failed: {error}", self.interface);
                    FailureCode::EngineFailed
                })?;
            self.addressed = true;
        }
        Ok(Some(Up {
            links: vec![(self.interface.clone(), address)],
            dns: link.dns.into_iter().map(IpAddr::V4).collect(),
        }))
    }

    /// Whether the link is still up.
    pub fn alive(&self) -> Result<(), FailureCode> {
        match self.client.poll()? {
            Some(_) => Ok(()),
            None => Err(FailureCode::Transport),
        }
    }

    pub fn counters(&self) -> (u64, u64) {
        self.client.counters()
    }

    pub async fn stop(&mut self) -> io::Result<()> {
        let stopped = self.client.stop().await;
        self.utun = None;
        stopped
    }
}

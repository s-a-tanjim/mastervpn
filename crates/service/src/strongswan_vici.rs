//! A VICI client for a private strongSwan charon, and the reading of its
//! `control-log` lines into a failure. Shared by the Linux and macOS engines.
use mastervpn_core::{
    connection::model::FailureCode,
    remote_access::vici::{self, Message, PacketType},
};
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use zeroize::Zeroizing;

/// Why a VICI exchange ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ViciFailure {
    /// charon is gone, closed the socket or answered out of turn.
    NotRunning,
    /// The request could not be encoded (a value too long).
    Encode,
}

/// A VICI connection to a session's charon.
pub(crate) struct Vici {
    stream: UnixStream,
}

impl Vici {
    /// Connects once charon's socket accepts, within `within`.
    pub async fn connect(path: &Path, within: Duration) -> Result<Self, ViciFailure> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            match UnixStream::connect(path).await {
                Ok(stream) => return Ok(Self { stream }),
                Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(50)).await
                }
                Err(_) => return Err(ViciFailure::NotRunning),
            }
        }
    }

    async fn send(
        &mut self,
        kind: PacketType,
        name: Option<&str>,
        message: &Message,
    ) -> Result<(), ViciFailure> {
        let packet = vici::encode(kind, name, message).map_err(|_| ViciFailure::Encode)?;
        self.stream
            .write_all(&packet)
            .await
            .map_err(|_| ViciFailure::NotRunning)
    }

    async fn receive(&mut self) -> Result<vici::Packet, ViciFailure> {
        let mut length = [0u8; 4];
        self.stream
            .read_exact(&mut length)
            .await
            .map_err(|_| ViciFailure::NotRunning)?;
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 || length > vici::MAX_PACKET {
            return Err(ViciFailure::NotRunning);
        }
        let mut body = Zeroizing::new(vec![0u8; length]);
        self.stream
            .read_exact(&mut body)
            .await
            .map_err(|_| ViciFailure::NotRunning)?;
        vici::decode(&body).map_err(|_| ViciFailure::NotRunning)
    }

    /// One command; events that arrive meanwhile go to `events`.
    pub async fn request(
        &mut self,
        command: &str,
        message: &Message,
        mut events: impl FnMut(&str, &Message),
    ) -> Result<Message, ViciFailure> {
        self.send(PacketType::CommandRequest, Some(command), message)
            .await?;
        loop {
            let packet = self.receive().await?;
            match packet.kind {
                PacketType::CommandResponse => return Ok(packet.message),
                PacketType::Event => {
                    events(packet.name.as_deref().unwrap_or_default(), &packet.message)
                }
                _ => return Err(ViciFailure::NotRunning),
            }
        }
    }

    pub async fn register(&mut self, event: &str) -> Result<(), ViciFailure> {
        self.send(PacketType::EventRegister, Some(event), &Message::new())
            .await?;
        loop {
            let packet = self.receive().await?;
            match packet.kind {
                PacketType::EventConfirm => return Ok(()),
                PacketType::Event => {}
                _ => return Err(ViciFailure::NotRunning),
            }
        }
    }
}

/// The failure charon's log describes, read from the lines of a failed
/// `initiate`. The texts are charon 5.9's; the EAP-MSCHAPv2 rejection was
/// checked against 5.9.13 (a failed login also logs a retransmit first).
pub(crate) fn classify(log: &[String]) -> FailureCode {
    let has = |needles: &[&str]| {
        log.iter()
            .any(|line| needles.iter().any(|needle| line.contains(needle)))
    };
    if has(&[
        "AUTHENTICATION_FAILED",
        "EAP_FAILURE",
        "EAP method EAP_MSCHAPV2 failed",
        // charon 5.9.13 client, wrong password (verified against a live server).
        "EAP_MSCHAPV2 method failed",
        "ERROR_AUTHENTICATION_FAILURE",
        "MS-CHAPv2 authentication failed",
        "pre-shared key mismatch",
    ]) {
        FailureCode::AuthenticationRejected
    } else if has(&[
        "no trusted",
        "constraint check failed",
        "certificate was revoked",
        "no issuer certificate found",
        "certificate invalid",
        "not valid",
        "expired",
    ]) {
        FailureCode::CertificateRejected
    } else if has(&[
        "NO_PROPOSAL_CHOSEN",
        "no acceptable proposal",
        "TS_UNACCEPTABLE",
        "INTERNAL_ADDRESS_FAILURE",
        "FAILED_CP_REQUIRED",
        "unable to install",
    ]) {
        FailureCode::UnsupportedConfiguration
    } else if has(&[
        "giving up after",
        "retransmit",
        "unable to resolve",
        "no route",
    ]) {
        FailureCode::PeerUnreachable
    } else {
        FailureCode::EngineFailed
    }
}

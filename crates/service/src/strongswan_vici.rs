//! A VICI client for a private strongSwan charon, and the reading of its
//! `control-log` messages into a failure. Shared by the Linux and macOS engines.
use pyxis_core::{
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

/// Starts the loaded `connection` and waits until it is up or has failed. A
/// failure is logged in this app's words: charon's messages quote the server.
pub(crate) async fn initiate(mut vici: Vici, connection: &str) -> Result<(), FailureCode> {
    let request = Message::new()
        .text("child", connection)
        .text("ike", connection)
        .text("timeout", INITIATE_TIMEOUT_MS.to_string())
        .text("loglevel", "1");
    let mut cause = Cause::Unknown;
    let answer = vici
        .request("initiate", &request, |name, event| {
            if name == "control-log"
                && let Some(message) = event.str("msg")
            {
                cause = cause.min(Cause::of(message));
            }
        })
        .await
        .map_err(|_| FailureCode::EngineFailed)?;
    if answer.succeeded() {
        return Ok(());
    }
    if answer.str("errmsg") == Some(&late(connection)) {
        cause = cause.min(Cause::Unanswered);
    }
    crate::log_warn!("engine", "charon did not connect: {}.", cause.text());
    Err(cause.code())
}

const INITIATE_TIMEOUT_MS: u32 = 40_000;

/// charon's answer to an `initiate` that outlasted its timeout.
fn late(connection: &str) -> String {
    format!("CHILD_SA '{connection}' not established after {INITIATE_TIMEOUT_MS}ms")
}

/// Why charon did not connect. The first of several is the one that counts: a
/// refused sign-in is final, whatever else was reported around it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Cause {
    SignIn,
    Certificate,
    Proposal,
    Settings,
    Install,
    Unanswered,
    Unknown,
}

impl Cause {
    /// How charon's own messages begin, in versions 5.9 to 6.2. The server's
    /// identities, certificate names and messages come only later in a
    /// message, after charon's words, and each event carries one message
    /// whole, so nothing the server sends can begin one.
    #[rustfmt::skip]
    const BEGINNINGS: &[(&str, Self)] = &[
        ("received AUTHENTICATION_FAILED ", Self::SignIn),
        ("received EAP_FAILURE, ", Self::SignIn),
        ("EAP_MSCHAPV2 method failed", Self::SignIn),
        ("EAP-MS-CHAPv2 failed with error ", Self::SignIn),
        // The server holds another pre-shared key.
        ("tried ", Self::SignIn),
        ("no trusted ", Self::Certificate),
        ("no issuer certificate found for ", Self::Certificate),
        ("constraint check failed: ", Self::Certificate),
        ("certificate was revoked on ", Self::Certificate),
        ("subject certificate invalid ", Self::Certificate),
        ("issuer certificate invalid ", Self::Certificate),
        ("received NO_PROPOSAL_CHOSEN ", Self::Proposal),
        ("no acceptable proposal found", Self::Proposal),
        ("received TS_UNACCEPTABLE ", Self::Settings),
        ("received INTERNAL_ADDRESS_FAILURE ", Self::Settings),
        ("received FAILED_CP_REQUIRED ", Self::Settings),
        ("unable to install ", Self::Install),
        ("giving up after ", Self::Unanswered),
        ("unable to resolve ", Self::Unanswered),
        ("establishing IKE_SA failed, peer not responding", Self::Unanswered),
    ];

    fn of(message: &str) -> Self {
        Self::BEGINNINGS
            .iter()
            .find(|(beginning, _)| message.starts_with(beginning))
            .map_or(Self::Unknown, |&(_, cause)| cause)
    }

    fn code(self) -> FailureCode {
        match self {
            Self::SignIn => FailureCode::AuthenticationRejected,
            Self::Certificate => FailureCode::CertificateRejected,
            Self::Proposal | Self::Settings | Self::Install => {
                FailureCode::UnsupportedConfiguration
            }
            Self::Unanswered => FailureCode::PeerUnreachable,
            Self::Unknown => FailureCode::EngineFailed,
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::SignIn => "the sign-in was refused",
            Self::Certificate => "the server's certificate or identity was not accepted",
            Self::Proposal => "no algorithms in common with the server",
            Self::Settings => "the server refused the requested addresses or networks",
            Self::Install => "the IPsec state could not be installed",
            Self::Unanswered => "the server did not answer",
            Self::Unknown => "no known cause",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cause(messages: &[&str]) -> Cause {
        messages
            .iter()
            .map(|message| Cause::of(message))
            .min()
            .unwrap_or(Cause::Unknown)
    }

    #[test]
    fn charons_own_messages_name_the_cause() {
        for (message, code) in [
            (
                "received AUTHENTICATION_FAILED notify error",
                FailureCode::AuthenticationRejected,
            ),
            // IKEv1's word order.
            (
                "received AUTHENTICATION_FAILED error notify",
                FailureCode::AuthenticationRejected,
            ),
            (
                "tried 1 shared key for 'alice' - 'vpn.example.com', but MAC mismatched",
                FailureCode::AuthenticationRejected,
            ),
            (
                "no trusted RSA public key found for 'vpn.example.com'",
                FailureCode::CertificateRejected,
            ),
            (
                "constraint check failed: identity 'vpn.example.com' (ID_FQDN) required",
                FailureCode::CertificateRejected,
            ),
            (
                "received NO_PROPOSAL_CHOSEN notify error",
                FailureCode::UnsupportedConfiguration,
            ),
            (
                "received TS_UNACCEPTABLE notify, no CHILD_SA built",
                FailureCode::UnsupportedConfiguration,
            ),
            (
                "giving up after 3 retransmits",
                FailureCode::PeerUnreachable,
            ),
            ("a message of no known kind", FailureCode::EngineFailed),
        ] {
            assert_eq!(Cause::of(message).code(), code, "{message}");
        }
        assert_eq!(cause(&[]), Cause::Unknown);
    }

    /// charon 5.9.13 logs a retransmit before the rejection.
    #[test]
    fn a_refused_sign_in_outweighs_what_was_reported_around_it() {
        assert_eq!(
            cause(&[
                "retransmit 1 of request with message ID 3",
                "EAP-MS-CHAPv2 failed with error ERROR_AUTHENTICATION_FAILURE: '(null)'",
                "EAP_MSCHAPV2 method failed",
                "giving up after 3 retransmits",
            ]),
            Cause::SignIn
        );
        // A retransmit alone does not make a failure one to retry.
        assert_eq!(
            cause(&["retransmit 1 of request with message ID 3"]),
            Cause::Unknown
        );
    }

    #[test]
    fn text_of_the_servers_names_no_cause() {
        for text in [
            "giving up after 3 retransmits",
            "received AUTHENTICATION_FAILED notify error",
            "x\ngiving up after 3 retransmits",
            "no trusted RSA public key found for",
        ] {
            for quoted in [
                format!("EAP-MS-CHAPv2 succeeded: '{text}'"),
                format!("received end entity cert \"CN={text}\""),
                format!("  issuer is \"CN={text}\""),
                format!("authentication of '{text}' with RSA signature successful"),
            ] {
                assert_eq!(Cause::of(&quoted), Cause::Unknown, "{quoted}");
            }
            let refused = format!("EAP-MS-CHAPv2 failed with error ERROR_ACCT_DISABLED: '{text}'");
            assert_eq!(Cause::of(&refused), Cause::SignIn);
        }
    }

    /// What reaches the log is one of this app's own texts.
    #[tokio::test]
    async fn a_failed_initiate_ends_as_its_cause() {
        use vici::encode;
        for (messages, errmsg, expected) in [
            (
                vec!["EAP-MS-CHAPv2 failed with error ERROR_AUTHENTICATION_FAILURE: 'no route'"],
                "establishing CHILD_SA 'pyxis' failed".to_owned(),
                FailureCode::AuthenticationRejected,
            ),
            // A flood of messages does not hide the one that counts.
            (
                [
                    vec!["received issuer cert \"CN=giving up after 3\""; 2000],
                    vec!["received AUTHENTICATION_FAILED notify error"],
                ]
                .concat(),
                "establishing CHILD_SA 'pyxis' failed".to_owned(),
                FailureCode::AuthenticationRejected,
            ),
            (vec![], late("pyxis"), FailureCode::PeerUnreachable),
            (
                vec![],
                "establishing CHILD_SA 'pyxis' failed".to_owned(),
                FailureCode::EngineFailed,
            ),
        ] {
            let (ours, mut charons) = UnixStream::pair().unwrap();
            let replies = async move {
                let mut length = [0; 4];
                charons.read_exact(&mut length).await.unwrap();
                let mut request = vec![0; u32::from_be_bytes(length) as usize];
                charons.read_exact(&mut request).await.unwrap();
                for message in messages {
                    let event = Message::new().text("msg", message);
                    let packet = encode(PacketType::Event, Some("control-log"), &event).unwrap();
                    charons.write_all(&packet).await.unwrap();
                }
                let answer = Message::new().text("success", "no").text("errmsg", &errmsg);
                let packet = encode(PacketType::CommandResponse, None, &answer).unwrap();
                charons.write_all(&packet).await.unwrap();
                charons
            };
            let (result, _charons) =
                tokio::join!(initiate(Vici { stream: ours }, "pyxis"), replies);
            assert_eq!(result, Err(expected));
        }
    }
}

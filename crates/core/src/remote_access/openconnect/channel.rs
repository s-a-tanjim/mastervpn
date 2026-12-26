//! The controller's side of the control channel to the OpenConnect helper of
//! Windows and macOS. `helpers/openconnect/channel.h` is the specification.
//!
//! The helper parses what a VPN server sends, without privileges, so nothing
//! it says is trusted: [`Reader`] takes each message only in its turn and
//! within its limit, and after the first error nothing more. The engines own
//! the pipes and sockets, the time limits and the packets.
use super::{MAX_REPORT, Report, TunnelReport};
use crate::{
    connection::model::FailureCode,
    openvpn::web_sign_in::{PageRefusal, SignInPage},
    remote_access::RemoteProtocol,
};
use std::{
    net::{IpAddr, Ipv6Addr},
    num::{NonZeroU16, NonZeroU32},
    ops::RangeInclusive,
    time::Duration,
};
use zeroize::Zeroizing;

const VERSION: u16 = 1;
const MAGIC: u32 = 0x4D56_4F43;
const HEADER_SIZE: usize = 8;

const START: u16 = 1;
const STOP_TYPE: u16 = 2;
const REACHED: u16 = 16;
const REPORT: u16 = 17;
const ENDED: u16 = 18;
const RECONNECTING: u16 = 19;
const RECONNECTED: u16 = 20;

const MAX_START: usize = 256 * 1024;
const MAX_HOST: usize = 253;
const MAX_TEXT: usize = 255;
const MAX_CA: usize = 128 * 1024;
const MAX_CERTIFICATE: usize = 64 * 1024;
const MAX_KEY: usize = 32 * 1024;
const MTU: RangeInclusive<u16> = 576..=1500;
const FIELDS: usize = 17;
/// What the fields of numbers and addresses take at most.
const MAX_SMALL: usize = 128;

// A START whose fields keep their limits keeps its own.
const _: () = assert!(
    HEADER_SIZE * (FIELDS + 1)
        + MAX_SMALL
        + MAX_HOST
        + 5 * MAX_TEXT
        + MAX_CA
        + MAX_CERTIFICATE
        + MAX_KEY
        <= MAX_START
);

/// Asks the helper to log out and end.
pub const STOP: [u8; HEADER_SIZE] = header(STOP_TYPE, 0);

/// `STOP_SECONDS` of `channel.h`: the helper has logged out and is gone by
/// then, or it is killed.
pub const STOP_WAIT: Duration = Duration::from_secs(3);

const fn header(kind: u16, length: u32) -> [u8; HEADER_SIZE] {
    let ([k0, k1], [l0, l1, l2, l3]) = (kind.to_be_bytes(), length.to_be_bytes());
    [k0, k1, 0, 0, l0, l1, l2, l3]
}

/// What one attempt starts the helper with. It has no `Debug`: it holds the
/// user's secrets.
pub struct Start<'a> {
    pub protocol: RemoteProtocol,
    /// Proven by the certificate and sent as the server's name.
    pub host: &'a str,
    pub port: NonZeroU16,
    /// AnyConnect only.
    pub path: Option<&'a str>,
    /// The pinned address.
    pub address: IpAddr,
    /// The interface every socket is bound to.
    pub interface: NonZeroU32,
    pub mtu: u16,
    pub sign_in: SignIn<'a>,
    /// AnyConnect only.
    pub group: Option<&'a str>,
    pub trust: Trust<'a>,
}

pub enum SignIn<'a> {
    Password {
        username: &'a str,
        password: &'a str,
        /// The one-time code of a sign-in that has one.
        code: Option<&'a str>,
        /// AnyConnect only.
        identity: Option<Identity<'a>>,
    },
    /// AnyConnect only.
    Certificate(Identity<'a>),
    /// AnyConnect only.
    Browser,
}

/// The client's certificate and its unencrypted key, as PEM.
#[derive(Clone, Copy)]
pub struct Identity<'a> {
    pub certificate: &'a str,
    pub key: &'a str,
}

/// What the server's certificate must match.
pub enum Trust<'a> {
    System,
    /// PEM authorities in place of the system's.
    Authorities(&'a str),
    /// The SHA-256 of its public key, in place of a chain and a name.
    Pin(&'a [u8; 32]),
}

/// Names the field, never its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("The helper would refuse the {0}.")]
pub struct Refused(pub &'static str);

/// The fields so far, in ascending order of their ids.
struct Fields<'a>(Vec<(u16, &'a [u8])>);

impl<'a> Fields<'a> {
    fn put(&mut self, id: u16, value: &'a [u8]) {
        self.0.push((id, value));
    }

    fn checked(
        &mut self,
        id: u16,
        name: &'static str,
        value: &'a str,
        longest: usize,
        valid: impl Fn(&str) -> bool,
    ) -> Result<(), Refused> {
        if value.is_empty() || value.len() > longest || !valid(value) {
            return Err(Refused(name));
        }
        self.put(id, value.as_bytes());
        Ok(())
    }

    fn text(&mut self, id: u16, name: &'static str, value: &'a str) -> Result<(), Refused> {
        self.checked(id, name, value, MAX_TEXT, |text| {
            !text.chars().any(char::is_control)
        })
    }

    fn pem(
        &mut self,
        id: u16,
        name: &'static str,
        value: &'a str,
        longest: usize,
    ) -> Result<(), Refused> {
        self.checked(id, name, value, longest, |text| {
            text.bytes()
                .all(|byte| matches!(byte, b' '..=b'~' | b'\t' | b'\r' | b'\n'))
        })
    }
}

fn only(text: &str, punctuation: &[u8]) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || punctuation.contains(&byte))
}

fn host_ok(host: &str) -> bool {
    only(host, b"-._") || host.parse::<Ipv6Addr>().is_ok()
}

impl Start<'_> {
    /// The whole message, wiped when it is dropped.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Refused> {
        let any_connect = self.protocol == RemoteProtocol::AnyConnect;
        let protocol = [match self.protocol {
            RemoteProtocol::AnyConnect => 1,
            RemoteProtocol::GlobalProtect => 2,
            RemoteProtocol::Fortinet => 3,
            _ => return Err(Refused("protocol")),
        }];
        let (sign_in, identity) = match &self.sign_in {
            SignIn::Password { code, identity, .. } => (1 + u8::from(code.is_some()), *identity),
            SignIn::Certificate(identity) => (3, Some(*identity)),
            SignIn::Browser => (4, None),
        };
        if !any_connect && (sign_in > 2 || identity.is_some()) {
            return Err(Refused("sign-in"));
        }
        if !MTU.contains(&self.mtu) {
            return Err(Refused("MTU"));
        }
        let port = self.port.get().to_be_bytes();
        let (ipv4, ipv6);
        let address: &[u8] = match self.address {
            IpAddr::V4(address) => {
                ipv4 = address.octets();
                &ipv4
            }
            IpAddr::V6(address) => {
                ipv6 = address.octets();
                &ipv6
            }
        };
        let interface = self.interface.get().to_be_bytes();
        let mtu = self.mtu.to_be_bytes();
        let sign_in = [sign_in];
        let trust = [match self.trust {
            Trust::System => 1,
            Trust::Authorities(_) => 2,
            Trust::Pin(_) => 3,
        }];

        let mut fields = Fields(Vec::with_capacity(FIELDS));
        fields.put(1, &protocol);
        fields.checked(2, "host", self.host, MAX_HOST, host_ok)?;
        fields.put(3, &port);
        if let Some(path) = self.path {
            fields.checked(4, "path", path, MAX_TEXT, |path| {
                any_connect && only(path, b"-._~/")
            })?;
        }
        fields.put(5, address);
        fields.put(6, &interface);
        fields.put(7, &mtu);
        fields.put(8, &sign_in);
        if let Some(group) = self.group {
            if !any_connect {
                return Err(Refused("group"));
            }
            fields.text(9, "group", group)?;
        }
        if let SignIn::Password {
            username,
            password,
            code,
            ..
        } = &self.sign_in
        {
            fields.text(10, "username", username)?;
            fields.text(11, "password", password)?;
            if let Some(code) = code {
                fields.text(12, "code", code)?;
            }
        }
        fields.put(13, &trust);
        match self.trust {
            Trust::System => {}
            Trust::Authorities(pem) => fields.pem(14, "CA certificates", pem, MAX_CA)?,
            Trust::Pin(pin) => fields.put(15, pin),
        }
        if let Some(identity) = identity {
            fields.pem(
                16,
                "client certificate",
                identity.certificate,
                MAX_CERTIFICATE,
            )?;
            fields.pem(17, "client key", identity.key, MAX_KEY)?;
        }
        Ok(message(&fields.0))
    }
}

fn message(fields: &[(u16, &[u8])]) -> Zeroizing<Vec<u8>> {
    let values: usize = fields.iter().map(|(_, value)| value.len()).sum();
    let body = HEADER_SIZE * (fields.len() + 1) + values;
    // Never moved while it grows, which would leave a copy of the secrets.
    let mut message = Zeroizing::new(Vec::with_capacity(HEADER_SIZE + body));
    message.extend_from_slice(&header(START, body as u32));
    message.extend_from_slice(&MAGIC.to_be_bytes());
    message.extend_from_slice(&VERSION.to_be_bytes());
    message.extend_from_slice(&(fields.len() as u16).to_be_bytes());
    for (id, value) in fields {
        // A field's head has the form of a message's.
        message.extend_from_slice(&header(*id, value.len() as u32));
        message.extend_from_slice(value);
    }
    message
}

/// Why the helper ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Status {
    Stopped = 0,
    BadMessage,
    BadVersion,
    NotConfined,
    Internal,
    Unreachable,
    TlsFailed,
    CertificateRejected,
    SignInRefused,
    FieldRefused,
    GroupRefused,
    SignInEnded,
    WebSignInUnsupported,
    SignInPortBusy,
    HostScan,
    Redirected,
    SettingsRefused,
    CredentialsUnusable,
    SessionEnded,
    CompressionForced,
}

impl Status {
    const ALL: [Self; 20] = [
        Self::Stopped,
        Self::BadMessage,
        Self::BadVersion,
        Self::NotConfined,
        Self::Internal,
        Self::Unreachable,
        Self::TlsFailed,
        Self::CertificateRejected,
        Self::SignInRefused,
        Self::FieldRefused,
        Self::GroupRefused,
        Self::SignInEnded,
        Self::WebSignInUnsupported,
        Self::SignInPortBusy,
        Self::HostScan,
        Self::Redirected,
        Self::SettingsRefused,
        Self::CredentialsUnusable,
        Self::SessionEnded,
        Self::CompressionForced,
    ];

    fn read(number: u16) -> Option<Self> {
        Self::ALL.get(usize::from(number)).copied()
    }

    /// Why the helper ended, for the log. None of it is the server's text.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Stopped => "it was stopped",
            Self::BadMessage | Self::BadVersion => "it does not understand this service",
            Self::NotConfined => "it was started with too many privileges",
            Self::Internal => "it failed",
            Self::Unreachable => "the server cannot be reached",
            Self::TlsFailed => "the TLS connection failed",
            Self::CertificateRejected => "the server's certificate is not trusted",
            Self::SignInRefused => "the server refused the sign-in or asked for more",
            Self::FieldRefused => "the server's form has an unknown field",
            Self::GroupRefused => "the server does not offer the profile's group, or wants one",
            Self::SignInEnded => "the server ended the sign-in",
            Self::WebSignInUnsupported => "the server asks for a web sign-in",
            Self::SignInPortBusy => "another program uses the port of the browser sign-in",
            Self::HostScan => "the server wants to run a program that inspects this computer",
            Self::Redirected => "the server sends its users on to another server",
            Self::SettingsRefused => "the server's settings do not fit a report",
            Self::CredentialsUnusable => "the profile's certificates or key cannot be used",
            Self::SessionEnded => "the session is over",
            Self::CompressionForced => "the server switched on compression",
        }
    }

    fn failure(self, stage: Stage) -> FailureCode {
        match (stage, self) {
            // Final even then: another attempt would send the password again,
            // only to be refused.
            (_, Self::CompressionForced) => FailureCode::UnsupportedConfiguration,
            // Whatever else it says, a tunnel was up and is lost.
            (Stage::Carrying, _) => FailureCode::Transport,
            // Both codes start another attempt, and this one may have sent
            // the password.
            (Stage::SigningIn, Self::Unreachable | Self::TlsFailed) => {
                FailureCode::AuthenticationRejected
            }
            (_, Self::Unreachable) => FailureCode::PeerUnreachable,
            (_, Self::TlsFailed) => FailureCode::Transport,
            (_, Self::CertificateRejected) => FailureCode::CertificateRejected,
            (
                _,
                Self::SignInRefused | Self::FieldRefused | Self::GroupRefused | Self::SignInEnded,
            ) => FailureCode::AuthenticationRejected,
            (_, Self::WebSignInUnsupported | Self::SignInPortBusy) => {
                FailureCode::SignInUnsupported
            }
            (_, Self::HostScan | Self::Redirected | Self::CredentialsUnusable) => {
                FailureCode::UnsupportedConfiguration
            }
            // A stop that was asked for has no failure to report.
            (
                _,
                Self::Stopped
                | Self::BadMessage
                | Self::BadVersion
                | Self::NotConfined
                | Self::Internal
                | Self::SettingsRefused
                | Self::SessionEnded,
            ) => FailureCode::EngineFailed,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Message {
    /// A server proved itself. Credentials may have been sent from here on.
    Reached,
    /// The page to open, or why it is never opened.
    SignIn(Result<SignInPage, PageRefusal>),
    /// What the server assigned; packets follow on their own channel.
    Tunnel(TunnelReport),
    /// The tunnel's server is lost, and the helper reconnects by itself.
    Reconnecting,
    /// The server took the session's cookie again.
    Reconnected,
    /// The last message.
    Ended {
        status: Status,
        /// What to report unless the controller stopped the helper.
        failure: FailureCode,
    },
}

/// The helper broke the protocol: it must be ended. The attempt has failed as
/// [`FailureCode::EngineFailed`], or as a lost connection once a tunnel was up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    #[error("The OpenConnect helper sent a message with a bad header.")]
    Header,
    #[error("The OpenConnect helper sent a message out of its turn.")]
    Turn,
    #[error("The OpenConnect helper sent a message of a wrong length.")]
    Length,
    #[error("The OpenConnect helper sent a report that is not valid.")]
    Report,
    #[error("The OpenConnect helper ended with an unknown status.")]
    Status,
    #[error("The OpenConnect helper ended without saying why.")]
    CutShort,
}

/// How far the helper has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Connecting,
    SigningIn,
    Carrying,
    Ended,
}

/// Reads the helper's messages from the pieces they arrive in.
pub struct Reader {
    stage: Stage,
    /// The browser sign-in was chosen and no page has come.
    page_allowed: bool,
    /// The start of the next message, never more than one.
    buffer: Vec<u8>,
    failed: Option<Malformed>,
}

impl Reader {
    /// `browser`: START chose the browser sign-in.
    pub fn new(browser: bool) -> Self {
        Self {
            stage: Stage::Connecting,
            page_allowed: browser,
            buffer: Vec::new(),
            failed: None,
        }
    }

    /// Takes bytes from the front of `input` until a message is complete;
    /// `None` when all are taken. After an error it only repeats that error.
    pub fn next(&mut self, input: &mut &[u8]) -> Result<Option<Message>, Malformed> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let result = self.read(input);
        if let Err(error) = result {
            self.failed = Some(error);
            self.buffer = Vec::new();
        }
        result
    }

    /// The stream is over: whether the helper had said why.
    pub fn finish(&self) -> Result<(), Malformed> {
        match self.failed {
            Some(error) => Err(error),
            None if self.stage == Stage::Ended => Ok(()),
            None => Err(Malformed::CutShort),
        }
    }

    fn read(&mut self, input: &mut &[u8]) -> Result<Option<Message>, Malformed> {
        if self.stage == Stage::Ended && !input.is_empty() {
            return Err(Malformed::Turn);
        }
        if !self.fill(HEADER_SIZE, input) {
            return Ok(None);
        }
        let (kind, length) = self.header()?;
        if !self.fill(HEADER_SIZE + length, input) {
            return Ok(None);
        }
        let message = self.message(kind)?;
        self.buffer.clear();
        Ok(Some(message))
    }

    /// Whether the buffer has `size` bytes, taking what it lacks from `input`.
    fn fill(&mut self, size: usize, input: &mut &[u8]) -> bool {
        let lacking = size.saturating_sub(self.buffer.len()).min(input.len());
        let (taken, rest) = input.split_at(lacking);
        self.buffer.extend_from_slice(taken);
        *input = rest;
        self.buffer.len() >= size
    }

    /// The type and length of the next message, which may come now.
    fn header(&self) -> Result<(u16, usize), Malformed> {
        let [k0, k1, 0, 0, l0, l1, l2, l3] = self.buffer[..HEADER_SIZE] else {
            return Err(Malformed::Header);
        };
        let kind = u16::from_be_bytes([k0, k1]);
        let length = u32::from_be_bytes([l0, l1, l2, l3]) as usize;
        let (in_turn, lengths) = match kind {
            REACHED => (self.stage == Stage::Connecting, 0..=0),
            REPORT => (self.stage == Stage::SigningIn, 1..=MAX_REPORT),
            RECONNECTING | RECONNECTED => (self.stage == Stage::Carrying, 0..=0),
            ENDED => (true, 2..=2),
            _ => return Err(Malformed::Header),
        };
        if !in_turn {
            return Err(Malformed::Turn);
        }
        if !lengths.contains(&length) {
            return Err(Malformed::Length);
        }
        Ok((kind, length))
    }

    fn message(&mut self, kind: u16) -> Result<Message, Malformed> {
        let body = &self.buffer[HEADER_SIZE..];
        match kind {
            REACHED => {
                self.stage = Stage::SigningIn;
                Ok(Message::Reached)
            }
            RECONNECTING => Ok(Message::Reconnecting),
            RECONNECTED => Ok(Message::Reconnected),
            REPORT => match Report::parse(body).map_err(|_| Malformed::Report)? {
                Report::SignIn(page) => {
                    if !std::mem::take(&mut self.page_allowed) {
                        return Err(Malformed::Turn);
                    }
                    Ok(Message::SignIn(page))
                }
                Report::Tunnel(tunnel) => {
                    self.stage = Stage::Carrying;
                    Ok(Message::Tunnel(tunnel))
                }
            },
            _ => {
                let number = body
                    .iter()
                    .fold(0, |number, byte| number << 8 | u16::from(*byte));
                let status = Status::read(number).ok_or(Malformed::Status)?;
                let failure = status.failure(self.stage);
                self.stage = Stage::Ended;
                Ok(Message::Ended { status, failure })
            }
        }
    }
}

#[cfg(test)]
mod tests;

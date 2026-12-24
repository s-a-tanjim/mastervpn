//! Decisions of the Windows AnyConnect, GlobalProtect and Fortinet engine
//! (`windows/openconnect.rs`) that need no Windows call: what the helper's
//! service must be, its pipes, what an attempt is started with, the order of
//! a start and of an end, which packets pass, and what a failure means.
use crate::{
    openconnect_channel::{Identity, SignIn, Start, Trust},
    remote_access::Request,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mastervpn_core::{
    connection::model::FailureCode,
    remote_access::{
        openconnect::{OpenConnectSignIn, TunnelReport},
        pem,
    },
};
use std::{
    io,
    net::IpAddr,
    num::{NonZeroU16, NonZeroU32},
    time::Duration,
};
use zeroize::Zeroizing;

/// The helper's Windows service, which the installer creates
/// (`packaging/windows/openconnect-fragment.wxs`).
pub const SERVICE: &str = "MasterVPNOpenConnect";
const ACCOUNT: &str = r"NT SERVICE\MasterVPNOpenConnect";
/// [`ACCOUNT`]'s SID: `S-1-5-80` and the SHA-1 of the service's name.
pub const ACCOUNT_SID: &str = "S-1-5-80-1166542482-2928118301-2801507826-695346266-3300422865";
/// The one privilege the service may have.
const PRIVILEGE: &str = "SeChangeNotifyPrivilege";
/// The helper, from the directory of `mastervpn-service.exe`.
pub const PROGRAM: &str = r"openconnect\openconnect-helper.exe";
/// `STOP_SECONDS` of `channel.h`: the helper logs out and is gone by then.
pub const LOGOUT: Duration = Duration::from_secs(3);
/// The most a tunnel carries, whatever the profile or the server says; the
/// Linux engine's limit.
const MTU: u16 = 1400;
/// The smallest link IPv6 works on.
const IPV6_MTU: u16 = 1280;

/// How Windows has the helper's service, as its configuration says.
pub struct Installed {
    pub own_process: bool,
    pub account: String,
    /// The command line it is started with.
    pub command: String,
    pub restricted: bool,
    pub privileges: Vec<String>,
}

impl Installed {
    /// What an install that is broken or only half rolled back has wrong. The
    /// helper would then run with more rights than it may have.
    pub fn fault(&self, is_ours: impl FnOnce(&str) -> bool) -> Option<&'static str> {
        if !self.own_process {
            Some("shares its process")
        } else if !self.account.eq_ignore_ascii_case(ACCOUNT) {
            Some("runs as another account")
        } else if !self.restricted {
            Some("has no restricted SID")
        } else if self.privileges != [PRIVILEGE] {
            Some("has other privileges")
        } else if !program(&self.command).is_some_and(is_ours) {
            Some("starts another program")
        } else {
            None
        }
    }
}

/// The program of a command line that names nothing else. Without quotes,
/// Windows would first try the part before a space.
fn program(command: &str) -> Option<&str> {
    match command.strip_prefix('"') {
        Some(rest) => rest.strip_suffix('"').filter(|path| !path.contains('"')),
        None => Some(command).filter(|path| !path.contains([' ', '"'])),
    }
    .filter(|path| !path.is_empty())
}

/// The control and the packet pipe of the attempt `id`, 32 hex digits.
pub fn pipe_names(id: &str) -> [String; 2] {
    ["control", "packets"].map(|name| format!(r"\\.\pipe\MasterVPN-openconnect-{id}-{name}"))
}

/// LocalSystem, and the helper with `FILE_GENERIC_READ | FILE_GENERIC_WRITE`.
/// The latter would allow another instance of the pipe, of which there can be
/// only one.
pub fn pipe_sddl() -> String {
    format!("D:P(A;;GA;;;SY)(A;;0x12019f;;;{ACCOUNT_SID})")
}

/// Why this platform cannot carry the profile. `browser`: a window for a
/// sign-in page can be opened.
pub fn refusal(config: &Request, browser: bool) -> Option<(FailureCode, &'static str)> {
    let section = config.profile.openconnect()?;
    if section.dtls {
        Some((
            FailureCode::UnsupportedConfiguration,
            "The profile asks for DTLS, which MasterVPN uses on Linux only.",
        ))
    } else if section.sign_in == OpenConnectSignIn::Browser && !browser {
        Some((
            FailureCode::SignInUnsupported,
            "A browser sign-in is not available on this computer.",
        ))
    } else {
        None
    }
}

/// The MTU asked of the server.
fn requested_mtu(config: &Request) -> u16 {
    config.profile.mtu().unwrap_or(MTU).min(MTU)
}

/// The START message of an attempt. An error names a field, never a value.
pub fn start_message(
    config: &Request,
    server: IpAddr,
    interface: NonZeroU32,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let profile = &config.profile;
    let missing = |what: &str| format!("The profile has no {what}.");
    let section = profile
        .openconnect()
        .ok_or_else(|| missing("sign-in settings"))?;
    let texts = profile
        .client_certificate()
        .zip(profile.client_key())
        .map(|(certificate, key)| (pem::certificate_text(certificate), key.text()));
    let identity = texts
        .as_ref()
        .map(|(certificate, key)| Identity { certificate, key });
    let sign_in = match section.sign_in {
        OpenConnectSignIn::Password | OpenConnectSignIn::PasswordAndCode => SignIn::Password {
            username: &config.username,
            password: &config.password,
            code: (section.sign_in == OpenConnectSignIn::PasswordAndCode)
                .then_some(config.code.as_str()),
            identity,
        },
        OpenConnectSignIn::Certificate => {
            SignIn::Certificate(identity.ok_or_else(|| missing("client certificate"))?)
        }
        OpenConnectSignIn::Browser => SignIn::Browser,
    };
    let pin = section.public_key_pin.as_deref().map(key_pin).transpose()?;
    let authorities: String = profile
        .ca_certificates()
        .iter()
        .map(|der| pem::certificate_text(der).to_string())
        .collect();
    let trust = match &pin {
        Some(pin) => Trust::Pin(pin),
        None if authorities.is_empty() => Trust::System,
        None => Trust::Authorities(&authorities),
    };
    Start {
        protocol: profile.protocol(),
        host: &profile.server().host(),
        port: profile
            .tls_port()
            .and_then(NonZeroU16::new)
            .ok_or_else(|| missing("port"))?,
        path: section.path.as_deref(),
        address: server,
        interface,
        mtu: requested_mtu(config),
        sign_in,
        group: section.auth_group.as_deref(),
        trust,
    }
    .encode()
    .map_err(|refused| refused.to_string())
}

/// The SHA-256 of `pin-sha256:` and its base64 form.
fn key_pin(text: &str) -> Result<[u8; 32], String> {
    text.strip_prefix("pin-sha256:")
        .and_then(|pin| STANDARD.decode(pin).ok())
        .and_then(|pin| pin.try_into().ok())
        .ok_or_else(|| "The profile's key pin is not valid.".to_owned())
}

/// What the adapter gets of the server's settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub mtu: u16,
    pub addresses: Vec<IpAddr>,
}

impl Link {
    /// A family the server gave no route for is not carried. The server may
    /// assign more than it was asked for; the adapter keeps to the request.
    pub fn new(config: &Request, tunnel: &TunnelReport) -> Self {
        let mtu = requested_mtu(config).min(tunnel.mtu);
        let addresses = tunnel
            .addresses
            .iter()
            .map(|address| address.addr())
            .filter(|address| {
                tunnel.carries(address.is_ipv4()) && (address.is_ipv4() || mtu >= IPV6_MTU)
            })
            .collect();
        Self { mtu, addresses }
    }

    /// Whether `packet` goes to the helper: one from the tunnel's own address
    /// that fits. A longer one would end the helper.
    pub fn sends(&self, packet: &[u8]) -> bool {
        self.fits(packet)
            .is_some_and(|(source, _)| self.addresses.contains(&source))
    }

    /// Whether a packet of the helper's goes to this computer: one that fits,
    /// to the tunnel's own address and not from one.
    pub fn takes(&self, packet: &[u8]) -> bool {
        self.fits(packet).is_some_and(|(source, destination)| {
            !self.addresses.contains(&source) && self.addresses.contains(&destination)
        })
    }

    /// The source and destination of a whole IP packet within the MTU.
    fn fits(&self, packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
        if packet.len() > usize::from(self.mtu) {
            return None;
        }
        let word = |at: usize| {
            Some(usize::from(u16::from_be_bytes(
                *packet[at..].first_chunk()?,
            )))
        };
        let v4 = |at: usize| Some(IpAddr::from(*packet[at..].first_chunk::<4>()?));
        let v6 = |at: usize| Some(IpAddr::from(*packet[at..].first_chunk::<16>()?));
        let (ends, length) = match packet.first()? >> 4 {
            4 if packet.len() >= 20 && packet[0] & 0xF >= 5 => ((v4(12)?, v4(16)?), word(2)?),
            6 if packet.len() >= 40 => ((v6(8)?, v6(24)?), 40 + word(4)?),
            _ => return None,
        };
        (length == packet.len()).then_some(ends)
    }
}

/// What an attempt failed of. A server that was reached may have the user's
/// password, so until a tunnel is up nothing is tried again by itself.
pub fn settled(code: FailureCode, reached: bool, carried: bool) -> FailureCode {
    match code {
        FailureCode::Transport | FailureCode::PeerUnreachable if reached && !carried => {
            FailureCode::AuthenticationRejected
        }
        code => code,
    }
}

/// Why the helper's service cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum Unfit {
    #[error("This package was built without the OpenConnect helper.")]
    Missing,
    #[error("The OpenConnect helper's service {0}. Install MasterVPN again.")]
    Changed(&'static str),
    #[error("The OpenConnect helper's service could not be read: {0}")]
    Unread(io::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum NotStarted {
    #[error(transparent)]
    Unfit(#[from] Unfit),
    #[error("The OpenConnect helper was not started: {0} failed: {1}")]
    Step(&'static str, io::Error),
    #[error("The OpenConnect helper was not started: another program opened its pipes.")]
    Stranger,
}

impl NotStarted {
    pub fn failure(&self) -> FailureCode {
        match self {
            Self::Unfit(_) => FailureCode::UnsupportedConfiguration,
            Self::Step(..) | Self::Stranger => FailureCode::EngineFailed,
        }
    }
}

/// The helper of one attempt, as [`start`] and [`end`] handle it.
pub trait Helper {
    /// Ends whatever runs as the helper's service and sees it stopped.
    fn stop_service(&mut self) -> io::Result<()>;
    fn check_service(&mut self) -> Result<(), Unfit>;
    /// Makes both pipes, each the first and only one of its name.
    fn create_pipes(&mut self) -> io::Result<()>;
    /// Starts the service and keeps hold of its process, whose id it returns.
    fn start_service(&mut self) -> io::Result<u32>;
    /// The held process runs the installed helper.
    fn check_program(&mut self) -> io::Result<()>;
    /// Puts the held process in a job of its own and reads that back.
    fn confine(&mut self) -> io::Result<()>;
    /// The process ids at the other ends of the pipes, once both are open.
    fn clients(&mut self) -> io::Result<[u32; 2]>;
    /// The process the service has now.
    fn service_process(&mut self) -> io::Result<u32>;
    fn send(&mut self, message: &[u8]) -> io::Result<()>;
    /// Waits for the held process to end, no longer than `limit`.
    fn wait_exit(&mut self, limit: Duration);
    /// Closes the job, which kills what is in it, and both pipes.
    fn close(&mut self);
}

/// Starts the helper with `message`, which holds the user's secrets: it is
/// sent only to the installed helper, once that is confined. After an error
/// nothing of the helper is left, or it says so.
pub fn start(helper: &mut impl Helper, message: &[u8]) -> Result<(), NotStarted> {
    let result = start_steps(helper, message);
    if result.is_err() {
        helper.close();
        if let Err(error) = helper.stop_service() {
            crate::log_error!("engine", "The OpenConnect helper did not stop: {error}");
        }
    }
    result
}

fn start_steps(helper: &mut impl Helper, message: &[u8]) -> Result<(), NotStarted> {
    let step = |name| move |error| NotStarted::Step(name, error);
    helper
        .stop_service()
        .map_err(step("stopping an earlier one"))?;
    helper.check_service()?;
    helper.create_pipes().map_err(step("making its pipes"))?;
    let process = helper
        .start_service()
        .map_err(step("starting its service"))?;
    helper
        .check_program()
        .map_err(step("checking its program"))?;
    helper.confine().map_err(step("confining it"))?;
    let clients = helper.clients().map_err(step("waiting for its pipes"))?;
    let current = helper
        .service_process()
        .map_err(step("reading its service"))?;
    if clients != [process; 2] || current != process {
        return Err(NotStarted::Stranger);
    }
    helper.send(message).map_err(step("telling it what to do"))
}

/// Ends the helper: it is asked to log out, killed when it takes too long, and
/// seen stopped.
pub fn end(helper: &mut impl Helper) -> io::Result<()> {
    // It may have ended already, with its pipes.
    if helper.send(&crate::openconnect_channel::STOP).is_ok() {
        helper.wait_exit(LOGOUT);
    }
    helper.close();
    helper.stop_service()
}

#[cfg(test)]
mod tests;

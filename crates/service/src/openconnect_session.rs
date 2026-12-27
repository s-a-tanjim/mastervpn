//! What the OpenConnect engines of Windows and macOS decide alike: which
//! sign-ins they refuse, what an attempt is started with, what the tunnel's
//! link gets of the server's settings, which packets cross it, and what a
//! failure means. The helper's messages are [`channel`](mastervpn_core::remote_access::openconnect::channel)'s.
use crate::remote_access::Request;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mastervpn_core::{
    connection::model::FailureCode,
    openvpn::web_sign_in::{PageRefusal, SignInPage, SignInRequest},
    remote_access::{
        RemoteAccessProfile,
        openconnect::{
            OpenConnectSignIn, TunnelReport,
            channel::{Identity, Refused, SignIn, Start, Trust},
        },
        pem,
    },
};
use std::{
    net::IpAddr,
    num::{NonZeroU16, NonZeroU32},
};
use zeroize::Zeroizing;

/// The most a link carries, whatever the profile or the server says; the
/// Linux engine's limit.
pub(crate) const MTU: u16 = 1400;
/// The smallest link IPv6 works on.
const IPV6_MTU: u16 = 1280;

/// Refuses a profile whose user signs in at a web page where the platform does
/// not offer that (`web_sign_in`).
pub(crate) fn check_sign_in(
    profile: &RemoteAccessProfile,
    web_sign_in: bool,
) -> Result<(), FailureCode> {
    let needs_browser = profile
        .openconnect()
        .is_some_and(|section| section.sign_in == OpenConnectSignIn::Browser);
    if needs_browser && !web_sign_in {
        crate::log_warn!(
            "engine",
            "A browser sign-in is not available on this computer."
        );
        return Err(FailureCode::SignInUnsupported);
    }
    Ok(())
}

/// The MTU asked of the server.
pub(crate) fn requested_mtu(profile: &RemoteAccessProfile) -> u16 {
    profile.mtu().unwrap_or(MTU).min(MTU)
}

/// The START message of an attempt at the pinned address `server`, through
/// the physical `interface`. An error names a field, never a value.
///
/// The helper turns DTLS off, and START has no field for it. A profile only
/// allows DTLS, so it connects over TLS alone, which the log says.
pub(crate) fn start_message(
    request: &Request,
    server: IpAddr,
    interface: NonZeroU32,
) -> Result<Zeroizing<Vec<u8>>, Refused> {
    let profile = &request.profile;
    let section = profile.openconnect().ok_or(Refused("sign-in"))?;
    if section.dtls {
        crate::log_info!(
            "engine",
            "The profile allows DTLS; on this system the VPN connects over TLS only."
        );
    }
    let texts = profile
        .client_certificate()
        .zip(profile.client_key())
        .map(|(certificate, key)| (pem::certificate_text(certificate), key.text()));
    let identity = texts
        .as_ref()
        .map(|(certificate, key)| Identity { certificate, key });
    let password = |code| SignIn::Password {
        username: &request.username,
        password: &request.password,
        code,
        identity,
    };
    let pin = section.public_key_pin.as_deref().map(key_pin).transpose()?;
    let authorities: String = profile
        .ca_certificates()
        .iter()
        .map(|der| pem::certificate_text(der).to_string())
        .collect();
    Start {
        protocol: profile.protocol(),
        host: &profile.server().host(),
        port: profile
            .tls_port()
            .and_then(NonZeroU16::new)
            .ok_or(Refused("port"))?,
        path: section.path.as_deref(),
        address: server,
        interface,
        mtu: requested_mtu(profile),
        sign_in: match section.sign_in {
            OpenConnectSignIn::Password => password(None),
            OpenConnectSignIn::PasswordAndCode => password(Some(&request.code)),
            OpenConnectSignIn::Certificate => {
                SignIn::Certificate(identity.ok_or(Refused("client certificate"))?)
            }
            OpenConnectSignIn::Browser => SignIn::Browser,
        },
        group: section.auth_group.as_deref(),
        trust: match &pin {
            Some(pin) => Trust::Pin(pin),
            None if authorities.is_empty() => Trust::System,
            None => Trust::Authorities(&authorities),
        },
    }
    .encode()
}

/// The SHA-256 of `pin-sha256:` and its base64 form.
fn key_pin(text: &str) -> Result<[u8; 32], Refused> {
    text.strip_prefix("pin-sha256:")
        .and_then(|pin| STANDARD.decode(pin).ok())
        .and_then(|pin| pin.try_into().ok())
        .ok_or(Refused("key pin"))
}

/// What the helper says of the server's page, as a web sign-in takes it.
pub(crate) fn sign_in_request(page: Result<SignInPage, PageRefusal>) -> SignInRequest {
    match page {
        Ok(page) => SignInRequest::Page {
            page,
            timeout: None,
        },
        Err(reason) => SignInRequest::Refused(reason),
    }
}

/// What the tunnel's link gets of the server's settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Link {
    pub mtu: u16,
    /// At most one per family.
    pub addresses: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    /// Domains the server names as its own, unchecked.
    pub domains: Vec<String>,
}

impl Link {
    /// A family the server gave no route for is not carried. The server may
    /// assign a larger MTU than [`requested_mtu`]; the link keeps to that.
    pub fn new(tunnel: TunnelReport, requested_mtu: u16) -> Self {
        let mtu = tunnel.mtu.min(requested_mtu);
        let addresses = tunnel
            .addresses
            .iter()
            .map(|address| address.addr())
            .filter(|address| {
                tunnel.carries(address.is_ipv4()) && (address.is_ipv4() || mtu >= IPV6_MTU)
            })
            .collect();
        Self {
            mtu,
            addresses,
            dns: tunnel.dns,
            domains: tunnel.domains,
        }
    }

    /// Whether `packet` goes to the helper: one from the tunnel's own address
    /// that fits. A longer one would end the helper, or be cut.
    pub fn sends(&self, packet: &[u8]) -> bool {
        self.ends(packet)
            .is_some_and(|(source, _)| self.addresses.contains(&source))
    }

    /// Whether a packet of the helper's goes to this computer: one that fits,
    /// to the tunnel's own address and not from one.
    pub fn takes(&self, packet: &[u8]) -> bool {
        self.ends(packet).is_some_and(|(source, destination)| {
            !self.addresses.contains(&source) && self.addresses.contains(&destination)
        })
    }

    /// The source and destination of a whole IP packet within the MTU.
    fn ends(&self, packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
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

/// Logs what the server asked for that the user's own choices replace.
pub(crate) fn log_replaced_settings(tunnel: &TunnelReport) {
    let [included, excluded] = [tunnel.included, tunnel.excluded].map(|[v4, v6]| v4 + v6);
    if included + excluded > 0 {
        crate::log_info!(
            "engine",
            "The server routes {included} networks and leaves out {excluded}; the connection's own choice applies."
        );
    }
    if tunnel.proxy_script {
        crate::log_warn!(
            "engine",
            "The server's proxy script was ignored: MasterVPN does not change this computer's proxy."
        );
    }
    if tunnel.banner > 0 {
        crate::log_info!(
            "engine",
            "The server sent a banner of {} bytes, which is not shown.",
            tunnel.banner
        );
    }
}

/// What an end stands for that the helper did not explain. `assigned`: the
/// server had assigned the tunnel.
pub(crate) fn unexplained_end(assigned: bool) -> FailureCode {
    if assigned {
        FailureCode::Transport
    } else {
        FailureCode::EngineFailed
    }
}

/// What an attempt failed of. A server that was `reached` may have the user's
/// password, so nothing is tried again by itself until a tunnel was up; an
/// attempt that ran out of time had none, even if one was assigned just then.
pub(crate) fn settled(code: FailureCode, reached: bool, assigned: bool) -> FailureCode {
    match code {
        FailureCode::PeerUnreachable if reached => FailureCode::AuthenticationRejected,
        FailureCode::Transport if reached && !assigned => FailureCode::AuthenticationRejected,
        code => code,
    }
}

#[cfg(test)]
pub(crate) mod tests;

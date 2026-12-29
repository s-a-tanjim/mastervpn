//! A sans-IO PPTP client: the control connection (RFC 2637), enhanced GRE,
//! PPP with LCP, MS-CHAPv2 (RFC 2759), CCP with stateless MPPE-128 (RFC 3078,
//! RFC 3079) and IPCP with DNS (RFC 1332, RFC 1877).
//!
//! The caller owns the sockets and the clock: it feeds the TCP stream to
//! [`Session::control_received`], GRE packets (IP header removed, see
//! [`gre::from_ipv4`]) to [`Session::gre_received`] and IPv4 packets from the
//! tunnel to [`Session::send_ip`], calls [`Session::tick`] at the time
//! [`Session::next_tick`] names, and sends what [`Session::poll`] returns.
//!
//! PPTP is broken by design: MS-CHAPv2 falls to an offline search of one DES
//! key, and RC4 has no integrity. It is offered only for servers that allow
//! nothing else. Only the strongest variant is negotiated: MS-CHAPv2 with the
//! server's proof checked, and stateless 128-bit MPPE; a server that offers
//! less is refused.
//!
//! [`link::Ppp`] is PPP without PPTP's transport; `mastervpn-sstp` runs it over
//! TLS.
#![forbid(unsafe_code)]

pub mod control;
mod fsm;
pub mod gre;
pub mod link;
pub mod mppe;
pub mod mschapv2;
mod options;
pub mod ppp;
mod session;

pub use link::Link;
#[cfg(any(test, feature = "test-peer"))]
pub use link::ServerConfig;
pub use session::{Config, Output, Session};

/// Why the session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The user name or password cannot be sent.
    Credentials,
    /// The server refused the control connection (Start-Control-Connection result code).
    ControlRefused(u8),
    /// The server refused the call (Outgoing-Call-Reply result code).
    CallRefused(u8),
    /// The server will not use MS-CHAPv2.
    AuthenticationMethod,
    /// The server rejected the user name or password.
    AuthenticationRejected,
    /// The server's MS-CHAPv2 success did not prove it knows the password.
    ServerNotProven,
    /// The server will not use stateless 128-bit MPPE.
    Encryption,
    /// LCP or IPCP did not converge, or IPCP gave no address.
    Negotiation,
    /// A message broke the protocol.
    Protocol,
    /// No answer in time.
    PeerUnreachable,
    /// The server ended the call.
    PeerClosed,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Credentials => write!(formatter, "the user name or password is too long"),
            Failure::ControlRefused(code) => {
                write!(
                    formatter,
                    "the server refused the control connection (result {code})"
                )
            }
            Failure::CallRefused(code) => {
                write!(formatter, "the server refused the call (result {code})")
            }
            Failure::AuthenticationMethod => {
                write!(formatter, "the server does not offer MS-CHAPv2")
            }
            Failure::AuthenticationRejected => {
                write!(formatter, "the server rejected the credentials")
            }
            Failure::ServerNotProven => {
                write!(
                    formatter,
                    "the server did not prove that it knows the password"
                )
            }
            Failure::Encryption => {
                write!(
                    formatter,
                    "the server does not offer stateless 128-bit MPPE"
                )
            }
            Failure::Negotiation => write!(formatter, "PPP negotiation did not converge"),
            Failure::Protocol => write!(formatter, "the server broke the protocol"),
            Failure::PeerUnreachable => write!(formatter, "the server stopped answering"),
            Failure::PeerClosed => write!(formatter, "the server ended the call"),
        }
    }
}

impl std::error::Error for Failure {}

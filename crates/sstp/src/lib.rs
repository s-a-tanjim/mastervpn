//! A sans-IO SSTP client ([MS-SSTP] revision 21.0): the HTTPS request, the
//! control messages, the crypto binding and PPP from `mastervpn-pptp`.
//!
//! The caller owns the TLS connection and the clock. It completes a handshake
//! made with [`tls::config`], gives [`Session::client`] the SHA-256 of the
//! certificate that handshake verified, feeds the decrypted stream to
//! [`Session::received`] and IPv4 packets from the tunnel to
//! [`Session::send_ip`], calls [`Session::tick`] at the time
//! [`Session::next_tick`] names, and sends what [`Session::poll`] returns.
//!
//! The server's certificate is proven by TLS for the name the user entered;
//! no setting turns that off. Inside, only MS-CHAPv2 is accepted, with the
//! server's proof checked. The keys it yields sign the certificate this side
//! saw (the crypto binding, SHA-256 only), so a server detects a relay that
//! ended the TLS connection with a certificate of its own.
#![forbid(unsafe_code)]

pub mod binding;
pub mod http;
pub mod packet;
#[cfg(any(test, feature = "test-peer"))]
pub mod peer;
mod session;
pub mod tls;

pub use mastervpn_pptp::link::{Identity, Link};
pub use session::{Config, Output, Session};

/// Why the session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// PPP failed: sign-in, negotiation or silence.
    Ppp(mastervpn_pptp::Failure),
    /// The server answered the HTTPS request with another status than 200.
    HttpStatus(u16),
    /// The server refused the call (Call Connect Negative Acknowledgment).
    Refused,
    /// The server binds the sign-in with SHA-1 only.
    BindingHash,
    /// The server refused the crypto binding: it signed in someone who saw
    /// another certificate than its own.
    BindingRefused,
    /// A message broke the protocol or came out of order.
    Protocol,
    /// No answer in time.
    PeerUnreachable,
    /// The server ended the call.
    PeerClosed,
}

impl From<mastervpn_pptp::Failure> for Failure {
    fn from(failure: mastervpn_pptp::Failure) -> Self {
        Self::Ppp(failure)
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Ppp(failure) => failure.fmt(formatter),
            Failure::HttpStatus(status) => {
                write!(formatter, "the server answered with HTTP status {status}")
            }
            Failure::Refused => write!(formatter, "the server refused the call"),
            Failure::BindingHash => write!(
                formatter,
                "the server does not offer a SHA-256 crypto binding"
            ),
            Failure::BindingRefused => {
                write!(formatter, "the server refused the crypto binding")
            }
            Failure::Protocol => write!(formatter, "the server broke the protocol"),
            Failure::PeerUnreachable => write!(formatter, "the server stopped answering"),
            Failure::PeerClosed => write!(formatter, "the server ended the call"),
        }
    }
}

impl std::error::Error for Failure {}

/// Bytes for tests that feed parsers garbage: repeatable, never all alike.
#[cfg(test)]
pub(crate) fn noise(seed: &mut u32) -> u32 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 17;
    *seed ^= *seed << 5;
    *seed
}

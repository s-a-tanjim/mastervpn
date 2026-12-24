//! The parsers that read untrusted bytes, each as one function from bytes to
//! "accepted". A function panics when the parser breaks its contract, so the
//! same body serves libFuzzer (`fuzz/fuzz_targets`) and the corpus replay
//! (`tests/replay.rs`). Functions enter where an attacker's bytes do, not at
//! a helper below.
mod dns;
mod host_edit;
mod input;
mod ipc;
mod openconnect;
mod openvpn_engine;
mod ppp;
mod pptp;
mod profiles;
mod routing;
mod sstp;
mod vici;

pub use dns::{dns_answer, dns_query};
pub use host_edit::host_edit;
pub use ipc::{ipc_reply, ipc_request};
pub use openconnect::{openconnect_channel, openconnect_report};
pub use openvpn_engine::{openvpn_records, openvpn_sign_in, openvpn_tun_offer};
pub use ppp::ppp_link;
pub use pptp::{pptp_control, pptp_packet, pptp_session};
pub use profiles::{
    certificate_der, certificate_pem, openvpn_profile, remote_access_profile, wireguard_profile,
};
pub use routing::{app_rules, claimed_names, connect_map, other_vpns};
pub use sstp::{sstp_packet, sstp_reply, sstp_session};
pub use vici::vici_packet;

/// One fuzz target. Its name is that of its binary, its corpus and its
/// regressions.
pub struct Target {
    pub name: &'static str,
    /// The longest input worth generating: one byte past the parser's own
    /// bound where it has one, so refusal is exercised too.
    pub max_len: usize,
    pub run: fn(&[u8]) -> bool,
}

macro_rules! targets {
    ($($name:ident: $max_len:expr,)*) => {
        pub const TARGETS: &[Target] = &[$(Target {
            name: stringify!($name),
            max_len: $max_len,
            run: $name,
        }),*];
    };
}

const PROFILE: usize = mastervpn_core::config::MAX_PROFILE_BYTES + 1;
const MATERIAL: usize = 16 * 1024 + 1;
/// A conversation of the OpenConnect helper with both reports at their limit.
const CHANNEL: usize = 2 * mastervpn_core::remote_access::openconnect::MAX_REPORT + 64;
const DNS: usize = mastervpn_core::domain::message::MAX_MESSAGE + 1;

targets! {
    app_rules: 16 * 1024,
    certificate_der: MATERIAL,
    certificate_pem: MATERIAL,
    claimed_names: 8 * 1024,
    connect_map: 64 * 1024,
    dns_answer: DNS,
    dns_query: DNS,
    host_edit: 64 * 1024,
    ipc_reply: 4 + mastervpn_ipc::frame::MAX_LOG_BYTES + 1,
    ipc_request: 4 + mastervpn_ipc::frame::MAX_MESSAGE_BYTES + 1,
    openconnect_channel: CHANNEL,
    openconnect_report: mastervpn_core::remote_access::openconnect::MAX_REPORT + 1,
    openvpn_profile: PROFILE,
    openvpn_records: 1100,
    openvpn_sign_in: 4096,
    openvpn_tun_offer: 16 * 1024,
    other_vpns: 16 * 1024,
    ppp_link: 8192,
    pptp_control: 4096,
    pptp_packet: 2100,
    pptp_session: 8192,
    remote_access_profile: PROFILE,
    sstp_packet: 2 * (mastervpn_sstp::packet::MAX_PACKET + 1),
    sstp_reply: mastervpn_sstp::http::MAX_REPLY + 1,
    sstp_session: 16 * 1024,
    vici_packet: mastervpn_core::remote_access::vici::MAX_PACKET + 1,
    wireguard_profile: PROFILE,
}

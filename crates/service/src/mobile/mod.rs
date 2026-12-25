//! The controller inside an Android or iOS app: the shared connection state
//! machine over the one TUN device the system gives an app. UNVERIFIED on a
//! phone; the host tests run it under the feature `mobile`.
//!
//! There is no root, no firewall and no daemon. The system takes addresses,
//! routes, DNS servers and MTU as one declaration ([`TunnelSettings`]) and
//! answers with a TUN. Establishing it **is** the guard: from then on the
//! session's destinations enter the TUN or go nowhere, whether or not anything
//! reads it ([`vpn`]). WireGuard ([`tunnel`]), SSTP ([`sstp`]) and OpenVPN
//! ([`openvpn`], where the app is linked with its engine) run on it, one at a
//! time.
//!
//! The app implements [`TunnelHost`] over its system's VPN API, builds the
//! controller with [`Controller::in_app`](crate::Controller::in_app) and asks
//! it through
//! [`Controller::handle_in_app`](crate::Controller::handle_in_app). No socket
//! leads here.
mod controller;
mod host;
mod last_session;
mod openvpn;
mod openvpn_library;
mod pump;
mod socket;
mod sstp;
mod tun;
mod tunnel;
mod vpn;

pub(crate) use controller::Phone;
pub use controller::{answer_without_controller, idle_status};
pub use host::{HostFailure, Tun, TunDescriptor, TunnelHost, TunnelSettings, Underlying};
pub use last_session::LastSession;
pub use mastervpn_sstp::tls::{SystemTrust, Trust};

use mastervpn_ipc::ControllerFeature;

/// What a connection on a phone may ask for beyond routing, reported in Status
/// and enforced when a request is read. Everything else on the desktop's list
/// needs a DNS forwarder, a firewall or a system resolver that this controller
/// does not have.
fn features(host: &dyn TunnelHost) -> &'static [ControllerFeature] {
    if host.sets_apps_apart() {
        &[ControllerFeature::AppRules]
    } else {
        &[]
    }
}

#[cfg(test)]
mod tests;

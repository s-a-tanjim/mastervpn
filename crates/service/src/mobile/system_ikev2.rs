//! The IKEv2 client of the phone's own system (Android's `VpnManager`), as the
//! app tells of it. The system runs the tunnel: it sets the routes and DNS
//! servers, holds the keys, and tries again when a connection is lost.
use super::HostFailure;
use crate::remote_access::Request;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ipnet::IpNet;
use mastervpn_core::{
    connection::{ProfileRef, model::FailureCode},
    remote_access::{
        Ikev2Auth,
        system_ikev2::{self as profile, EspProposal, Identity, IkeProposal, MIN_MTU, Selector},
    },
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Leaves room for ESP in UDP on networks whose own MTU is a little below
/// Ethernet's.
const DEFAULT_MTU: u16 = 1360;

/// Calls may block, and are made one at a time.
pub trait SystemIkev2: Send + Sync {
    /// Gives the system the profile and starts it. The session is on record
    /// before the system has anything, so that [`left_behind`](Self::left_behind)
    /// tells of it whenever the app's process ends. After an error nothing of
    /// it is left with the system, or [`stop`](Self::stop) takes it away.
    fn start(&self, session: &SystemSession, settings: &Ikev2Settings) -> Result<(), HostFailure>;

    /// What the system says of the session now.
    fn state(&self) -> Result<SystemVpn, HostFailure>;

    /// Stops the session, then deletes its profile, in this order: Android
    /// turns its always-on VPN off with a profile deleted while it runs. Also
    /// called when nothing runs.
    fn stop(&self) -> Result<(), HostFailure>;

    /// The session on record that nobody stopped, which an earlier process of
    /// the app started. An error when the record cannot be read: there may be
    /// one.
    fn left_behind(&self) -> Result<Option<SystemSession>, HostFailure>;
}

/// Whose session it is. The app keeps this, so it holds no secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SystemSession {
    pub id: Uuid,
    pub profile_id: String,
    pub profile_revision: u32,
}

impl SystemSession {
    pub(super) fn new(id: Uuid, profile: &ProfileRef) -> Self {
        Self {
            id,
            profile_id: profile.id(),
            profile_revision: profile.revision(),
        }
    }
}

/// All that the system's client is told. It has no `Debug`, as it holds the
/// secret of the sign-in.
#[derive(Serialize)]
#[cfg_attr(test, derive(Deserialize))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ikev2Settings {
    /// The pinned address, so that the system looks nothing up.
    pub(super) server_address: IpAddr,
    /// What the server has to prove that it is.
    pub(super) remote_id: Identity,
    pub(super) local_id: Identity,
    pub(super) auth: Auth,
    /// Not in the JSON, whose text the app cannot wipe.
    #[serde(skip)]
    pub(super) secret: Zeroizing<String>,
    /// The one authority for the server's certificate, in Base64 of DER.
    /// Without one the system's own vouch for it.
    pub(super) ca_certificate: Option<String>,
    pub(super) ike_proposals: Vec<IkeProposal>,
    pub(super) esp_proposals: Vec<EspProposal>,
    pub(super) selectors: Vec<Selector>,
    pub(super) max_mtu: u16,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(Deserialize))]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub(super) enum Auth {
    /// With a password.
    EapMschapv2 { username: String },
    /// With a pre-shared key.
    Psk,
}

/// Why a request asks for more than the system's client can do, for a profile
/// that it can run.
pub(super) fn unsupported(request: &Request) -> Option<&'static str> {
    if profile::selectors(request.routes.destinations()).is_none() {
        return Some("Android takes at most 16 separate networks for IKEv2.");
    }
    None
}

impl Ikev2Settings {
    /// `device` is the device's own address, for a profile that names no
    /// client.
    pub(super) fn new(request: &Request, device: Option<IpAddr>) -> Result<Self, FailureCode> {
        Self::translate(request, device).ok_or(FailureCode::UnsupportedConfiguration)
    }

    fn translate(request: &Request, device: Option<IpAddr>) -> Option<Self> {
        let source = &request.profile;
        let ikev2 = source.ikev2()?;
        let (auth, secret) = match ikev2.auth {
            Ikev2Auth::EapMschapv2 => {
                let username = request.username.to_string();
                (Auth::EapMschapv2 { username }, request.password.clone())
            }
            Ikev2Auth::Psk => (Auth::Psk, ikev2.psk.clone()?),
            Ikev2Auth::Certificate => return None,
        };
        let ca_certificate = match source.ca_certificates() {
            [] => None,
            [authority] => Some(STANDARD.encode(authority)),
            _ => return None,
        };
        let proposals = profile::proposals(source).ok()?;
        let named = profile::local_id(source, &request.username).ok()?;
        Some(Self {
            server_address: *request.server.get()?,
            remote_id: profile::remote_id(source).ok()?,
            local_id: named.or(device.map(Identity::Address))?,
            auth,
            secret,
            ca_certificate,
            ike_proposals: proposals.ike,
            esp_proposals: proposals.esp,
            selectors: profile::selectors(request.routes.destinations())?,
            max_mtu: source.mtu().unwrap_or(DEFAULT_MTU).max(MIN_MTU),
        })
    }

    /// For the app, without the secret.
    pub fn to_json(&self) -> Result<String, HostFailure> {
        serde_json::to_string(self)
            .map_err(|_| HostFailure::System("the IKEv2 settings cannot be written".into()))
    }

    /// The password, or the pre-shared key.
    pub fn secret(&self) -> &str {
        &self.secret
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SystemVpn {
    pub state: SystemVpnState,
    /// Android keeps this session on, by a setting of the user's.
    pub always_on: bool,
    /// The last one of this session.
    pub event: Option<SystemVpnEvent>,
    /// The app's VPN network, as apps would use it.
    pub network: Option<VpnNetwork>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SystemVpnState {
    /// Also when no session of the app's is known to the system.
    Disconnected,
    Connecting,
    Connected,
    /// The system has given up.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum SystemVpnEvent {
    /// The server's or the client's own IKE error (RFC 7296, section 3.10.1).
    Ike { code: i32, recoverable: bool },
    /// `VpnManager.ERROR_CODE_NETWORK_*`.
    Network { code: i32, recoverable: bool },
    /// By the user, another app's VPN or our own stop.
    Deactivated,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VpnNetwork {
    pub addresses: Vec<IpNet>,
    pub routes: Vec<VpnRoute>,
    pub dns_servers: Vec<IpAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VpnRoute {
    pub network: IpNet,
    /// Else nothing gets through to it, inside the VPN or outside.
    pub carried: bool,
}

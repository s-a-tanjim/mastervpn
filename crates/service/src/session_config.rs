//! The validated, pinned input for one WireGuard session, shared by the
//! Windows and macOS controllers. Linux has its own richer configuration.
//!
//! Name rules (domain routing), split DNS and replacement DNS servers are not
//! built for these controllers. [`FEATURES`] is what they report in Status;
//! a request that needs anything else is refused, never ignored.
#![cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]

use ipnet::IpNet;
use mastervpn_core::{
    config::parse_profile,
    connection::model::FailureCode,
    policy::{RoutePlan, RouteSelection},
    wireguard::WireGuardConfig,
};
use mastervpn_ipc::ControllerFeature;
use std::{
    error::Error,
    net::{IpAddr, SocketAddr},
    sync::OnceLock,
};
use zeroize::Zeroizing;

/// The features the Windows and macOS controllers build, reported in Status
/// and enforced by [`refuse_unsupported`].
pub(crate) const FEATURES: &[ControllerFeature] = &[];

/// Refuse a request that needs a feature outside `supported`. The desktop
/// does not send those; this is the backstop.
pub(crate) fn refuse_unsupported(
    supported: &[ControllerFeature],
    domains: Option<&mastervpn_ipc::DomainSelection>,
    dns: Option<&mastervpn_core::model::DnsChoice>,
) -> Result<(), Box<dyn Error>> {
    match mastervpn_ipc::required_features(domains, dns)
        .into_iter()
        .find(|feature| !supported.contains(feature))
    {
        None => Ok(()),
        Some(ControllerFeature::NameRules) => {
            Err("Name rules are not supported by this controller yet.".into())
        }
        Some(ControllerFeature::SplitDns) => {
            Err("Split DNS is not supported by this controller yet.".into())
        }
        Some(ControllerFeature::BlockAppDns) => {
            Err("Blocking app DNS is not supported by this controller yet.".into())
        }
        Some(ControllerFeature::DnsServers) => {
            Err("Replacement DNS servers are not supported by this controller yet.".into())
        }
    }
}

/// Validated, pinned input for one session. Secret-bearing; no Debug.
pub struct Session {
    pub(crate) wireguard: WireGuardConfig,
    pub(crate) routes: RoutePlan,
    pub(crate) dns: Vec<IpAddr>,
    /// Numeric endpoints. Set at parse time, or by the approved lookup in
    /// `Prepare`; never replaced afterwards.
    pub(crate) endpoints: OnceLock<Vec<SocketAddr>>,
    pub(crate) local: Vec<IpNet>,
}

impl Session {
    /// Same validation as the Linux `Configuration::parse_excluding`, minus the
    /// features these controllers do not build.
    pub fn parse_excluding(
        source: Zeroizing<String>,
        allow_bootstrap_dns: bool,
        destinations: Option<Vec<String>>,
        local: &[IpNet],
        domains: Option<mastervpn_ipc::DomainSelection>,
        dns: Option<mastervpn_core::model::DnsChoice>,
    ) -> Result<Self, Box<dyn Error>> {
        refuse_unsupported(FEATURES, domains.as_ref(), dns.as_ref())?;
        let profile = parse_profile(source)?;
        let selection = RouteSelection::from_request(destinations.as_deref(), false)?;
        let (routes, resolvers) = RoutePlan::compile(&profile.wireguard, selection)?
            .excluding(local)?
            .with_profile_resolvers(&profile.wireguard)?;
        let dns = resolvers.servers().to_vec();
        let numeric = profile
            .wireguard
            .peers()
            .iter()
            .map(|peer| peer.endpoint().socket_addr())
            .collect::<Option<Vec<_>>>();
        let endpoints = OnceLock::new();
        match numeric {
            Some(numeric) => {
                let _ = endpoints.set(numeric);
            }
            None if !allow_bootstrap_dns => {
                return Err(
                    "The profile names its server by hostname, and looking it up was not approved."
                        .into(),
                );
            }
            None => {}
        }
        Ok(Self {
            wireguard: profile.wireguard,
            routes,
            dns,
            endpoints,
            local: local.to_vec(),
        })
    }

    pub(crate) fn endpoints(&self) -> Result<&[SocketAddr], FailureCode> {
        self.endpoints
            .get()
            .map(Vec::as_slice)
            .ok_or(FailureCode::EndpointResolutionFailed)
    }

    /// Raw keys. Core exposes the secret only through the upstream device
    /// format, so decode that rather than widening core.
    pub(crate) fn keys(&self) -> Result<Keys, FailureCode> {
        let endpoints = self.endpoints()?;
        let text = self
            .wireguard
            .device_config(endpoints, None)
            .map_err(|_| FailureCode::UnsupportedConfiguration)?;
        let mut private = None;
        let mut preshared = Vec::new();
        for line in text.lines() {
            match line.split_once(" = ") {
                Some(("PrivateKey", value)) => private = Some(key(value)?),
                Some(("PublicKey", _)) => preshared.push(None),
                Some(("PresharedKey", value)) => {
                    *preshared
                        .last_mut()
                        .ok_or(FailureCode::UnsupportedConfiguration)? = Some(key(value)?)
                }
                _ => {}
            }
        }
        Ok(Keys {
            private: private.ok_or(FailureCode::UnsupportedConfiguration)?,
            preshared,
        })
    }
}

/// The session's secrets, one preshared slot per peer in profile order.
pub(crate) struct Keys {
    pub(crate) private: Zeroizing<[u8; 32]>,
    pub(crate) preshared: Vec<Option<Zeroizing<[u8; 32]>>>,
}

pub(crate) fn key(text: &str) -> Result<Zeroizing<[u8; 32]>, FailureCode> {
    use base64::Engine as _;
    let decoded = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .map_err(|_| FailureCode::UnsupportedConfiguration)?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    if decoded.len() != 32 {
        return Err(FailureCode::UnsupportedConfiguration);
    }
    key.copy_from_slice(&decoded);
    Ok(key)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn source(endpoint: &str) -> Zeroizing<String> {
        include_str!("../../../tests/fixtures/wireguard-test.conf")
            .replace("vpn.example.com", endpoint)
            .into()
    }

    #[test]
    fn numeric_endpoints_are_pinned_and_hostnames_need_approval() {
        let numeric =
            Session::parse_excluding(source("192.0.2.2"), false, None, &[], None, None).unwrap();
        assert_eq!(numeric.endpoints().unwrap().len(), 1);
        assert!(
            Session::parse_excluding(source("vpn.example.com"), false, None, &[], None, None)
                .is_err()
        );
        let named =
            Session::parse_excluding(source("vpn.example.com"), true, None, &[], None, None)
                .unwrap();
        assert_eq!(
            named.endpoints(),
            Err(FailureCode::EndpointResolutionFailed)
        );
    }

    /// One request per feature, needing only that feature.
    pub(crate) fn samples() -> Vec<(
        ControllerFeature,
        Option<mastervpn_ipc::DomainSelection>,
        Option<mastervpn_core::model::DnsChoice>,
    )> {
        use mastervpn_core::model::DnsChoice;
        vec![
            (
                ControllerFeature::NameRules,
                Some(mastervpn_ipc::DomainSelection {
                    tunnel: vec!["example.com".into()],
                    ..Default::default()
                }),
                None,
            ),
            (
                ControllerFeature::SplitDns,
                None,
                Some(DnsChoice {
                    split: true,
                    ..Default::default()
                }),
            ),
            (
                ControllerFeature::BlockAppDns,
                None,
                Some(DnsChoice {
                    block_app_dns: true,
                    ..Default::default()
                }),
            ),
            (
                ControllerFeature::DnsServers,
                None,
                Some(DnsChoice {
                    servers: vec!["192.0.2.53".into()],
                    ..Default::default()
                }),
            ),
        ]
    }

    #[test]
    fn a_request_is_refused_exactly_when_it_needs_an_unreported_feature() {
        for (feature, domains, dns) in samples() {
            let refused = Session::parse_excluding(
                source("192.0.2.2"),
                false,
                Some(vec!["10.8.0.0/24".into()]),
                &[],
                domains.clone(),
                dns.clone(),
            )
            .is_err();
            assert_eq!(refused, !FEATURES.contains(&feature), "{feature:?}");
            assert!(
                refuse_unsupported(ControllerFeature::ALL, domains.as_ref(), dns.as_ref()).is_ok()
            );
        }
        // What the desktop sends to a controller without these features:
        // empty rule lists, fixed networks and a neutral DNS choice.
        let fixed = mastervpn_ipc::DomainSelection {
            fixed: vec!["198.51.100.0/24".into()],
            ..Default::default()
        };
        assert!(
            Session::parse_excluding(
                source("192.0.2.2"),
                false,
                None,
                &[],
                Some(fixed),
                Some(Default::default())
            )
            .is_ok()
        );
    }
}

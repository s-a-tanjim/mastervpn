//! The validated, pinned input for one WireGuard session, shared by the
//! Windows, macOS and phone controllers. Linux has its own richer configuration.
//!
//! Windows and macOS build every feature Linux does but two: apps with their
//! own exit, and editing this computer's connections. Replacement DNS servers
//! work only for OpenVPN and remote access.
//! [`FEATURES`] is what each reports in Status; a request that needs anything
//! else is refused, never ignored. WireGuard refuses replacement servers on
//! every platform: its profiles name their own.
#![cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]

use crate::{
    names::state::{DomainState, LookupPolicy},
    other_vpns::OtherVpns,
};
use ipnet::IpNet;
#[cfg(mobile)]
use mastervpn_core::app_rules::PackageRules;
use mastervpn_core::{
    config::parse_profile,
    connection::model::FailureCode,
    domain::{Carriable, DomainRules},
    policy::{RoutePlan, RouteSelection},
    wireguard::WireGuardConfig,
};
use mastervpn_ipc::{ControllerFeature, DomainSelection};
use std::{
    error::Error,
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock},
};
use zeroize::Zeroizing;

/// The features the Windows controller builds.
pub(crate) const WINDOWS_FEATURES: &[ControllerFeature] = &[
    ControllerFeature::NameRules,
    ControllerFeature::SplitDns,
    ControllerFeature::BlockAppDns,
    ControllerFeature::DnsServers,
    ControllerFeature::Lockdown,
    ControllerFeature::DnsRoutes,
    ControllerFeature::OtherVpns,
    ControllerFeature::WebSignIn,
    ControllerFeature::IncomingConnections,
];
/// The features the macOS controller builds: the same.
pub(crate) const MACOS_FEATURES: &[ControllerFeature] = WINDOWS_FEATURES;

/// This desktop's features, reported in Status and enforced by
/// [`refuse_unsupported`]; the phones' are in `mobile`. Hosts without either
/// controller test the Windows list.
pub(crate) const FEATURES: &[ControllerFeature] = if cfg!(target_os = "macos") {
    MACOS_FEATURES
} else {
    WINDOWS_FEATURES
};

/// Refuse a request that needs a feature outside `supported`. The desktop
/// does not send those; this is the backstop.
pub(crate) fn refuse_unsupported(
    supported: &[ControllerFeature],
    domains: Option<&mastervpn_ipc::DomainSelection>,
    dns: Option<&mastervpn_core::model::DnsChoice>,
    other_vpns: &[String],
    web_sign_in: bool,
    allow_incoming: bool,
) -> Result<(), Box<dyn Error>> {
    match mastervpn_ipc::required_features(
        domains,
        dns,
        other_vpns,
        web_sign_in,
        None,
        allow_incoming,
    )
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
        Some(ControllerFeature::OtherVpns) => {
            Err("Keeping other VPNs reachable is not supported by this controller yet.".into())
        }
        Some(ControllerFeature::DnsRoutes) => {
            Err("Wiring names to DNS servers is not supported by this controller yet.".into())
        }
        Some(ControllerFeature::WebSignIn) => {
            Err("Web sign-in is not supported by this controller yet.".into())
        }
        Some(ControllerFeature::IncomingConnections) => {
            Err("Incoming connections cannot be allowed on this platform.".into())
        }
        // Decided before a profile is parsed (`request_app_rules`, and `apps`
        // of the phones' controller).
        Some(ControllerFeature::AppRules) => {
            Err("Apps cannot have their own exit on this platform.".into())
        }
        // Not a connection option: `required_features` never names it.
        Some(ControllerFeature::Lockdown | ControllerFeature::HostNetwork) => {
            Err("This is not a connection option.".into())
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
    /// Name rules and how names are looked up; present only when the
    /// session needs the DNS forwarder.
    pub(crate) domains: Option<Arc<DomainState>>,
    /// Other VPN software to keep reachable.
    pub(crate) other_vpns: Arc<OtherVpns>,
    /// Apps with their own exit, on Android.
    #[cfg(mobile)]
    pub(crate) packages: Option<PackageRules>,
}

impl Session {
    /// Same validation as the Linux `Configuration::parse_excluding`, minus the
    /// features this controller does not build.
    pub fn parse_excluding(
        source: Zeroizing<String>,
        allow_bootstrap_dns: bool,
        destinations: Option<Vec<String>>,
        local: &[IpNet],
        domains: Option<DomainSelection>,
        dns: Option<mastervpn_core::model::DnsChoice>,
    ) -> Result<Self, Box<dyn Error>> {
        Self::parse_supported(
            FEATURES,
            source,
            allow_bootstrap_dns,
            destinations,
            local,
            domains,
            dns,
        )
    }

    /// [`Self::parse_excluding`] for a given feature list: the phones', and so
    /// each platform's is tested on any host.
    pub(crate) fn parse_supported(
        supported: &[ControllerFeature],
        source: Zeroizing<String>,
        allow_bootstrap_dns: bool,
        destinations: Option<Vec<String>>,
        local: &[IpNet],
        domains: Option<DomainSelection>,
        dns: Option<mastervpn_core::model::DnsChoice>,
    ) -> Result<Self, Box<dyn Error>> {
        refuse_unsupported(supported, domains.as_ref(), dns.as_ref(), &[], false, false)?;
        if dns
            .as_ref()
            .is_some_and(|choice| !choice.servers.is_empty())
        {
            // As on Linux: replacement servers are an OpenVPN and remote-access
            // option; WireGuard profiles name their own.
            return Err("WireGuard profiles name their own DNS servers.".into());
        }
        let profile = parse_profile(source)?;
        let selection = RouteSelection::from_request(
            destinations.as_deref(),
            DomainSelection::has_tunnel_names(domains.as_ref()),
        )?;
        let (routes, resolvers) = RoutePlan::compile(&profile.wireguard, selection)?
            .excluding(local)?
            .with_profile_resolvers(&profile.wireguard)?;
        let lookup = dns
            .as_ref()
            .map(LookupPolicy::from_choice)
            .transpose()?
            .unwrap_or_default();
        let dns = resolvers.servers().to_vec();
        // Only patterns need the forwarder; fixed networks alone change nothing.
        let rules = domains
            .filter(|selection| *selection != DomainSelection::default())
            .map(|selection| {
                DomainRules::compile(&selection.tunnel, &selection.direct, &selection.fixed)
                    .map(|rules| rules.with_fixed(local))
            })
            .transpose()?;
        let names = rules.as_ref().is_some_and(|rules| !rules.is_empty());
        let mut routes = routes;
        let domains = if names || lookup.needs_forwarder() {
            if dns.is_empty() {
                return Err("The profile names no DNS servers to look names up through.".into());
            }
            // Peers authorize what the tunnel can carry, separately from routes.
            let authorized = profile
                .wireguard
                .peers()
                .iter()
                .flat_map(|peer| peer.allowed_ips().iter().copied())
                .collect();
            let carriable = Carriable::new(profile.wireguard.addresses(), Some(authorized));
            let rules = rules.unwrap_or_else(|| DomainRules::none(local));
            routes = lookup
                .routes
                .route(routes, rules.fixed(), local, &dns, |address| {
                    carriable.carries(address)
                })?;
            let state = DomainState::with_lookup(rules, routes.clone(), Some(carriable), lookup);
            state.set_profile_names(profile.wireguard.dns_search_domains().to_vec());
            Some(state)
        } else {
            None
        };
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
            domains,
            other_vpns: Arc::default(),
            #[cfg(mobile)]
            packages: None,
        })
    }

    #[cfg(mobile)]
    pub(crate) fn with_packages(mut self, rules: Option<PackageRules>) -> Self {
        self.packages = rules;
        self
    }

    /// Whether the other end of the tunnel may connect to this computer.
    pub(crate) fn with_incoming(mut self, allowed: bool) -> Self {
        self.routes = self.routes.admitting_incoming(allowed);
        self
    }

    /// The other VPNs to keep reachable. Their names need the forwarder.
    pub(crate) fn with_other_vpns(mut self, allowed: Vec<String>) -> Result<Self, Box<dyn Error>> {
        refuse_unsupported(FEATURES, None, None, &allowed, false, false)?;
        self.other_vpns =
            OtherVpns::new(allowed).ok_or("The other VPNs to keep reachable are not valid.")?;
        if self.domains.is_none() && !self.other_vpns.allowed().is_empty() {
            let authorized = self
                .wireguard
                .peers()
                .iter()
                .flat_map(|peer| peer.allowed_ips().iter().copied())
                .collect();
            let state = DomainState::with_lookup(
                DomainRules::none(&self.local),
                self.routes.clone(),
                Some(Carriable::new(self.wireguard.addresses(), Some(authorized))),
                LookupPolicy::default(),
            );
            state.set_profile_names(self.wireguard.dns_search_domains().to_vec());
            self.domains = Some(state);
        }
        if let Some(state) = &self.domains {
            state.set_other_vpns(self.other_vpns.clone());
        }
        Ok(self)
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
            (
                ControllerFeature::DnsRoutes,
                None,
                Some(DnsChoice {
                    fallback: Some("tunnel".into()),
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
            let wireguard_refuses = feature == ControllerFeature::DnsServers;
            assert_eq!(
                refused,
                wireguard_refuses || !FEATURES.contains(&feature),
                "{feature:?}"
            );
            assert!(
                refuse_unsupported(
                    ControllerFeature::ALL,
                    domains.as_ref(),
                    dns.as_ref(),
                    &[],
                    false,
                    false
                )
                .is_ok()
            );
            assert!(
                refuse_unsupported(
                    MACOS_FEATURES,
                    domains.as_ref(),
                    dns.as_ref(),
                    &[],
                    false,
                    false
                )
                .is_ok(),
                "macOS {feature:?}"
            );
        }
        for supported in [WINDOWS_FEATURES, MACOS_FEATURES] {
            assert!(
                refuse_unsupported(supported, None, None, &["wg0".into()], false, false).is_ok()
            );
            let without: Vec<_> = supported
                .iter()
                .copied()
                .filter(|feature| *feature != ControllerFeature::OtherVpns)
                .collect();
            assert!(
                refuse_unsupported(&without, None, None, &["wg0".into()], false, false).is_err()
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

    #[test]
    fn incoming_connections_need_their_feature() {
        for supported in [WINDOWS_FEATURES, MACOS_FEATURES] {
            assert!(refuse_unsupported(supported, None, None, &[], false, true).is_ok());
        }
        assert!(refuse_unsupported(&[], None, None, &[], false, true).is_err());
    }

    #[test]
    fn a_web_sign_in_needs_its_feature() {
        for supported in [WINDOWS_FEATURES, MACOS_FEATURES] {
            assert!(supported.contains(&ControllerFeature::WebSignIn));
            assert!(refuse_unsupported(supported, None, None, &[], true, false).is_ok());
        }
        assert!(refuse_unsupported(&[], None, None, &[], true, false).is_err());
    }

    #[test]
    fn split_dns_and_blocked_app_dns_build_the_forwarders_state() {
        use mastervpn_core::model::DnsChoice;
        let parse = |source: Zeroizing<String>, dns: Option<DnsChoice>| {
            Session::parse_supported(MACOS_FEATURES, source, false, None, &[], None, dns)
        };
        // Nothing to look up differently: no forwarder.
        let plain = parse(source("192.0.2.2"), Some(DnsChoice::default())).unwrap();
        assert!(plain.domains.is_none());

        for (split, block_app_dns) in [(true, false), (false, true), (true, true)] {
            let session = parse(
                source("192.0.2.2"),
                Some(DnsChoice {
                    split,
                    block_app_dns,
                    ..Default::default()
                }),
            )
            .unwrap();
            let state = session.domains.as_ref().unwrap();
            assert_eq!(
                state.lookup(),
                &LookupPolicy {
                    split,
                    block_app_dns,
                    ..Default::default()
                }
            );
            assert!(state.rules().is_empty());
        }

        // Without the profile's DNS servers there is nothing to forward to.
        let without = source("192.0.2.2")
            .lines()
            .filter(|line| !line.starts_with("DNS"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            parse(
                without.into(),
                Some(DnsChoice {
                    split: true,
                    ..Default::default()
                })
            )
            .is_err()
        );

        // Fixed networks alone, as the desktop sends them: no forwarder.
        let fixed = Session::parse_supported(
            ControllerFeature::ALL,
            source("192.0.2.2"),
            false,
            None,
            &[],
            Some(mastervpn_ipc::DomainSelection {
                fixed: vec!["198.51.100.0/24".into()],
                ..Default::default()
            }),
            None,
        )
        .unwrap();
        assert!(fixed.domains.is_none());

        // Name rules build their rules (once a platform reports the feature).
        let named = Session::parse_supported(
            ControllerFeature::ALL,
            source("192.0.2.2"),
            false,
            None,
            &[],
            Some(mastervpn_ipc::DomainSelection {
                tunnel: vec!["example.com".into()],
                ..Default::default()
            }),
            None,
        )
        .unwrap();
        assert!(!named.domains.unwrap().rules().is_empty());
    }

    #[test]
    fn other_vpns_are_checked_and_their_names_need_the_forwarder() {
        let with = |source: Zeroizing<String>, names: &[&str]| {
            let destinations = Some(vec!["10.8.0.0/24".into()]);
            Session::parse_excluding(source, false, destinations, &[], None, None)
                .unwrap()
                .with_other_vpns(names.iter().map(|name| (*name).into()).collect())
        };
        let session = with(source("192.0.2.2"), &["wg0"]).unwrap();
        assert_eq!(session.other_vpns.allowed(), ["wg0"]);
        assert!(session.domains.is_some());
        assert!(with(source("192.0.2.2"), &[]).unwrap().domains.is_none());
        assert!(with(source("192.0.2.2"), &["wg0", "wg0"]).is_err());
    }

    #[test]
    fn added_resolvers_are_routed_or_refused_with_the_plan() {
        use crate::names::state::resolver_choice;
        use mastervpn_core::domain::DomainExit::{Direct, Tunnel};
        let parse = |address: &str, exit| {
            Session::parse_supported(
                MACOS_FEATURES,
                source("192.0.2.2"),
                false,
                Some(vec!["10.8.0.0/24".into()]),
                &[],
                None,
                Some(resolver_choice(address, exit)),
            )
        };
        let host: IpNet = "192.0.2.53/32".parse().unwrap();
        let tunnel = parse("192.0.2.53", Tunnel).unwrap();
        assert!(tunnel.routes.destinations().contains(&host));
        assert!(!tunnel.domains.unwrap().lookup().asks_direct());
        let direct = parse("192.0.2.53", Direct).unwrap();
        assert!(!direct.routes.destinations().contains(&host));
        assert!(direct.domains.unwrap().lookup().asks_direct());
        let own = direct.dns[0].to_string();
        assert!(parse(&own, Direct).is_err());
        assert!(parse("127.0.0.1", Direct).is_err());
        assert!(parse("dns.example", Tunnel).is_err());
    }
}

//! The validated, pinned input for one OpenVPN session on Windows, macOS and phones.
//! Linux has its own richer configuration (`wireguard/openvpn/configuration.rs`);
//! this one is built for every target in tests so Linux CI checks its rules.
//!
//! Name rules (domain routing), split DNS, replacement DNS servers, names-only
//! maps and web sign-in are refused unless the platform reports them
//! (`session_config::FEATURES`), never ignored, exactly as for WireGuard.
//! What the tunnel can carry is known only once the server assigns
//! addresses, so the names state starts without it.
#![cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]

use crate::{
    names::state::{DomainState, LookupPolicy},
    openvpn_server::{Pin, Server, attempt_limit},
    other_vpns::OtherVpns,
    sign_in::SignIn,
};
use ipnet::IpNet;
#[cfg(mobile)]
use mastervpn_core::app_rules::PackageRules;
use mastervpn_core::{
    connection::{RetryPolicy, model::FailureCode},
    domain::DomainRules,
    openvpn::{
        profile::{Consents, OpenVpnProfile},
        remote::TransportTarget,
    },
    policy::{MAX_DESTINATIONS, RoutePlan},
};
use mastervpn_ipc::{DomainSelection, OpenVpnInput};
use std::{
    error::Error,
    sync::{Arc, Mutex},
    time::SystemTime,
};
use tokio::sync::watch;
use zeroize::Zeroizing;

/// Secret-bearing; no Debug.
pub struct OpenVpnSession {
    profile: OpenVpnProfile,
    server: Server,
    pub(crate) routes: RoutePlan,
    pub(crate) local: Vec<IpNet>,
    /// DNS servers that replace the ones the server pushes; empty keeps them.
    pub(crate) dns_servers: Vec<std::net::IpAddr>,
    /// Name rules and how names are looked up; present only when the
    /// session needs the DNS forwarder.
    pub(crate) domains: Option<Arc<DomainState>>,
    /// Other VPN software to keep reachable.
    pub(crate) other_vpns: Arc<OtherVpns>,
    /// The apps set apart, on a phone that can.
    #[cfg(mobile)]
    pub(crate) packages: Option<PackageRules>,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    /// A static-challenge answer is used once; a retry cannot replay it.
    response: Mutex<Option<Zeroizing<String>>>,
    /// Present when the profile allows a web sign-in.
    sign_in: Option<Arc<SignIn>>,
}

/// Replacement DNS servers, checked as on Linux: addresses, deduplicated,
/// at most 16.
fn replacement_dns(values: &[String]) -> Result<Vec<std::net::IpAddr>, Box<dyn Error>> {
    let mut servers = Vec::new();
    for value in values {
        let address: std::net::IpAddr = value
            .trim()
            .parse()
            .map_err(|_| "A replacement DNS server is not an IP address.")?;
        if !servers.contains(&address) {
            servers.push(address);
        }
    }
    if servers.len() > 16 {
        return Err("At most 16 replacement DNS servers are allowed.".into());
    }
    Ok(servers)
}

impl OpenVpnSession {
    /// `local` lists the networks to leave off the tunnel when the input
    /// allows local network access; it is ignored otherwise.
    pub fn parse_excluding(input: OpenVpnInput, local: &[IpNet]) -> Result<Self, Box<dyn Error>> {
        Self::parse_supported(crate::session_config::FEATURES, input, local)
    }

    /// [`Self::parse_excluding`] for a given feature list, so each platform's
    /// is tested on any host.
    pub(crate) fn parse_supported(
        supported: &[mastervpn_ipc::ControllerFeature],
        input: OpenVpnInput,
        local: &[IpNet],
    ) -> Result<Self, Box<dyn Error>> {
        crate::session_config::refuse_unsupported(
            supported,
            input.domains.as_ref(),
            input.dns.as_ref(),
            &input.other_vpns,
            input.web_sign_in.is_some(),
            input.allow_incoming,
        )?;
        let names_only = input.destinations.is_empty();
        if names_only && !DomainSelection::has_tunnel_names(input.domains.as_ref()) {
            return Err("A map that sends only names through the tunnel needs name rules.".into());
        }
        let valid = |value: &str| value.len() <= 4096 && !value.contains('\0');
        if input.destinations.len() > MAX_DESTINATIONS
            || !valid(&input.username)
            || !valid(&input.password)
            || !valid(&input.response)
        {
            return Err("The OpenVPN request is malformed.".into());
        }
        let profile = OpenVpnProfile::parse_with(
            input.source.clone(),
            Consents {
                legacy_crypto: input.allow_legacy_crypto,
                proxy_basic_auth: input.allow_proxy_basic,
                web_sign_in: input.web_sign_in.clone(),
            },
        )?;
        profile.validate_at(SystemTime::now())?;
        if profile.has_static_challenge() == input.response.is_empty() {
            return Err("The profile's static challenge needs exactly one answer.".into());
        }
        if profile.requires_password() != !input.username.is_empty()
            || profile.requires_password() != !input.password.is_empty()
        {
            return Err("The profile's credentials do not match what it requires.".into());
        }
        let server = Server::admit(&profile, &input).ok_or(
            "The server or its proxy does not match the request, or its lookup was not approved.",
        )?;
        let other_vpns = OtherVpns::new(input.other_vpns)
            .ok_or("The other VPNs to keep reachable are not valid.")?;
        let destinations = input
            .destinations
            .iter()
            .map(|value| value.parse())
            .collect::<Result<Vec<IpNet>, _>>()?;
        let local = if input.allow_lan {
            local.to_vec()
        } else {
            Vec::new()
        };
        let routes = if names_only {
            RoutePlan::names_only()
        } else {
            RoutePlan::from_destinations(&destinations)?
        }
        .excluding(&local)?
        .admitting_incoming(input.allow_incoming);
        // Reaching here means the platform builds them.
        let choice = input.dns.unwrap_or_default();
        let dns_servers = replacement_dns(&choice.servers)?;
        let lookup = LookupPolicy::from_choice(&choice)?;
        // Only patterns need the forwarder; fixed networks alone change nothing.
        let rules = input
            .domains
            .filter(|selection| *selection != DomainSelection::default())
            .map(|selection| {
                DomainRules::compile(&selection.tunnel, &selection.direct, &selection.fixed)
                    .map(|rules| rules.with_fixed(&local))
            })
            .transpose()?;
        let names = rules.as_ref().is_some_and(|rules| !rules.is_empty());
        let fixed = rules.as_ref().map_or(&[][..], DomainRules::fixed);
        let routes = lookup
            .routes
            .route(routes, fixed, &local, &dns_servers, |_| true)?;
        // The forwarder also sends another VPN's names to its servers.
        let others = !other_vpns.allowed().is_empty();
        let domains = (names || lookup.needs_forwarder() || others).then(|| {
            let state = DomainState::with_lookup(
                rules.unwrap_or_else(|| DomainRules::none(&local)),
                routes.clone(),
                None,
                lookup,
            );
            state.set_other_vpns(other_vpns.clone());
            state
        });
        let sign_in = profile.advanced().web_sign_in.as_ref();
        let sign_in = sign_in
            .map(|allowed| {
                let renewal = profile.advanced().renegotiate_seconds;
                SignIn::new(&allowed.sites, attempt_limit(&profile), renewal).map(Arc::new)
            })
            .transpose()?;
        Ok(Self {
            sign_in,
            profile,
            server,
            routes,
            local,
            dns_servers,
            domains,
            other_vpns,
            #[cfg(mobile)]
            packages: None,
            username: input.username,
            password: input.password,
            response: Mutex::new((!input.response.is_empty()).then_some(input.response)),
        })
    }

    #[cfg(mobile)]
    pub(crate) fn with_packages(self, packages: Option<PackageRules>) -> Self {
        Self { packages, ..self }
    }

    pub(crate) fn sign_in(&self) -> Option<&Arc<SignIn>> {
        self.sign_in.as_ref()
    }
    pub fn profile(&self) -> &OpenVpnProfile {
        &self.profile
    }
    /// What the engine connects to; `None` before `prepare_target`.
    pub fn pin(&self) -> Option<Pin<'_>> {
        self.server.pin(&self.profile)
    }
    pub fn target(&self) -> Option<TransportTarget> {
        self.server.target()
    }
    /// The pinned target, looking a hostname up only when `clean` (no guard
    /// or tunnel exists) and only once for the session.
    pub async fn prepare_target(
        &self,
        clean: bool,
        cancel: &watch::Receiver<bool>,
    ) -> Result<TransportTarget, FailureCode> {
        if let Some(target) = self.server.target() {
            return Ok(target);
        }
        if !clean {
            return Err(FailureCode::CleanupIncomplete);
        }
        let (contact, name) = (self.server.contact(), self.server.lookup_name());
        let target = crate::bootstrap::resolve_remote(contact, name, cancel).await?;
        Ok(self.server.set_target(target))
    }
    pub fn username(&self) -> &str {
        &self.username
    }
    pub fn password(&self) -> &str {
        &self.password
    }
    /// A static challenge's answer cannot be replayed, so such a session gets
    /// one attempt.
    pub fn retry_policy(&self) -> RetryPolicy {
        if self.profile.has_static_challenge() {
            RetryPolicy::SingleAttempt
        } else {
            RetryPolicy::Automatic
        }
    }
    /// Hands the one-use answer to the engine; empty without a challenge.
    pub fn take_response(&self) -> Result<Zeroizing<String>, FailureCode> {
        if !self.profile.has_static_challenge() {
            return Ok(Zeroizing::new(String::new()));
        }
        self.response
            .lock()
            .map_err(|_| FailureCode::EngineFailed)?
            .take()
            .ok_or(FailureCode::AuthenticationRejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(source: &str) -> OpenVpnInput {
        OpenVpnInput {
            source: source.to_owned().into(),
            remote: Some(0),
            allow_bootstrap_dns: false,
            allow_legacy_crypto: false,
            allow_lan: false,
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
            destinations: vec!["0.0.0.0/0".into(), "::/0".into()],
            domains: None,
            dns: None,
            username: "synthetic-user".to_owned().into(),
            password: "synthetic-password".to_owned().into(),
            response: Zeroizing::new(String::new()),
            allow_proxy_basic: false,
            web_sign_in: None,
            proxy_username: Default::default(),
            proxy_password: Default::default(),
        }
    }

    fn fixture() -> &'static str {
        include_str!("../../../experiments/openvpn/fixture.ovpn")
    }

    #[test]
    fn numeric_full_tunnel_is_pinned_and_retried() {
        let session = OpenVpnSession::parse_excluding(input(fixture()), &[]).unwrap();
        assert!(session.routes.is_full_tunnel());
        assert!(session.target().is_some());
        assert!(matches!(session.pin(), Some(Pin::Numeric(_))));
        assert_eq!(session.retry_policy(), RetryPolicy::Automatic);
        assert!(session.take_response().unwrap().is_empty());
    }

    #[test]
    fn a_request_is_refused_exactly_when_it_needs_an_unreported_feature() {
        use crate::session_config::{FEATURES, tests::samples};
        for (feature, domains, dns) in samples() {
            let mut request = input(fixture());
            request.domains = domains;
            request.dns = dns;
            let refused = OpenVpnSession::parse_excluding(request, &[]).is_err();
            assert_eq!(refused, !FEATURES.contains(&feature), "{feature:?}");
        }
        let mut other = input(fixture());
        other.other_vpns = vec!["wg0".into()];
        let session = OpenVpnSession::parse_excluding(other, &[]).unwrap();
        assert_eq!(session.other_vpns.allowed(), ["wg0"]);
        // Their names need the forwarder.
        assert!(session.domains.is_some());
        let mut twice = input(fixture());
        twice.other_vpns = vec!["wg0".into(), "wg0".into()];
        assert!(OpenVpnSession::parse_excluding(twice, &[]).is_err());
        let mut neutral = input(fixture());
        neutral.dns = Some(Default::default());
        assert!(OpenVpnSession::parse_excluding(neutral, &[]).is_ok());
        // Checked as on Linux where the platform builds them.
        let servers = replacement_dns(&[
            " 192.0.2.53".into(),
            "192.0.2.53".into(),
            "2001:db8::53".into(),
        ]);
        assert_eq!(servers.unwrap().len(), 2);
        assert!(replacement_dns(&["dns.example".into()]).is_err());
        let many: Vec<String> = (1..=17).map(|n| format!("192.0.2.{n}")).collect();
        assert!(replacement_dns(&many).is_err());
        assert!(
            crate::session_config::refuse_unsupported(
                crate::session_config::MACOS_FEATURES,
                None,
                Some(&mastervpn_core::model::DnsChoice {
                    servers: vec!["192.0.2.53".into()],
                    ..Default::default()
                }),
                &[],
                false,
                false,
            )
            .is_ok()
        );
        let mut names_only = input(fixture());
        names_only.destinations.clear();
        assert!(OpenVpnSession::parse_excluding(names_only, &[]).is_err());
    }

    #[test]
    fn a_web_sign_in_is_carried_where_it_is_built() {
        use crate::session_config::FEATURES;
        use mastervpn_core::{
            model::OpenVpnWebSignIn,
            openvpn::web_sign_in::{MAX_WINDOW, SignInPage},
        };
        let parse = |supported, sites: Option<&[&str]>, directives: &str| {
            let mut request = input(&format!("{directives}{}", fixture()));
            request.web_sign_in = sites.map(|sites| OpenVpnWebSignIn {
                sites: sites.iter().map(ToString::to_string).collect(),
            });
            OpenVpnSession::parse_supported(supported, request, &[])
        };
        assert!(parse(&[], Some(&[]), "").is_err());
        assert!(parse(FEATURES, None, "").unwrap().sign_in().is_none());
        assert!(parse(FEATURES, Some(&["192.0.2.1"]), "").is_err());
        // The profile's sites, and no longer than half the key renewal.
        for (directives, limit) in [("", MAX_WINDOW.as_secs()), ("reneg-sec 300\n", 150)] {
            let session = parse(FEATURES, Some(&["*.idp.example"]), directives).unwrap();
            let sign_in = session.sign_in().unwrap();
            let page = SignInPage::from_url("https://login.idp.example/").unwrap();
            sign_in.begin(page, Some(MAX_WINDOW * 2)).unwrap();
            let status = sign_in.status().unwrap();
            assert_eq!((status.site_count, status.needs_approval), (1, false));
            let left = u64::from(status.remaining_seconds);
            assert!((limit - 5..=limit).contains(&left), "{left}");
        }
    }

    #[test]
    fn hostnames_need_approval_and_credentials_must_match() {
        let hostname = fixture().replace("remote 198.51.100.1", "remote vpn.example.com");
        assert!(OpenVpnSession::parse_excluding(input(&hostname), &[]).is_err());
        let mut approved = input(&hostname);
        approved.allow_bootstrap_dns = true;
        let session = OpenVpnSession::parse_excluding(approved, &[]).unwrap();
        assert!(session.target().is_none() && session.pin().is_none());
        let mut anonymous = input(fixture());
        anonymous.password = Zeroizing::new(String::new());
        assert!(OpenVpnSession::parse_excluding(anonymous, &[]).is_err());
    }

    #[test]
    fn a_static_challenge_answer_is_used_once() {
        let challenge = format!("static-challenge \"Code\" 1\n{}", fixture());
        assert!(OpenVpnSession::parse_excluding(input(&challenge), &[]).is_err());
        let mut answered = input(&challenge);
        answered.response = "123456".to_owned().into();
        let session = OpenVpnSession::parse_excluding(answered, &[]).unwrap();
        assert_eq!(session.retry_policy(), RetryPolicy::SingleAttempt);
        assert_eq!(session.take_response().unwrap().as_str(), "123456");
        assert!(session.take_response().is_err());
    }

    #[test]
    fn local_networks_stay_off_the_tunnel_only_when_allowed() {
        let lan: IpNet = "192.0.2.0/24".parse().unwrap();
        let session = OpenVpnSession::parse_excluding(input(fixture()), &[lan]).unwrap();
        assert!(session.local.is_empty());
        let mut allowed = input(fixture());
        allowed.allow_lan = true;
        let session = OpenVpnSession::parse_excluding(allowed, &[lan]).unwrap();
        assert_eq!(session.local, vec![lan]);
    }

    #[test]
    fn name_rules_and_split_dns_build_the_forwarders_state() {
        use mastervpn_core::model::DnsChoice;
        use mastervpn_ipc::ControllerFeature;
        let parse = |request| OpenVpnSession::parse_supported(ControllerFeature::ALL, request, &[]);
        assert!(parse(input(fixture())).unwrap().domains.is_none());

        let mut split = input(fixture());
        split.dns = Some(DnsChoice {
            split: true,
            ..Default::default()
        });
        let state = parse(split).unwrap().domains.unwrap();
        assert!(state.lookup().split && state.rules().is_empty());

        // Only names use the tunnel: allowed with tunnel names, not without.
        let mut names_only = input(fixture());
        names_only.destinations.clear();
        names_only.domains = Some(DomainSelection {
            tunnel: vec!["example.com".into()],
            ..Default::default()
        });
        let session = parse(names_only).unwrap();
        assert!(session.routes.destinations().is_empty());
        assert!(!session.domains.unwrap().rules().is_empty());
        let mut direct_only = input(fixture());
        direct_only.destinations.clear();
        direct_only.domains = Some(DomainSelection {
            direct: vec!["example.com".into()],
            ..Default::default()
        });
        assert!(parse(direct_only).is_err());

        // Fixed networks alone build no state.
        let mut fixed = input(fixture());
        fixed.domains = Some(DomainSelection {
            fixed: vec!["198.51.100.0/24".into()],
            ..Default::default()
        });
        assert!(parse(fixed).unwrap().domains.is_none());
    }

    #[test]
    fn added_resolvers_are_routed_or_refused_with_the_plan() {
        use crate::names::state::resolver_choice;
        use mastervpn_core::domain::DomainExit::{Direct, Tunnel};
        let parse = |address: &str, exit, servers: &[&str]| {
            let mut request = input(fixture());
            let mut choice = resolver_choice(address, exit);
            choice.servers = servers.iter().map(|value| value.to_string()).collect();
            request.destinations = vec!["10.8.0.0/24".into()];
            request.dns = Some(choice);
            OpenVpnSession::parse_supported(mastervpn_ipc::ControllerFeature::ALL, request, &[])
        };
        let host: IpNet = "192.0.2.53/32".parse().unwrap();
        let tunnel = parse("192.0.2.53", Tunnel, &[]).unwrap();
        assert!(tunnel.routes.destinations().contains(&host));
        let direct = parse("192.0.2.53", Direct, &[]).unwrap();
        assert!(!direct.routes.destinations().contains(&host));
        assert!(direct.domains.unwrap().lookup().asks_direct());
        // Already the VPN's replacement server.
        assert!(parse("192.0.2.53", Direct, &["192.0.2.53"]).is_err());
    }
}

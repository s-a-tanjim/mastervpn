use super::super::domains::{DomainState, LookupPolicy};
use super::{EngineError, RoutePlan, TransportTarget};
#[cfg(any(feature = "openvpn-native", test))]
use crate::openvpn_server::Pin;
use crate::openvpn_server::{Server, attempt_limit};
use crate::other_vpns::OtherVpns;
use crate::sign_in::SignIn;
use mastervpn_core::connection::RetryPolicy;
use mastervpn_core::domain::DomainRules;
use mastervpn_core::{
    openvpn::profile::{Consents, OpenVpnProfile},
    policy::MAX_DESTINATIONS,
};
use mastervpn_ipc::{DomainSelection, OpenVpnInput};
use std::{
    sync::{Arc, Mutex},
    time::SystemTime,
};
use tokio::sync::watch;
use zeroize::Zeroizing;

/// Independently validated service input with a one-use challenge response. Native parsing and pinning
/// must still run for every fresh handle. Secrets have no Debug/Serialize surface.
pub struct Configuration {
    profile: OpenVpnProfile,
    server: Server,
    pub(super) routes: RoutePlan,
    pub(super) domains: Option<Arc<DomainState>>,
    /// Other VPN software to keep reachable.
    pub(super) other_vpns: Arc<OtherVpns>,
    /// The user's apps set apart; set by the controller, which knows the user.
    pub(crate) app_rules: Option<mastervpn_core::app_rules::AppRules>,
    /// DNS servers that replace the ones the server assigns; empty keeps them.
    pub(super) dns_servers: Vec<std::net::IpAddr>,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    response: Mutex<Option<Zeroizing<String>>>,
    /// Present when the profile lets the server ask for a web sign-in.
    sign_in: Option<Arc<SignIn>>,
}

impl Configuration {
    pub fn parse(input: OpenVpnInput) -> Result<Self, EngineError> {
        Self::parse_excluding(input, &[])
    }

    /// `local` lists the networks to leave off the tunnel when the input
    /// allows local network access; it is ignored otherwise.
    pub fn parse_excluding(
        input: OpenVpnInput,
        local: &[ipnet::IpNet],
    ) -> Result<Self, EngineError> {
        let valid_credential = |value: &str| value.len() <= 4096 && !value.contains('\0');
        let names_only = input.destinations.is_empty();
        if (names_only && !DomainSelection::has_tunnel_names(input.domains.as_ref()))
            || input.destinations.len() > MAX_DESTINATIONS
            || !valid_credential(&input.username)
            || !valid_credential(&input.password)
            || !valid_credential(&input.response)
        {
            return Err(EngineError::InvalidConfiguration);
        }
        let consents = Consents {
            legacy_crypto: input.allow_legacy_crypto,
            proxy_basic_auth: input.allow_proxy_basic,
            web_sign_in: input.web_sign_in.clone(),
        };
        let profile = OpenVpnProfile::parse_with(input.source.clone(), consents)
            .map_err(|_| EngineError::InvalidConfiguration)?;
        profile
            .validate_at(SystemTime::now())
            .map_err(|_| EngineError::InvalidConfiguration)?;
        if profile.has_static_challenge() != !input.response.is_empty()
            || (profile.requires_password()
                && (input.username.is_empty() || input.password.is_empty()))
            || (!profile.requires_password()
                && (!input.username.is_empty() || !input.password.is_empty()))
        {
            return Err(EngineError::InvalidConfiguration);
        }
        let server = Server::admit(&profile, &input).ok_or(EngineError::InvalidConfiguration)?;
        let destinations = input
            .destinations
            .iter()
            .map(|value| value.parse())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| EngineError::InvalidConfiguration)?;
        let local = if input.allow_lan { local } else { &[] };
        let routes = if names_only {
            Ok(RoutePlan::names_only())
        } else {
            RoutePlan::from_destinations(&destinations)
        }
        .and_then(|routes| routes.excluding(local))
        .map_err(|_| EngineError::InvalidConfiguration)?
        .admitting_incoming(input.allow_incoming);
        let choice = input.dns.unwrap_or_default();
        // Replacement servers, used instead of the ones the server assigns.
        let mut dns_servers = Vec::new();
        for value in &choice.servers {
            let address: std::net::IpAddr = value
                .trim()
                .parse()
                .map_err(|_| EngineError::InvalidConfiguration)?;
            if !dns_servers.contains(&address) {
                dns_servers.push(address);
            }
        }
        if dns_servers.len() > 16 {
            return Err(EngineError::InvalidConfiguration);
        }
        let other_vpns =
            OtherVpns::new(input.other_vpns).ok_or(EngineError::InvalidConfiguration)?;
        let lookup =
            LookupPolicy::from_choice(&choice).map_err(|_| EngineError::InvalidConfiguration)?;
        // What the tunnel can carry is known once the server assigns
        // addresses. Split DNS runs the forwarder even without domain rules,
        // and so do other VPNs, whose names go to their own servers.
        let rules = match input.domains {
            Some(selection) => Some(
                DomainRules::compile(&selection.tunnel, &selection.direct, &selection.fixed)
                    .map_err(|_| EngineError::InvalidConfiguration)?
                    .with_fixed(local),
            ),
            None if lookup.needs_forwarder() || !other_vpns.allowed().is_empty() => {
                Some(DomainRules::none(local))
            }
            None => None,
        };
        let fixed = rules.as_ref().map_or(&[][..], DomainRules::fixed);
        let routes = lookup
            .routes
            .route(routes, fixed, local, &dns_servers, |_| true)
            .map_err(|_| EngineError::InvalidConfiguration)?;
        let domains = rules.map(|rules| {
            let state = DomainState::with_lookup(rules, routes.clone(), None, lookup);
            state.set_other_vpns(other_vpns.clone());
            state
        });
        let sign_in = profile.advanced().web_sign_in.as_ref();
        let sign_in = sign_in
            .map(|allowed| {
                let renewal = profile.advanced().renegotiate_seconds;
                SignIn::new(&allowed.sites, attempt_limit(&profile), renewal).map(Arc::new)
            })
            .transpose()
            .map_err(|_| EngineError::InvalidConfiguration)?;
        Ok(Self {
            sign_in,
            profile,
            server,
            routes,
            domains,
            other_vpns,
            app_rules: None,
            dns_servers,
            username: input.username,
            password: input.password,
            response: Mutex::new((!input.response.is_empty()).then_some(input.response)),
        })
    }
    /// The transport-phase guard; domain-rule sets exist from the start so
    /// negotiation never changes the guard's shape.
    pub(super) fn guard_policy(
        &self,
        target: &TransportTarget,
    ) -> Result<super::GuardPolicy, EngineError> {
        let policy = super::GuardPolicy::openvpn(&self.routes, target)?;
        match &self.domains {
            Some(state) => policy
                .with_domains(
                    state.rules().clone(),
                    super::super::domains::forwarder_address(),
                )?
                .with_split_dns(state.lookup().asks_direct()),
            None => Ok(policy),
        }
    }
    pub(super) fn session_routing(&self) -> mastervpn_core::connection::model::SessionRouting {
        mastervpn_core::connection::model::SessionRouting {
            other_vpns: self.other_vpns.summary(),
            ..DomainState::session_routing(&self.routes, self.domains.as_deref(), &self.dns_servers)
        }
    }
    pub(crate) fn sign_in(&self) -> Option<&Arc<SignIn>> {
        self.sign_in.as_ref()
    }
    pub fn profile(&self) -> &OpenVpnProfile {
        &self.profile
    }
    pub fn target(&self) -> Result<TransportTarget, EngineError> {
        self.server.target().ok_or(EngineError::EndpointResolution)
    }
    #[cfg(any(feature = "openvpn-native", test))]
    pub(crate) fn pin(&self) -> Result<Pin<'_>, EngineError> {
        self.server
            .pin(&self.profile)
            .ok_or(EngineError::EndpointResolution)
    }
    pub(super) async fn prepare_target(
        &self,
        clean: bool,
        cancelled: &watch::Receiver<bool>,
    ) -> Result<TransportTarget, EngineError> {
        self.prepare_target_using(clean, cancelled, async {
            let resolver = super::super::bootstrap::SystemLookup::connect()
                .await
                .map_err(|_| EngineError::EndpointResolution)?;
            super::super::bootstrap::resolve_remote(
                self.server.contact(),
                self.server.lookup_name(),
                &resolver,
                cancelled,
            )
            .await
            .map_err(|error| {
                if error == EngineError::Cancelled {
                    error
                } else {
                    EngineError::EndpointResolution
                }
            })
        })
        .await
    }
    async fn prepare_target_using(
        &self,
        clean: bool,
        cancelled: &watch::Receiver<bool>,
        resolution: impl std::future::Future<Output = Result<TransportTarget, EngineError>>,
    ) -> Result<TransportTarget, EngineError> {
        if *cancelled.borrow() {
            return Err(EngineError::Cancelled);
        }
        if let Some(target) = self.server.target() {
            return Ok(target);
        }
        if !clean {
            return Err(EngineError::ProtectionRetained);
        }
        let target = resolution.await?;
        if *cancelled.borrow() {
            return Err(EngineError::Cancelled);
        }
        Ok(self.server.set_target(target))
    }
    pub fn username(&self) -> &str {
        &self.username
    }
    pub fn password(&self) -> &str {
        &self.password
    }
    pub fn retry_policy(&self) -> RetryPolicy {
        if self.profile.has_static_challenge() {
            RetryPolicy::SingleAttempt
        } else {
            RetryPolicy::Automatic
        }
    }
    /// Transfer once into the native factory. Failure after transfer also consumes
    /// the response; a caller must not reconstruct it from retained configuration.
    pub fn take_response(&self) -> Result<Zeroizing<String>, EngineError> {
        if !self.profile.has_static_challenge() {
            return Ok(Zeroizing::new(String::new()));
        }
        self.response
            .lock()
            .map_err(|_| EngineError::InvalidConfiguration)?
            .take()
            .ok_or(EngineError::InvalidConfiguration)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn input() -> OpenVpnInput {
        OpenVpnInput {
            dns: None,
            domains: None,
            source: format!(
                "{}remote vpn.example.com 443 tcp6-client\n",
                include_str!("../../../../../experiments/openvpn/fixture.ovpn")
            )
            .into(),
            remote: Some(1),
            allow_bootstrap_dns: true,
            allow_legacy_crypto: false,
            destinations: vec!["0.0.0.0/0".into(), "::/0".into()],
            allow_lan: false,
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
            username: "synthetic-user".to_owned().into(),
            password: "synthetic-password".to_owned().into(),
            response: Default::default(),
            allow_proxy_basic: false,
            web_sign_in: None,
            proxy_username: Default::default(),
            proxy_password: Default::default(),
        }
    }
    fn answer(config: &Configuration) -> TransportTarget {
        config.profile.remotes()[1]
            .resolved_target("2001:db8::42".parse().unwrap())
            .unwrap()
    }
    #[test]
    fn legacy_data_channel_requires_the_inputs_consent() {
        let mut legacy = input();
        legacy.source = format!("cipher AES-128-CBC\nauth SHA1\n{}", legacy.source.as_str()).into();
        assert!(Configuration::parse(legacy).is_err());
        let mut legacy = input();
        legacy.source = format!("cipher AES-128-CBC\nauth SHA1\n{}", legacy.source.as_str()).into();
        legacy.allow_legacy_crypto = true;
        let config = Configuration::parse(legacy).unwrap();
        assert_eq!(
            config.profile().legacy_algorithms(),
            ["AES-128-CBC", "SHA1"]
        );
    }
    #[tokio::test]
    async fn missing_approval_retained_policy_and_cancellation_refuse_lookup() {
        let mut denied = input();
        denied.allow_bootstrap_dns = false;
        assert!(Configuration::parse(denied).is_err());
        let config = Configuration::parse(input()).unwrap();
        assert!(config.target().is_err());
        let (sender, cancel) = watch::channel(false);
        assert_eq!(
            config
                .prepare_target_using(false, &cancel, async {
                    panic!("retained guard must not resolve")
                })
                .await
                .err(),
            Some(EngineError::ProtectionRetained)
        );
        sender.send_replace(true);
        assert_eq!(
            config
                .prepare_target_using(true, &cancel, async {
                    panic!("cancelled attempt must not resolve")
                })
                .await
                .err(),
            Some(EngineError::Cancelled)
        );
        assert!(config.target().is_err());
    }
    #[tokio::test]
    async fn pins_one_answer_across_retries_and_restarts_resolution_only_for_a_new_configuration() {
        let (_sender, cancel) = watch::channel(false);
        for _ in 0..2 {
            let config = Configuration::parse(input()).unwrap();
            assert!(config.target().is_err());
            let target = config
                .prepare_target_using(true, &cancel, async { Ok(answer(&config)) })
                .await
                .unwrap();
            assert_eq!(target.address().to_string(), "[2001:db8::42]:443");
            assert!(matches!(config.pin(), Ok(Pin::Resolved(1, _))));
            assert_eq!(
                config.profile.remotes()[1].endpoint().host(),
                "vpn.example.com"
            );
            for clean in [false, true] {
                assert!(
                    config
                        .prepare_target_using(clean, &cancel, async {
                            panic!("cached session must not resolve again")
                        })
                        .await
                        .unwrap()
                        == target
                );
            }
        }
        let mut numeric = input();
        numeric.remote = Some(0);
        numeric.allow_bootstrap_dns = false;
        let numeric = Configuration::parse(numeric).unwrap();
        assert!(
            numeric
                .prepare_target_using(false, &cancel, async {
                    panic!("numeric remote must not resolve")
                })
                .await
                .is_ok()
        );
    }
    #[tokio::test]
    async fn lookup_failure_or_late_cancellation_cannot_pin_or_consume_a_static_response() {
        for late_cancel in [false, true] {
            let mut input = input();
            input.source.push_str("static-challenge 'Code' 0\n");
            input.response = "synthetic-code".to_owned().into();
            let config = Configuration::parse(input).unwrap();
            let (sender, cancel) = watch::channel(false);
            let result = config
                .prepare_target_using(true, &cancel, async {
                    if late_cancel {
                        sender.send_replace(true);
                        Ok(answer(&config))
                    } else {
                        Err(EngineError::EndpointResolution)
                    }
                })
                .await;
            assert_eq!(
                result.err(),
                Some(if late_cancel {
                    EngineError::Cancelled
                } else {
                    EngineError::EndpointResolution
                })
            );
            assert!(config.target().is_err());
            assert_eq!(&*config.take_response().unwrap(), "synthetic-code");
        }
    }

    #[test]
    fn the_dns_choice_shapes_lookups_and_replacement_servers() {
        let target = |config: &Configuration| answer(config);
        // Every lookup through the tunnel needs no forwarder.
        let plain = Configuration::parse(input()).unwrap();
        assert!(plain.domains.is_none() && plain.dns_servers.is_empty());
        let split = || {
            let mut split = input();
            split.dns = Some(mastervpn_core::model::DnsChoice {
                split: true,
                block_app_dns: true,
                servers: vec![
                    " 192.0.2.53".into(),
                    "2001:db8::53".into(),
                    "192.0.2.53".into(),
                ],
                ..Default::default()
            });
            split
        };
        let config = Configuration::parse(split()).unwrap();
        let state = config.domains.as_ref().unwrap();
        assert!(state.rules().is_empty() && state.lookup().split && state.lookup().block_app_dns);
        assert_eq!(
            config.dns_servers,
            [
                "192.0.2.53".parse::<std::net::IpAddr>().unwrap(),
                "2001:db8::53".parse().unwrap()
            ]
        );
        let guard = config.guard_policy(&target(&config)).unwrap();
        assert!(guard.domains().unwrap().split());
        // Status names the replacement servers before the tunnel is up.
        let routing = crate::wireguard::domains::DomainState::session_routing(
            &config.routes,
            None,
            &config.dns_servers,
        );
        assert_eq!(routing.dns.unwrap().tunnel.len(), 2);
        for servers in [
            vec!["dns.example".to_owned()],
            (1..=17).map(|n| format!("192.0.2.{n}")).collect(),
        ] {
            let mut bad = split();
            bad.dns.as_mut().unwrap().servers = servers;
            assert!(Configuration::parse(bad).is_err());
        }
    }

    #[test]
    fn added_resolvers_are_routed_or_reach_the_guards_pass() {
        use crate::names::state::resolver_choice;
        use mastervpn_core::domain::DomainExit::{Direct, Tunnel};
        let parse = |exit| {
            let mut value = input();
            value.destinations = vec!["10.8.0.0/24".into()];
            value.dns = Some(resolver_choice("192.0.2.53", exit));
            Configuration::parse(value).unwrap()
        };
        let host: ipnet::IpNet = "192.0.2.53/32".parse().unwrap();
        for (exit, routed) in [(Tunnel, true), (Direct, false)] {
            let config = parse(exit);
            assert_eq!(config.routes.destinations().contains(&host), routed);
            let guard = config.guard_policy(&answer(&config)).unwrap();
            assert_eq!(guard.domains().unwrap().split(), !routed);
        }
    }
}

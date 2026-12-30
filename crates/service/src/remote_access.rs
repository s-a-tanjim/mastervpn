//! Remote-access connect requests, checked the same way on every
//! platform before a platform engine sees them.
use crate::{names::state::LookupPolicy, other_vpns::OtherVpns, sign_in::SignIn};
use mastervpn_core::{
    connection::RetryPolicy,
    domain::DomainRules,
    policy::{MAX_DESTINATIONS, RoutePlan},
    remote_access::{
        Platform, RemoteAccessProfile, RemoteProtocol, credential_ok,
        openconnect::{OpenConnectSignIn, username_ok},
    },
};
use mastervpn_ipc::{DomainSelection, RemoteAccessInput};
use std::{
    net::IpAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};
use zeroize::Zeroizing;

/// How long the user has to sign in on a server's page: these servers do not
/// say.
const SIGN_IN: Duration = Duration::from_secs(300);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RequestError {
    #[error("The profile is not a valid remote-access profile.")]
    Profile,
    #[error("{0}")]
    Unsupported(&'static str),
    #[error(
        "The username, password or code is missing, not needed or has characters that cannot be passed on."
    )]
    Credentials,
    #[error("The server is a name and no lookup was allowed.")]
    BootstrapDns,
    #[error("The destinations, names, DNS choice or other VPNs are not valid.")]
    Routing,
}

/// A validated request. Secrets have no Debug or Serialize surface.
pub struct Request {
    /// Read once, with the user's consent to legacy algorithms. Engines share
    /// it, since reading it again would need that consent again.
    pub profile: Arc<RemoteAccessProfile>,
    /// The whole selection; families the tunnel cannot carry are blocked by the engine.
    pub routes: RoutePlan,
    /// DNS servers that replace the ones the server assigns; empty keeps them.
    pub dns_servers: Vec<IpAddr>,
    /// How names are looked up. A phone's `names` has it.
    #[cfg(desktop)]
    pub(crate) lookup: LookupPolicy,
    /// Compiled name rules, with this computer's networks wired direct when allowed.
    pub domains: Option<DomainRules>,
    pub local: Vec<ipnet::IpNet>,
    /// Other VPN software to keep reachable, which a phone refuses.
    #[cfg(desktop)]
    pub(crate) other_vpns: Arc<OtherVpns>,
    /// The user's apps set apart; set by the Linux controller, which knows
    /// the user.
    #[cfg(target_os = "linux")]
    pub(crate) app_rules: Option<mastervpn_core::app_rules::AppRules>,
    /// Name rules and how names are looked up, on a phone; present only when the
    /// session needs the DNS forwarder.
    #[cfg(mobile)]
    pub(crate) names: Option<Arc<crate::names::state::DomainState>>,
    /// Apps with their own exit, on Android; set by the phones' controller.
    #[cfg(mobile)]
    pub(crate) packages: Option<mastervpn_core::app_rules::PackageRules>,
    pub allow_bootstrap_dns: bool,
    /// The server's address: the profile's, or the one lookup's answer,
    /// kept for every retry of this connection.
    pub server: std::sync::OnceLock<IpAddr>,
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
    /// A one-time code, for one attempt.
    pub code: Zeroizing<String>,
    /// Where a browser sign-in is kept while the server waits for it.
    pub(crate) sign_in: Option<Arc<SignIn>>,
}

impl Request {
    /// `local` lists the networks to leave off the tunnel when the input
    /// allows local network access; it is ignored otherwise.
    pub fn parse(
        input: RemoteAccessInput,
        local: &[ipnet::IpNet],
        platform: Platform,
    ) -> Result<Self, RequestError> {
        let profile = RemoteAccessProfile::parse_with(input.source, input.allow_legacy_crypto)
            .map_err(|_| RequestError::Profile)?;
        profile
            .validate_at(SystemTime::now())
            .map_err(|_| RequestError::Profile)?;
        if let Some(reason) = profile.unsupported_on(platform) {
            return Err(RequestError::Unsupported(reason));
        }
        let other_vpns = OtherVpns::new(input.other_vpns).ok_or(RequestError::Routing)?;
        if profile.requires_password() {
            if !credential_ok(&input.username) || !credential_ok(&input.password) {
                return Err(RequestError::Credentials);
            }
        } else if !input.username.is_empty() || !input.password.is_empty() {
            return Err(RequestError::Credentials);
        }
        if profile.requires_code() {
            if !credential_ok(&input.code) {
                return Err(RequestError::Credentials);
            }
        } else if !input.code.is_empty() {
            return Err(RequestError::Credentials);
        }
        if profile.protocol().is_openconnect()
            && !(input.username.is_empty() || username_ok(&input.username))
        {
            return Err(RequestError::Credentials);
        }
        let sign_in = profile
            .openconnect()
            .filter(|section| section.sign_in == OpenConnectSignIn::Browser)
            .map(|section| SignIn::new(&section.sign_in_sites, SIGN_IN, None).map(Arc::new))
            .transpose()
            .map_err(|_| RequestError::Profile)?;
        if profile.server().address().is_none() && !input.allow_bootstrap_dns {
            return Err(RequestError::BootstrapDns);
        }
        let names_only = input.destinations.is_empty();
        if (names_only && !DomainSelection::has_tunnel_names(input.domains.as_ref()))
            || input.destinations.len() > MAX_DESTINATIONS
        {
            return Err(RequestError::Routing);
        }
        let destinations = input
            .destinations
            .iter()
            .map(|value| value.parse())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| RequestError::Routing)?;
        let local = if input.allow_lan {
            local.to_vec()
        } else {
            Vec::new()
        };
        let routes = if names_only {
            Ok(RoutePlan::names_only())
        } else {
            RoutePlan::from_destinations(&destinations)
        }
        .and_then(|routes| routes.excluding(&local))
        .map_err(|_| RequestError::Routing)?
        .admitting_incoming(input.allow_incoming);
        let dns = input.dns.unwrap_or_default();
        let lookup = LookupPolicy::from_choice(&dns).map_err(|_| RequestError::Routing)?;
        let mut dns_servers = Vec::new();
        for value in &dns.servers {
            let address: IpAddr = value.trim().parse().map_err(|_| RequestError::Routing)?;
            if address.is_ipv6() && !profile.protocol().carries_ipv6() {
                return Err(RequestError::Routing);
            }
            if !dns_servers.contains(&address) {
                dns_servers.push(address);
            }
        }
        if dns_servers.len() > 16 {
            return Err(RequestError::Routing);
        }
        let profile_server = std::sync::OnceLock::new();
        if let Some(address) = profile.server().address() {
            let _ = profile_server.set(address);
        }
        let domains = match input.domains {
            Some(selection) => Some(
                DomainRules::compile(&selection.tunnel, &selection.direct, &selection.fixed)
                    .map_err(|_| RequestError::Routing)?
                    .with_fixed(&local),
            ),
            // The forwarder also sends another VPN's names to its servers.
            None if lookup.needs_forwarder() || !other_vpns.allowed().is_empty() => {
                Some(DomainRules::none(&local))
            }
            None => None,
        };
        let fixed = domains.as_ref().map_or(&[][..], DomainRules::fixed);
        let routes = lookup
            .routes
            .route(routes, fixed, &local, &dns_servers, |address| {
                address.is_ipv4() || profile.protocol().carries_ipv6()
            })
            .map_err(|_| RequestError::Routing)?;
        // The profile assigns no names, and the server's addresses come later.
        #[cfg(mobile)]
        let names = domains
            .clone()
            .filter(|rules| !rules.is_empty() || lookup.needs_forwarder())
            .map(|rules| {
                let routes = routes.clone();
                crate::names::state::DomainState::with_lookup(rules, routes, None, lookup.clone())
            });
        Ok(Self {
            profile: Arc::new(profile),
            routes,
            dns_servers,
            #[cfg(desktop)]
            lookup,
            domains,
            local,
            #[cfg(desktop)]
            other_vpns,
            #[cfg(target_os = "linux")]
            app_rules: None,
            #[cfg(mobile)]
            names,
            #[cfg(mobile)]
            packages: None,
            allow_bootstrap_dns: input.allow_bootstrap_dns,
            server: profile_server,
            username: input.username,
            password: input.password,
            code: input.code,
            sign_in,
        })
    }

    /// The DNS servers a session asks for: the request's replacements, else
    /// the profile's own; empty leaves the server's choice.
    pub fn requested_dns(&self) -> &[IpAddr] {
        if self.dns_servers.is_empty() {
            self.profile.dns_servers()
        } else {
            &self.dns_servers
        }
    }

    /// A one-time code and a browser sign-in are the user's for one attempt.
    pub(crate) fn retry_policy(&self) -> RetryPolicy {
        if self.code.is_empty() && self.sign_in.is_none() {
            RetryPolicy::Automatic
        } else {
            RetryPolicy::SingleAttempt
        }
    }

    pub fn protocol(&self) -> RemoteProtocol {
        self.profile.protocol()
    }
}

/// The DNS servers the session publishes: the request's or the profile's
/// replacements, else the server's; only those of a family the tunnel
/// carries. None at all is `DnsMissing`.
#[cfg(any(target_os = "macos", mobile, all(test, unix)))]
pub(crate) fn dns_servers(
    replacements: &[IpAddr],
    assigned: &[IpAddr],
    carries_v4: bool,
    carries_v6: bool,
) -> Result<Vec<IpAddr>, mastervpn_core::connection::model::FailureCode> {
    let chosen = if replacements.is_empty() {
        assigned
    } else {
        replacements
    };
    let servers: Vec<IpAddr> = chosen
        .iter()
        .copied()
        .filter(|server| {
            if server.is_ipv4() {
                carries_v4
            } else {
                carries_v6
            }
        })
        .collect();
    if servers.is_empty() {
        return Err(mastervpn_core::connection::model::FailureCode::DnsMissing);
    }
    Ok(servers)
}

/// The failure a PPTP or SSTP session's PPP ended with, as the connection
/// model reports it.
#[cfg(any(target_os = "linux", target_os = "macos", mobile))]
pub(crate) fn ppp_failure(
    failure: mastervpn_pptp::Failure,
) -> mastervpn_core::connection::model::FailureCode {
    use mastervpn_core::connection::model::FailureCode;
    use mastervpn_pptp::Failure;
    match failure {
        // A server that cannot prove the password may be an impostor; to the
        // user it is a failed sign-in either way.
        Failure::AuthenticationRejected | Failure::ServerNotProven => {
            FailureCode::AuthenticationRejected
        }
        Failure::Credentials | Failure::AuthenticationMethod | Failure::Encryption => {
            FailureCode::UnsupportedConfiguration
        }
        // A busy server, or one that went quiet, may answer a retry.
        Failure::ControlRefused(_) | Failure::CallRefused(_) | Failure::PeerUnreachable => {
            FailureCode::PeerUnreachable
        }
        Failure::PeerClosed | Failure::Protocol => FailureCode::Transport,
        Failure::Negotiation => FailureCode::EngineFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn input(document: serde_json::Value) -> RemoteAccessInput {
        RemoteAccessInput {
            // PPTP is always legacy: the stored record carries the consent.
            allow_legacy_crypto: document["protocol"] == "PPTP",
            source: Zeroizing::new(document.to_string()),
            allow_bootstrap_dns: false,
            allow_lan: false,
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
            destinations: vec!["0.0.0.0/0".into(), "::/0".into()],
            domains: None,
            dns: None,
            username: Zeroizing::new("alice".into()),
            password: Zeroizing::new("secret".into()),
            code: Zeroizing::default(),
        }
    }

    #[test]
    fn other_vpns_are_checked_on_every_platform() {
        let request = |names: &[&str], platform| {
            let mut input = input(document("L2TP", "192.0.2.1"));
            input.other_vpns = names.iter().map(|name| (*name).into()).collect();
            Request::parse(input, &[], platform)
        };
        for platform in [Platform::Linux, Platform::Windows, Platform::MacOs] {
            let accepted = request(&["tailscale0"], platform).unwrap();
            assert_eq!(accepted.other_vpns.allowed(), ["tailscale0"]);
            // Their names need the forwarder.
            assert!(accepted.domains.is_some());
            assert!(request(&[], platform).unwrap().domains.is_none());
            assert!(request(&["wg\n0"], platform).is_err());
        }
    }

    fn document(protocol: &str, server: &str) -> serde_json::Value {
        let mut value = json!({
            "format": "mastervpn-remote-access",
            "version": 1,
            "protocol": protocol,
            "server": server,
        });
        match protocol {
            "IKEv2" => value["ikev2"] = json!({ "auth": "eapMschapv2" }),
            "L2TP" => value["l2tp"] = json!({ "psk": "shared" }),
            _ => {}
        }
        value
    }

    #[test]
    fn accepts_numeric_servers_with_credentials() {
        for protocol in ["IKEv2", "L2TP", "PPTP"] {
            let request =
                Request::parse(input(document(protocol, "192.0.2.1")), &[], Platform::Linux)
                    .unwrap();
            assert_eq!(request.profile.protocol().label(), protocol);
        }
        let mut unconsented = input(document("PPTP", "192.0.2.1"));
        unconsented.allow_legacy_crypto = false;
        assert_eq!(
            Request::parse(unconsented, &[], Platform::Linux).err(),
            Some(RequestError::Profile)
        );
    }

    #[test]
    fn names_need_an_allowed_lookup() {
        let mut value = input(document("PPTP", "vpn.example.com"));
        assert_eq!(
            Request::parse(value, &[], Platform::Linux).err(),
            Some(RequestError::BootstrapDns)
        );
        value = input(document("PPTP", "vpn.example.com"));
        value.allow_bootstrap_dns = true;
        assert!(Request::parse(value, &[], Platform::Linux).is_ok());
    }

    #[test]
    fn credentials_follow_the_sign_in_method() {
        let mut missing = input(document("L2TP", "192.0.2.1"));
        missing.password = Zeroizing::new(String::new());
        assert_eq!(
            Request::parse(missing, &[], Platform::Linux).err(),
            Some(RequestError::Credentials)
        );
        let mut quoted = input(document("PPTP", "192.0.2.1"));
        quoted.username = Zeroizing::new("a\"b".into());
        assert!(Request::parse(quoted, &[], Platform::Linux).is_err());
        let mut psk = document("IKEv2", "192.0.2.1");
        psk["ikev2"] = json!({ "auth": "psk", "psk": "secret" });
        assert_eq!(
            Request::parse(input(psk.clone()), &[], Platform::Linux).err(),
            Some(RequestError::Credentials)
        );
        let mut empty = input(psk);
        empty.username = Zeroizing::new(String::new());
        empty.password = Zeroizing::new(String::new());
        assert!(Request::parse(empty, &[], Platform::Linux).is_ok());
    }

    #[test]
    fn a_code_is_taken_only_by_a_profile_that_asks_and_ends_retries() {
        let request = |sign_in: &str, username: &str, code: &str| {
            let mut value = document("AnyConnect", "192.0.2.1");
            value["openconnect"] = json!({ "port": 443, "signIn": sign_in });
            let mut value = input(value);
            value.username = Zeroizing::new(username.into());
            value.code = Zeroizing::new(code.into());
            if sign_in == "browser" {
                value.password = Zeroizing::default();
            }
            Request::parse(value, &[], Platform::Linux)
        };
        let policy = |sign_in, username, code| {
            request(sign_in, username, code)
                .map(|request| request.retry_policy())
                .ok()
        };
        assert_eq!(
            policy("password", "alice", ""),
            Some(RetryPolicy::Automatic)
        );
        assert_eq!(policy("password", "alice", "123456"), None);
        assert_eq!(policy("passwordAndCode", "alice", ""), None);
        assert_eq!(policy("passwordAndCode", "alice", "12\n34"), None);
        assert_eq!(
            policy("passwordAndCode", "alice", "123456"),
            Some(RetryPolicy::SingleAttempt)
        );
        // openconnect would drop the space.
        assert_eq!(policy("password", " alice", ""), None);
        assert_eq!(policy("browser", "", ""), Some(RetryPolicy::SingleAttempt));
        assert!(request("browser", "", "").unwrap().sign_in.is_some());
        for platform in [Platform::Windows, Platform::MacOs] {
            let mut value = document("Fortinet", "192.0.2.1");
            value["openconnect"] = json!({ "port": 443, "signIn": "password" });
            assert!(Request::parse(input(value), &[], platform).is_ok());
        }
    }

    #[test]
    fn platform_limits_are_enforced() {
        for platform in [Platform::Linux, Platform::Windows, Platform::MacOs] {
            assert!(Request::parse(input(document("PPTP", "192.0.2.1")), &[], platform).is_ok());
        }
        // Refused here too, whatever the desktop let through.
        let mut pinned = document("SSTP", "192.0.2.1");
        pinned["sstp"] = json!({ "port": 443, "certificateSha256": "0a".repeat(32) });
        for (platform, pins) in [
            (Platform::Windows, false),
            (Platform::Linux, true),
            (Platform::MacOs, true),
        ] {
            let sstp = input(document("SSTP", "192.0.2.1"));
            assert!(Request::parse(sstp, &[], platform).is_ok());
            let sstp = Request::parse(input(pinned.clone()), &[], platform);
            assert_eq!(sstp.is_ok(), pins, "{platform:?}");
            assert!(pins || matches!(sstp, Err(RequestError::Unsupported(_))));
        }
        let mut psk = document("IKEv2", "192.0.2.1");
        psk["ikev2"] = json!({ "auth": "psk", "psk": "secret" });
        let mut psk = input(psk);
        psk.username = Zeroizing::new(String::new());
        psk.password = Zeroizing::new(String::new());
        assert!(matches!(
            Request::parse(psk, &[], Platform::Windows),
            Err(RequestError::Unsupported(_))
        ));
    }

    #[test]
    fn ipv4_only_tunnels_refuse_ipv6_dns_replacements() {
        let mut value = input(document("L2TP", "192.0.2.1"));
        value.dns = Some(mastervpn_core::model::DnsChoice {
            servers: vec!["2001:db8::53".into()],
            ..Default::default()
        });
        assert_eq!(
            Request::parse(value, &[], Platform::Linux).err(),
            Some(RequestError::Routing)
        );
    }

    #[test]
    fn empty_destinations_need_tunnel_names() {
        let mut value = input(document("IKEv2", "192.0.2.1"));
        value.destinations.clear();
        assert_eq!(
            Request::parse(value, &[], Platform::Linux).err(),
            Some(RequestError::Routing)
        );
    }

    #[test]
    fn added_resolvers_are_routed_or_refused_with_the_plan() {
        use crate::names::state::resolver_choice;
        use mastervpn_core::domain::DomainExit::{Direct, Tunnel};
        let parse = |address: &str, exit| {
            let mut value = input(document("L2TP", "192.0.2.1"));
            value.destinations = vec!["10.8.0.0/24".into()];
            value.dns = Some(resolver_choice(address, exit));
            Request::parse(value, &[], Platform::Linux)
        };
        let host: ipnet::IpNet = "192.0.2.53/32".parse().unwrap();
        let tunnel = parse("192.0.2.53", Tunnel).unwrap();
        assert!(tunnel.routes.destinations().contains(&host) && tunnel.domains.is_some());
        let direct = parse("192.0.2.53", Direct).unwrap();
        assert!(!direct.routes.destinations().contains(&host));
        assert!(direct.lookup.asks_direct());
        // L2TP carries no IPv6; around the tunnel that does not matter.
        assert!(parse("2001:db8::53", Tunnel).is_err());
        assert!(parse("2001:db8::53", Direct).is_ok());
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn ppp_failures_map_to_what_the_user_can_act_on() {
        use mastervpn_core::connection::model::FailureCode;
        use mastervpn_pptp::Failure;
        assert_eq!(
            ppp_failure(Failure::ServerNotProven),
            FailureCode::AuthenticationRejected
        );
        assert_eq!(
            ppp_failure(Failure::Encryption),
            FailureCode::UnsupportedConfiguration
        );
        assert_eq!(
            ppp_failure(Failure::CallRefused(3)),
            FailureCode::PeerUnreachable
        );
        assert_eq!(ppp_failure(Failure::PeerClosed), FailureCode::Transport);
    }
}

//! The validated, pinned input for one OpenVPN session on Windows. Linux has
//! its own richer configuration (`wireguard/openvpn/configuration.rs`); this
//! one is built for every target in tests so Linux CI checks its rules.
//!
//! Name rules (domain routing), split DNS, replacement DNS servers and
//! names-only maps are not built on Windows; a request that needs them is
//! refused, never ignored, exactly as for WireGuard (`session_config.rs`).
#![cfg_attr(not(windows), allow(dead_code))]

use ipnet::IpNet;
use mastervpn_core::{
    connection::{RetryPolicy, model::FailureCode},
    openvpn::{profile::OpenVpnProfile, remote::TransportTarget},
    policy::{MAX_DESTINATIONS, RoutePlan},
};
use mastervpn_ipc::OpenVpnInput;
use std::{
    error::Error,
    sync::{Mutex, OnceLock},
    time::SystemTime,
};
use tokio::sync::watch;
use zeroize::Zeroizing;

/// Secret-bearing; no Debug.
pub struct OpenVpnSession {
    profile: OpenVpnProfile,
    remote: u32,
    /// Numeric at parse time, or set once by the approved lookup in `Prepare`.
    target: OnceLock<TransportTarget>,
    pub(crate) routes: RoutePlan,
    pub(crate) local: Vec<IpNet>,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    /// A static-challenge answer is used once; a retry cannot replay it.
    response: Mutex<Option<Zeroizing<String>>>,
}

impl OpenVpnSession {
    /// `local` lists the networks to leave off the tunnel when the input
    /// allows local network access; it is ignored otherwise.
    pub fn parse_excluding(input: OpenVpnInput, local: &[IpNet]) -> Result<Self, Box<dyn Error>> {
        crate::session_config::refuse_unsupported(
            crate::session_config::FEATURES,
            input.domains.as_ref(),
            input.dns.as_ref(),
        )?;
        if input.destinations.is_empty() {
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
        let profile = OpenVpnProfile::parse_with(input.source, input.allow_legacy_crypto)?;
        profile.validate_at(SystemTime::now())?;
        if profile.has_static_challenge() == input.response.is_empty() {
            return Err("The profile's static challenge needs exactly one answer.".into());
        }
        if profile.requires_password() != !input.username.is_empty()
            || profile.requires_password() != !input.password.is_empty()
        {
            return Err("The profile's credentials do not match what it requires.".into());
        }
        let remote = profile
            .remotes()
            .get(input.remote as usize)
            .ok_or("The selected server is not in the profile.")?;
        let target = OnceLock::new();
        if let Some(numeric) = remote.numeric_target() {
            let _ = target.set(numeric);
        } else if !input.allow_bootstrap_dns {
            return Err(
                "The profile names its server by hostname, and looking it up was not approved."
                    .into(),
            );
        }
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
        let routes = RoutePlan::from_destinations(&destinations)?.excluding(&local)?;
        Ok(Self {
            profile,
            remote: input.remote,
            target,
            routes,
            local,
            username: input.username,
            password: input.password,
            response: Mutex::new((!input.response.is_empty()).then_some(input.response)),
        })
    }

    pub fn profile(&self) -> &OpenVpnProfile {
        &self.profile
    }
    pub fn remote_index(&self) -> u32 {
        self.remote
    }
    /// Whether the selected remote names its server (it was pinned by lookup).
    pub fn resolved_remote(&self) -> Option<u32> {
        self.profile.remotes()[self.remote as usize]
            .numeric_target()
            .is_none()
            .then_some(self.remote)
    }
    pub fn target(&self) -> Option<TransportTarget> {
        self.target.get().copied()
    }
    /// The pinned target, looking a hostname up only when `clean` (no guard
    /// or tunnel exists) and only once for the session.
    pub async fn prepare_target(
        &self,
        clean: bool,
        cancel: &watch::Receiver<bool>,
    ) -> Result<TransportTarget, FailureCode> {
        if let Some(target) = self.target.get() {
            return Ok(*target);
        }
        if !clean {
            return Err(FailureCode::CleanupIncomplete);
        }
        let remote = &self.profile.remotes()[self.remote as usize];
        let target = crate::bootstrap::resolve_remote(remote, cancel).await?;
        let _ = self.target.set(target);
        self.target
            .get()
            .copied()
            .ok_or(FailureCode::EndpointResolutionFailed)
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
            remote: 0,
            allow_bootstrap_dns: false,
            allow_legacy_crypto: false,
            allow_lan: false,
            destinations: vec!["0.0.0.0/0".into(), "::/0".into()],
            domains: None,
            dns: None,
            username: "synthetic-user".to_owned().into(),
            password: "synthetic-password".to_owned().into(),
            response: Zeroizing::new(String::new()),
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
        assert_eq!(session.resolved_remote(), None);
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
        let mut neutral = input(fixture());
        neutral.dns = Some(Default::default());
        assert!(OpenVpnSession::parse_excluding(neutral, &[]).is_ok());
        let mut names_only = input(fixture());
        names_only.destinations.clear();
        assert!(OpenVpnSession::parse_excluding(names_only, &[]).is_err());
    }

    #[test]
    fn hostnames_need_approval_and_credentials_must_match() {
        let hostname = fixture().replace("remote 198.51.100.1", "remote vpn.example.com");
        assert!(OpenVpnSession::parse_excluding(input(&hostname), &[]).is_err());
        let mut approved = input(&hostname);
        approved.allow_bootstrap_dns = true;
        let session = OpenVpnSession::parse_excluding(approved, &[]).unwrap();
        assert!(session.target().is_none());
        assert_eq!(session.resolved_remote(), Some(0));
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
}

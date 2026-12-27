//! The server one OpenVPN session uses and the one endpoint this computer
//! contacts for it: that server, or the profile's HTTP proxy. Chosen when the
//! request is admitted and pinned once for the session, on every platform.
use mastervpn_core::openvpn::{
    abi,
    profile::OpenVpnProfile,
    remote::{Remote, TransportTarget},
    selection,
};
use mastervpn_ipc::OpenVpnInput;
use std::{sync::OnceLock, time::Duration};
use zeroize::Zeroizing;

/// The engine's own budget for an attempt when the profile names none, and
/// the time after it in which the engine reports its cause.
const ENGINE_ATTEMPT: Duration = Duration::from_secs(30);
const AFTER_ENGINE: Duration = Duration::from_secs(15);

/// Secret-bearing; no Debug.
pub struct Server {
    remote: u32,
    contact: Remote,
    /// What to look `contact` up as: its own name, or that name under a
    /// random label. With a proxy this is the proxy's name; the server's is
    /// never looked up here.
    lookup_name: String,
    /// Numeric at admission, or set once by the approved lookup.
    target: OnceLock<TransportTarget>,
    proxy_username: Zeroizing<String>,
    proxy_password: Zeroizing<String>,
}

/// What a native handle is told to connect to.
pub enum Pin<'a> {
    Numeric(abi::TransportTarget),
    /// The lookup's answer for the profile remote with this index.
    Resolved(u32, abi::TransportTarget),
    Proxy(abi::Proxy<'a>),
}

impl Server {
    /// `None` when the request does not fit the profile: no such server, a
    /// lookup nobody approved, or proxy credentials that the profile's proxy
    /// does not take.
    pub fn admit(profile: &OpenVpnProfile, input: &OpenVpnInput) -> Option<Self> {
        // The bytes of a version 4 UUID that are all random.
        let random = uuid::Uuid::new_v4().into_bytes();
        let word = |start: usize| random[start..].first_chunk().copied();
        let index = selection::choose(profile, input.remote, word(12)?)?;
        let remote = &profile.remotes()[index];
        let (contact, lookup_name) = match profile.proxy() {
            Some(proxy) => {
                if !proxy.accepts(&input.proxy_username, &input.proxy_password) {
                    return None;
                }
                let contact = proxy.remote();
                (contact, contact.endpoint().host().to_owned())
            }
            None => {
                if !input.proxy_username.is_empty() || !input.proxy_password.is_empty() {
                    return None;
                }
                let label = random.first_chunk().copied()?;
                (remote, selection::lookup_name(profile, remote, label))
            }
        };
        let target = OnceLock::new();
        if let Some(numeric) = contact.numeric_target() {
            let _ = target.set(numeric);
        } else if !input.allow_bootstrap_dns {
            return None;
        }
        Some(Self {
            remote: index as u32,
            contact: contact.clone(),
            lookup_name,
            target,
            proxy_username: input.proxy_username.clone(),
            proxy_password: input.proxy_password.clone(),
        })
    }

    pub fn contact(&self) -> &Remote {
        &self.contact
    }
    pub fn lookup_name(&self) -> &str {
        &self.lookup_name
    }
    pub fn target(&self) -> Option<TransportTarget> {
        self.target.get().copied()
    }
    /// Keeps the first answer; a later one changes nothing.
    pub fn set_target(&self, target: TransportTarget) -> TransportTarget {
        *self.target.get_or_init(|| target)
    }
    pub fn pin(&self, profile: &OpenVpnProfile) -> Option<Pin<'_>> {
        let target = self.target()?;
        Some(match profile.proxy() {
            Some(proxy) => Pin::Proxy(proxy.to_abi(
                target,
                self.remote,
                &self.proxy_username,
                &self.proxy_password,
            )),
            None if self.contact.numeric_target().is_some() => Pin::Numeric(target.to_abi()),
            None => Pin::Resolved(self.remote, target.to_abi()),
        })
    }
}

/// How long one attempt may take to connect. The engine gives up first and
/// says why; this only bounds an engine that does not.
pub fn attempt_limit(profile: &OpenVpnProfile) -> Duration {
    let engine = profile
        .advanced()
        .connect_timeout_seconds
        .map_or(ENGINE_ATTEMPT, |seconds| {
            Duration::from_secs(seconds.into())
        });
    engine.max(ENGINE_ATTEMPT) + AFTER_ENGINE
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::openvpn::profile::Consents;

    const FIXTURE: &str = include_str!("../../../experiments/openvpn/fixture.ovpn");

    fn admit(
        directives: &str,
        change: impl FnOnce(&mut OpenVpnInput),
    ) -> (OpenVpnProfile, Option<Server>) {
        let source = format!("{directives}\n{FIXTURE}")
            .replace("proto udp", "proto tcp")
            .replace("198.51.100.1", "vpn.example.com");
        let consents = Consents {
            proxy_basic_auth: true,
            ..Default::default()
        };
        let profile = OpenVpnProfile::parse_with(source.clone().into(), consents).unwrap();
        let mut input = input(&source);
        change(&mut input);
        let server = Server::admit(&profile, &input);
        (profile, server)
    }

    fn input(source: &str) -> OpenVpnInput {
        serde_json::from_value(serde_json::json!({
            "source": source, "remote": 0, "destinations": ["0.0.0.0/0"]
        }))
        .unwrap()
    }

    #[test]
    fn a_proxy_is_the_only_endpoint_and_the_servers_name_is_never_looked_up() {
        // The server is named by hostname and no lookup was approved.
        let (profile, server) = admit("http-proxy 192.0.2.8 3128", |_| {});
        let server = server.unwrap();
        assert_eq!(server.lookup_name(), "192.0.2.8");
        assert_eq!(
            server.target().unwrap().address().to_string(),
            "192.0.2.8:3128"
        );
        let Some(Pin::Proxy(pin)) = server.pin(&profile) else {
            panic!("a proxied session pins the proxy")
        };
        assert_eq!(
            (pin.remote_index, pin.sign_in, pin.target.port),
            (0, 0, 3128)
        );

        // A proxy's own name is looked up, with approval and never prefixed.
        let named = "http-proxy proxy.example.com 3128";
        assert!(admit(named, |_| {}).1.is_none());
        let (profile, server) = admit(named, |input| input.allow_bootstrap_dns = true);
        let server = server.unwrap();
        assert_eq!(server.lookup_name(), "proxy.example.com");
        assert!(server.target().is_none() && server.pin(&profile).is_none());
        let answer = |ip: &str| {
            server
                .contact()
                .resolved_target(ip.parse().unwrap())
                .unwrap()
        };
        let first = server.set_target(answer("192.0.2.9"));
        assert_eq!(first.address().to_string(), "192.0.2.9:3128");
        assert!(server.set_target(answer("192.0.2.10")) == first);
    }

    #[test]
    fn proxy_credentials_go_with_a_proxy_that_asks_for_them_and_nowhere_else() {
        let credentials = |input: &mut OpenVpnInput| {
            input.allow_bootstrap_dns = true;
            input.proxy_username = "proxy-user".to_owned().into();
            input.proxy_password = "proxy-secret".to_owned().into();
        };
        assert!(admit("", credentials).1.is_none());
        assert!(admit("http-proxy 192.0.2.8 3128", credentials).1.is_none());
        for (sign_in, abi) in [("auto-nct", 1), ("auto", 2)] {
            let directive = format!("http-proxy 192.0.2.8 3128 {sign_in}");
            assert!(admit(&directive, |_| {}).1.is_none());
            let (profile, server) = admit(&directive, credentials);
            let server = server.unwrap();
            let Some(Pin::Proxy(pin)) = server.pin(&profile) else {
                panic!("a proxied session pins the proxy")
            };
            assert_eq!((pin.sign_in, pin.username_length), (abi, 10));
        }
    }

    #[test]
    fn random_servers_and_names_need_the_profiles_option_and_the_lookups_approval() {
        let approve = |input: &mut OpenVpnInput| {
            input.remote = None;
            input.allow_bootstrap_dns = true;
        };
        assert!(admit("", approve).1.is_none());
        let options = "remote-random\nremote-random-hostname\nremote b.example.com 1194";
        assert!(admit(options, |input| input.remote = None).1.is_none());
        let mut names = std::collections::BTreeSet::new();
        let mut servers = std::collections::BTreeSet::new();
        for _ in 0..64 {
            let (profile, server) = admit(options, approve);
            let server = server.unwrap();
            let (label, base) = server.lookup_name().split_once('.').unwrap();
            assert!(label.len() == 12 && label.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_eq!(base, server.contact().endpoint().host());
            assert_eq!(
                base,
                profile.remotes()[server.remote as usize].endpoint().host()
            );
            names.insert(label.to_owned());
            servers.insert(base.to_owned());
        }
        assert!(names.len() == 64 && servers.len() == 2);
    }

    #[test]
    fn an_attempt_outlasts_the_engines_own_timeout() {
        for (directives, seconds) in [
            ("", 45),
            ("server-poll-timeout 5", 45),
            ("server-poll-timeout 120", 135),
        ] {
            let (profile, _) = admit(directives, |_| {});
            assert_eq!(attempt_limit(&profile), Duration::from_secs(seconds));
        }
    }
}

use super::*;
use crate::model::{OpenVpnRemoteSettings, OpenVpnSettings, SettingsField};

impl OpenVpnProfile {
    pub fn settings(&self) -> OpenVpnSettings {
        OpenVpnSettings {
            remotes: self
                .remotes
                .iter()
                .map(|remote| OpenVpnRemoteSettings {
                    endpoint: remote.endpoint().to_string(),
                    transport: remote.transport().into(),
                })
                .collect(),
            advanced: self.advanced().clone(),
        }
    }

    /// Replace the editable options. Authentication material and every other
    /// option stay, and the result is reparsed through the allowlist used for
    /// imports. Legacy algorithms need the consent given at import; choosing
    /// Basic proxy sign-in or web sign-in is itself the consent to it.
    pub fn with_settings(&self, settings: &OpenVpnSettings) -> Result<Self, ImportError> {
        if !(1..=8).contains(&settings.remotes.len()) {
            return Err(ImportError::new("Use one to eight servers."));
        }
        let mut source = Zeroizing::new(String::with_capacity(MAX_PROFILE_BYTES));
        for (index, remote) in (0..).zip(&settings.remotes) {
            let refused = || ImportError {
                field: Some(SettingsField::Server(index)),
                ..ImportError::new("Use the server's address or hostname with its port.")
            };
            if remote.endpoint.len() > 300 || remote.transport.len() > 20 {
                return Err(refused());
            }
            let endpoint = parse_endpoint(remote.endpoint.trim()).map_err(|_| refused())?;
            let transport = protocol(&remote.transport).ok_or_else(refused)?;
            writeln!(
                &mut *source,
                "remote {} {} {transport}",
                endpoint.host(),
                endpoint.port()
            )
            .unwrap();
        }
        tunables::write(&settings.advanced, &mut source)?;
        let mut material = false;
        for line in self.source.lines() {
            material |= line.starts_with('<');
            let name = line.split(' ').next().unwrap_or_default();
            if material || !tunables::OWNED.contains(&name) {
                writeln!(&mut *source, "{line}").unwrap();
            }
        }
        Self::parse_with(
            source,
            Consents {
                legacy_crypto: self.summary.legacy_crypto,
                proxy_basic_auth: settings
                    .advanced
                    .proxy
                    .as_ref()
                    .is_some_and(|proxy| proxy.sign_in == ProxySignIn::Basic),
                web_sign_in: settings.advanced.web_sign_in.clone(),
            },
        )
        // The user sees fields, not these lines. The servers are the first ones.
        .map_err(|error| ImportError {
            field: error.field.or(match (error.line, error.option) {
                (Some(line), Some("remote")) => Some(SettingsField::Server(line as u32 - 1)),
                (_, option) => option.and_then(tunables::field),
            }),
            ..ImportError::new(error.message)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIXTURE: &str = include_str!("../../../../experiments/openvpn/fixture.ovpn");

    #[test]
    fn remote_edits_preserve_material_and_security_options_with_canonical_round_trip() {
        let original = OpenVpnProfile::parse(
            format!("{FIXTURE}static-challenge \"Token <remote>\" 0\n").into(),
        )
        .unwrap();
        let settings = OpenVpnSettings {
            remotes: vec![
                OpenVpnRemoteSettings {
                    endpoint: "[2001:db8::2]:443".into(),
                    transport: "tcp6-client".into(),
                },
                OpenVpnRemoteSettings {
                    endpoint: "VPN.Example.com:1194".into(),
                    transport: "udp".into(),
                },
            ],
            advanced: original.settings().advanced,
        };
        let edited = original.with_settings(&settings).unwrap();
        assert_eq!(
            edited.remotes()[0]
                .numeric_target()
                .unwrap()
                .address()
                .to_string(),
            "[2001:db8::2]:443"
        );
        assert_eq!(
            edited.settings().remotes[1].endpoint,
            "vpn.example.com:1194"
        );
        assert_eq!(
            edited.source().split_once("\n<ca>").unwrap().1,
            original.source().split_once("\n<ca>").unwrap().1
        );
        for option in original
            .source()
            .lines()
            .take_while(|line| !line.starts_with('<'))
            .filter(|line| !line.starts_with("remote "))
        {
            assert!(edited.source().lines().any(|line| line == option));
        }
        assert!(edited.requires_password() && edited.has_static_challenge());
        assert_eq!(
            OpenVpnProfile::parse(edited.source().clone())
                .unwrap()
                .settings(),
            edited.settings()
        );
        let public = serde_json::to_string(&edited.settings()).unwrap();
        assert!(!public.contains("BEGIN") && !public.contains("Token") && !public.contains("MIIB"));
    }

    #[test]
    fn remote_edits_keep_packet_size_directives() {
        let original =
            OpenVpnProfile::parse(format!("{FIXTURE}tun-mtu 1360\nmssfix 1300 fixed\n").into())
                .unwrap();
        let mut settings = original.settings();
        settings.remotes[0].endpoint = "192.0.2.9:443".into();
        let edited = original.with_settings(&settings).unwrap();
        assert!(edited.source().contains("tun-mtu \"1360\"\n"));
        assert!(edited.source().contains("mssfix \"1300\" \"fixed\"\n"));
        assert_eq!(edited.settings().remotes[0].endpoint, "192.0.2.9:443");
        let again = edited.with_settings(&edited.settings()).unwrap();
        assert_eq!(again.source(), edited.source());
    }

    #[test]
    fn refuses_directives_family_conflicts_unusable_endpoints_and_unbounded_edits() {
        let original = OpenVpnProfile::parse(FIXTURE.to_owned().into()).unwrap();
        for (endpoint, transport) in [
            ("192.0.2.1:1194\nup secret", "udp"),
            ("secret-sentinel", "udp"),
            ("192.0.2.1:1194", "udp\nscript-security 2"),
            ("192.0.2.1:1194", "tcp-server"),
            ("192.0.2.1:0", "udp"),
            ("0.0.0.0:1194", "udp"),
            ("192.0.2.1:1194", "udp6"),
            ("[2001:db8::2]:443", "tcp4-client"),
        ] {
            let settings = OpenVpnSettings {
                remotes: vec![OpenVpnRemoteSettings {
                    endpoint: endpoint.into(),
                    transport: transport.into(),
                }],
                advanced: original.settings().advanced,
            };
            let error = original.with_settings(&settings).err().unwrap();
            assert_eq!(error.field, Some(SettingsField::Server(0)), "{endpoint}");
            let error = error.to_string();
            assert!(!error.contains("secret") && !error.contains(endpoint));
        }
        let mut settings = original.settings();
        settings.remotes.clear();
        assert!(original.with_settings(&settings).is_err());
        settings.remotes = vec![original.settings().remotes[0].clone(); 9];
        assert!(original.with_settings(&settings).is_err());
        settings = original.settings();
        settings.remotes[0].endpoint = "x".repeat(MAX_PROFILE_BYTES);
        assert!(original.with_settings(&settings).is_err());
        assert!(
            serde_json::from_str::<crate::model::EditableSettings>(
                r#"{"protocol":"OpenVPN","remotes":[],"privateKey":"secret"}"#
            )
            .is_err()
        );
    }
}

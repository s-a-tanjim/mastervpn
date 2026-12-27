use crate::{
    config::{ImportError, MAX_PROFILE_BYTES, ValidatedProfile, parse_profile},
    model::{PeerSettings, WireGuardSettings},
    wireguard::WireGuardConfig,
};
use std::fmt::Write;
use zeroize::Zeroizing;

impl WireGuardConfig {
    pub fn settings(&self) -> WireGuardSettings {
        WireGuardSettings {
            addresses: self.addresses.iter().map(ToString::to_string).collect(),
            // Editing keeps search domains: they share the DNS line.
            dns_servers: self
                .dns_servers
                .iter()
                .map(ToString::to_string)
                .chain(self.dns_search_domains.iter().cloned())
                .collect(),
            mtu: self.mtu,
            listen_port: self.listen_port,
            peers: self
                .peers
                .iter()
                .map(|p| PeerSettings {
                    endpoint: p.endpoint.to_string(),
                    allowed_ips: p.allowed_ips.iter().map(ToString::to_string).collect(),
                    persistent_keepalive: p.persistent_keepalive,
                })
                .collect(),
        }
    }

    /// Rebuild only editable fields; authentication keys and peer ordering stay native.
    pub fn with_settings(
        &self,
        settings: &WireGuardSettings,
    ) -> Result<ValidatedProfile, ImportError> {
        let invalid = || {
            ImportError::new(
                "Use valid WireGuard settings without comments, control characters, or extra directives. Import a new profile to change keys or peer count.",
            )
        };
        if settings.peers.len() != self.peers.len() || settings.addresses.is_empty() {
            return Err(invalid());
        }
        let values = settings
            .addresses
            .iter()
            .chain(&settings.dns_servers)
            .chain(
                settings
                    .peers
                    .iter()
                    .flat_map(|p| std::iter::once(&p.endpoint).chain(&p.allowed_ips)),
            );
        let mut capacity = 512 + self.peers.len() * 256;
        for value in values {
            capacity = capacity
                .checked_add(value.len())
                .and_then(|n| n.checked_add(64))
                .filter(|n| *n <= MAX_PROFILE_BYTES)
                .ok_or_else(invalid)?;
            if value.trim().is_empty()
                || value
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '#' | '='))
            {
                return Err(invalid());
            }
        }
        let mut source = Zeroizing::new(String::with_capacity(capacity));
        writeln!(
            &mut *source,
            "[Interface]\nPrivateKey = {}",
            *self.private_key
        )
        .unwrap();
        for value in &settings.addresses {
            writeln!(&mut *source, "Address = {}", value.trim()).unwrap();
        }
        for value in &settings.dns_servers {
            writeln!(&mut *source, "DNS = {}", value.trim()).unwrap();
        }
        if let Some(mtu) = settings.mtu {
            writeln!(&mut *source, "MTU = {mtu}").unwrap();
        }
        if let Some(port) = settings.listen_port {
            writeln!(&mut *source, "ListenPort = {port}").unwrap();
        }
        for (peer, edit) in self.peers.iter().zip(&settings.peers) {
            writeln!(&mut *source, "\n[Peer]\nPublicKey = {}", peer.public_key).unwrap();
            if let Some(key) = &peer.preshared_key {
                writeln!(&mut *source, "PresharedKey = {}", **key).unwrap();
            }
            writeln!(&mut *source, "Endpoint = {}", edit.endpoint.trim()).unwrap();
            for value in &edit.allowed_ips {
                writeln!(&mut *source, "AllowedIPs = {}", value.trim()).unwrap();
            }
            if let Some(keepalive) = edit.persistent_keepalive {
                writeln!(&mut *source, "PersistentKeepalive = {keepalive}").unwrap();
            }
        }
        debug_assert!(source.len() <= capacity);
        parse_profile(source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIXTURE: &str = include_str!("../../../tests/fixtures/wireguard-test.conf");
    #[test]
    fn edits_public_fields_without_exposing_or_changing_authentication() {
        let original = parse_profile(Zeroizing::new(FIXTURE.replace(
            "[Peer]",
            "[Peer]\nPresharedKey = AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
        )))
        .unwrap();
        let mut settings = original.wireguard.settings();
        let public = serde_json::to_string(&settings).unwrap();
        for excluded in ["AQEBA", "AwMDA", "privateKey", "publicKey", "presharedKey"] {
            assert!(!public.contains(excluded));
        }
        settings.dns_servers = vec!["10.8.0.53".into()];
        settings.mtu = Some(1380);
        settings.listen_port = Some(0);
        settings.peers[0].endpoint = "[2001:db8::4]:1234".into();
        settings.peers[0].persistent_keepalive = Some(15);
        settings.peers[0].allowed_ips = vec!["10.8.0.0/16".into(), "2001:db8::/32".into()];
        let updated = original.wireguard.with_settings(&settings).unwrap();
        assert_eq!(updated.wireguard.settings(), settings);
        assert_eq!(
            *original.wireguard.private_key,
            *updated.wireguard.private_key
        );
        assert_eq!(
            original.wireguard.peers[0].public_key,
            updated.wireguard.peers[0].public_key
        );
        assert_eq!(
            original.wireguard.peers[0].preshared_key,
            updated.wireguard.peers[0].preshared_key
        );
    }
    #[test]
    fn rejects_directive_injection_invalid_settings_and_size_or_peer_changes() {
        let profile = parse_profile(Zeroizing::new(FIXTURE.into())).unwrap();
        for malicious in [
            "10.0.0.1\nPrivateKey = secret",
            "10.0.0.1 #comment",
            "10.0.0.1\r[Peer]",
            "\0",
            "invalid-secret-sentinel",
        ] {
            let mut settings = profile.wireguard.settings();
            settings.dns_servers = vec![malicious.into()];
            let error = profile
                .wireguard
                .with_settings(&settings)
                .err()
                .unwrap()
                .to_string();
            assert!(!error.contains(malicious));
        }
        let mut settings = profile.wireguard.settings();
        settings.peers.clear();
        assert!(profile.wireguard.with_settings(&settings).is_err());
        settings = profile.wireguard.settings();
        settings.mtu = Some(2);
        assert!(profile.wireguard.with_settings(&settings).is_err());
        settings = profile.wireguard.settings();
        settings.peers[0].endpoint = "x".repeat(MAX_PROFILE_BYTES);
        assert!(profile.wireguard.with_settings(&settings).is_err());
    }
}

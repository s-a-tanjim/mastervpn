//! Preliminary, normalized OpenVPN import. No file access, DNS, or engine loading.
#[path = "profile_assign.rs"]
mod assign;
pub use assign::MAX_SELECTED_FILES;
#[path = "profile_input.rs"]
mod input;
#[path = "profile_lex.rs"]
mod lex;
#[path = "profile_material.rs"]
mod material;
#[path = "profile_pem.rs"]
mod pem;
#[path = "profile_settings.rs"]
mod settings;
#[path = "profile_options.rs"]
mod tunables;
use super::auth::Challenge;
use super::proxy::HttpProxy;
use super::remote::Remote;
use crate::{
    config::{ImportError, MAX_PROFILE_BYTES, parse_endpoint},
    import::ImportMaterial,
    model::{
        MaterialKind, OpenVpnAdvanced, ProfileSummary, Protocol, ProxySignIn, ProxySummary,
        RoutingMode, ServerCheck,
    },
};
use std::{collections::BTreeMap, fmt::Write};
use zeroize::Zeroizing;

/// What the user allowed for one profile. Never taken from an imported file.
#[derive(Clone, Copy, Default)]
pub struct Consents {
    /// Data-channel algorithms without authenticated encryption.
    pub legacy_crypto: bool,
    /// Basic sign-in at the profile's HTTP proxy.
    pub proxy_basic_auth: bool,
}

impl From<&ProfileSummary> for Consents {
    fn from(summary: &ProfileSummary) -> Self {
        Self {
            legacy_crypto: summary.legacy_crypto,
            proxy_basic_auth: summary.proxy.as_ref().is_some_and(|proxy| proxy.basic_auth),
        }
    }
}

pub struct OpenVpnProfile {
    summary: ProfileSummary,
    source: Zeroizing<String>,
    certificate_dates: Vec<material::CertificateDates>,
    remotes: Vec<Remote>,
    requires_password: bool,
    ignored: Vec<&'static str>,
    /// Directives this import inserted; empty for a stored profile.
    added: Vec<&'static str>,
    legacy: Vec<&'static str>,
    static_challenge: Option<Challenge>,
    advanced: Box<OpenVpnAdvanced>,
    proxy: Option<HttpProxy>,
    /// The imported file asked for Basic proxy sign-in, which only the user allows.
    proxy_wants_basic: bool,
}

#[cfg(test)]
#[path = "profile_attachments_tests.rs"]
mod attachment_tests;
#[cfg(test)]
#[path = "profile_material_tests.rs"]
mod material_tests;
#[cfg(test)]
#[path = "profile_options_tests.rs"]
mod options_tests;
#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
pub(super) fn invalid(line: usize, message: &str) -> ImportError {
    ImportError {
        message: format!("OpenVPN line {line}: {message}"),
    }
}

fn protocol(value: &str) -> Option<&'static str> {
    match value {
        "udp" => Some("udp"),
        "udp4" => Some("udp4"),
        "udp6" => Some("udp6"),
        "tcp" | "tcp-client" => Some("tcp-client"),
        "tcp4" | "tcp4-client" => Some("tcp4-client"),
        "tcp6" | "tcp6-client" => Some("tcp6-client"),
        _ => None,
    }
}
fn aead(value: &str) -> bool {
    matches!(value, "AES-128-GCM" | "AES-256-GCM" | "CHACHA20-POLY1305")
}
/// Non-AEAD data-channel ciphers, accepted only for a profile whose user opted
/// in. 64-bit block ciphers (BF-CBC, DES), MD5 and `none` are never accepted.
const LEGACY_CIPHERS: [&str; 3] = ["AES-128-CBC", "AES-192-CBC", "AES-256-CBC"];
fn legacy_cipher(value: &str) -> Option<&'static str> {
    LEGACY_CIPHERS.iter().copied().find(|&known| known == value)
}

impl OpenVpnProfile {
    pub fn summary(&self) -> &ProfileSummary {
        &self.summary
    }
    pub fn source(&self) -> &Zeroizing<String> {
        &self.source
    }
    pub fn remotes(&self) -> &[Remote] {
        &self.remotes
    }
    pub fn advanced(&self) -> &OpenVpnAdvanced {
        &self.advanced
    }
    pub fn proxy(&self) -> Option<&HttpProxy> {
        self.proxy.as_ref()
    }
    /// The profile without the directives the controller carries out itself:
    /// picking a server, prefixing its name and naming the proxy.
    pub fn engine_source(&self) -> Zeroizing<String> {
        let mut source = Zeroizing::new(String::with_capacity(self.source.len()));
        let mut material = false;
        for line in self.source.lines() {
            material |= line.starts_with('<');
            let name = line.split(' ').next().unwrap_or_default();
            if material || !tunables::CONTROLLER_ONLY.contains(&name) {
                source.push_str(line);
                source.push('\n');
            }
        }
        source
    }
    pub fn requires_password(&self) -> bool {
        self.requires_password
    }
    pub fn has_static_challenge(&self) -> bool {
        self.static_challenge.is_some()
    }
    pub fn static_challenge(&self) -> Option<&Challenge> {
        self.static_challenge.as_ref()
    }
    /// Legacy data-channel algorithms this profile names, in profile order.
    /// Nonempty only when the profile was parsed with legacy consent.
    pub fn legacy_algorithms(&self) -> &[&'static str] {
        &self.legacy
    }
    /// Review-time notes for directives dropped during this import. They are not
    /// part of the summary because the stored source no longer contains them.
    pub fn import_notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        if self.proxy_wants_basic {
            notes.push(
                "Proxy sign-in uses Digest. Allow Basic in the profile's Advanced settings if the proxy offers nothing else."
                    .into(),
            );
        }
        if self.ignored.is_empty() {
            return notes;
        }
        let mut note = format!("Ignored options: {}.", self.ignored.join(", "));
        if self.ignored.contains(&"resolv-retry") {
            note.push_str(" Server hostnames are resolved when you connect, after your approval.");
        }
        if self.ignored.contains(&"redirect-gateway") {
            note.push_str(" Choose which traffic uses the VPN when you connect.");
        }
        if self.ignored.iter().any(|n| {
            matches!(
                *n,
                "mssfix" | "reneg-sec" | "float" | "ping" | "ping-restart" | "server-poll-timeout"
            )
        }) {
            note.push_str(
                " Packet size, timing and server address handling use the engine defaults.",
            );
        }
        notes.push(note);
        notes
    }

    /// The server certificate checks in this profile, in stored order, each
    /// marked when this import added it.
    pub fn server_checks(&self) -> Vec<ServerCheck> {
        self.source
            .lines()
            .take_while(|line| !line.starts_with('<'))
            .filter_map(|line| {
                let tokens = lex::tokens(line, 1).ok()?;
                let name = tokens.first()?.as_str();
                if !matches!(
                    name,
                    "remote-cert-tls" | "remote-cert-eku" | "verify-x509-name"
                ) {
                    return None;
                }
                let option = tokens
                    .iter()
                    .map(|token| match token.contains(char::is_whitespace) {
                        true => format!("\"{}\"", token.as_str()),
                        false => token.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                Some(ServerCheck {
                    added: self.added.contains(&option.as_str()),
                    option,
                })
            })
            .collect()
    }

    /// Recheck at preview, save and connection time. Parsing
    /// stored profiles stays independent of time so expiry does not hide them.
    pub fn validate_at(&self, now: std::time::SystemTime) -> Result<(), ImportError> {
        for certificate in &self.certificate_dates {
            certificate.validate_at(now)?;
        }
        Ok(())
    }

    /// Parse with modern data-channel algorithms only.
    pub fn parse(source: Zeroizing<String>) -> Result<Self, ImportError> {
        Self::parse_with(source, Consents::default())
    }
    /// `consents` must come from what the user recorded for this profile.
    pub fn parse_with(source: Zeroizing<String>, consents: Consents) -> Result<Self, ImportError> {
        input::parse(source, false, consents)?.complete(vec![])
    }
}

/// An incomplete import has no engine or storage interface.
pub struct OpenVpnDraft {
    summary: ProfileSummary,
    source: Zeroizing<String>,
    blocks: BTreeMap<String, (usize, Zeroizing<String>)>,
    required: BTreeMap<MaterialKind, usize>,
    remotes: Vec<Remote>,
    requires_password: bool,
    ignored: Vec<&'static str>,
    /// Directives this import inserted; empty for a stored profile.
    added: Vec<&'static str>,
    legacy: Vec<&'static str>,
    static_challenge: Option<Challenge>,
    advanced: Box<OpenVpnAdvanced>,
    proxy: Option<HttpProxy>,
    /// The imported file asked for Basic proxy sign-in, which only the user allows.
    proxy_wants_basic: bool,
}

impl MaterialKind {
    pub(super) fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "ca" => Some(Self::Ca),
            "cert" => Some(Self::ClientCertificate),
            "key" => Some(Self::PrivateKey),
            "tls-auth" => Some(Self::TlsAuth),
            "tls-crypt" => Some(Self::TlsCrypt),
            "tls-crypt-v2" => Some(Self::TlsCryptV2),
            _ => None,
        }
    }
    pub(super) fn tag(self) -> &'static str {
        match self {
            Self::Ca => "ca",
            Self::ClientCertificate => "cert",
            Self::PrivateKey => "key",
            Self::TlsAuth => "tls-auth",
            Self::TlsCrypt => "tls-crypt",
            Self::TlsCryptV2 => "tls-crypt-v2",
        }
    }
}

impl OpenVpnDraft {
    pub fn prepare(source: Zeroizing<String>) -> Result<Self, ImportError> {
        Self::prepare_with(source, false)
    }
    pub fn prepare_with(
        source: Zeroizing<String>,
        allow_legacy: bool,
    ) -> Result<Self, ImportError> {
        let consents = Consents {
            legacy_crypto: allow_legacy,
            proxy_basic_auth: false,
        };
        input::parse(source, true, consents)
    }
    pub fn legacy_algorithms(&self) -> &[&'static str] {
        &self.legacy
    }
    pub fn required(&self) -> Vec<MaterialKind> {
        self.required.keys().copied().collect()
    }

    pub fn complete(&self, materials: Vec<ImportMaterial>) -> Result<OpenVpnProfile, ImportError> {
        if materials.len() != self.required.len() {
            return Err(invalid(
                1,
                "Select exactly one file for every requested material role.",
            ));
        }
        let mut blocks = self.blocks.clone();
        for selected in materials {
            let line = *self
                .required
                .get(&selected.kind)
                .ok_or_else(|| invalid(1, "Unexpected material role."))?;
            if selected.content.is_empty()
                || selected.content.len() > 16_384
                || selected
                    .content
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
            {
                return Err(invalid(
                    line,
                    "Select nonempty UTF-8 certificate/key material of at most 16 KiB.",
                ));
            }
            let mut body = Zeroizing::new(String::with_capacity(16_384));
            for value in selected
                .content
                .trim_start_matches('\u{feff}')
                .lines()
                .map(str::trim)
            {
                if !value.is_empty() && !value.starts_with('#') {
                    if body.len() + value.len() + 1 > 16_384 {
                        return Err(invalid(line, "Certificate/key material exceeds 16 KiB."));
                    }
                    writeln!(&mut *body, "{value}").unwrap();
                }
            }
            if body.len() > 16_384
                || blocks
                    .insert(selected.kind.tag().into(), (line, body))
                    .is_some()
            {
                return Err(invalid(
                    line,
                    "Duplicate or oversized certificate/key material.",
                ));
            }
        }
        // Core reads one chain, so intermediates move behind the certificate.
        if let Some((line, extra)) = blocks.remove("extra-certs") {
            let (_, chain) = blocks
                .get_mut("cert")
                .ok_or_else(|| invalid(line, "Extra certificates need a client certificate."))?;
            if chain.len() + extra.len() > 16_384 {
                return Err(invalid(line, "Certificate/key material exceeds 16 KiB."));
            }
            let mut joined = Zeroizing::new(String::with_capacity(16_384));
            joined.push_str(chain);
            joined.push_str(&extra);
            *chain = joined;
        }
        let certificate_dates = material::validate(&blocks)?;
        let mut source = Zeroizing::new(String::with_capacity(MAX_PROFILE_BYTES));
        source.push_str(&self.source);
        for (name, (_, body)) in blocks {
            writeln!(&mut *source, "<{name}>\n{}</{name}>", body.as_str()).unwrap();
        }
        if source.len() > MAX_PROFILE_BYTES {
            return Err(invalid(1, "Normalized profile exceeds 256 KiB."));
        }
        Ok(OpenVpnProfile {
            summary: self.summary.clone(),
            source,
            certificate_dates,
            remotes: self.remotes.clone(),
            requires_password: self.requires_password,
            ignored: self.ignored.clone(),
            added: self.added.clone(),
            legacy: self.legacy.clone(),
            static_challenge: self.static_challenge.clone(),
            advanced: self.advanced.clone(),
            proxy: self.proxy.clone(),
            proxy_wants_basic: self.proxy_wants_basic,
        })
    }
}

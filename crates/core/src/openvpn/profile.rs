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
use super::auth::Challenge;
use super::remote::Remote;
use crate::{
    config::{ImportError, MAX_PROFILE_BYTES, parse_endpoint},
    import::ImportMaterial,
    model::{MaterialKind, ProfileSummary, Protocol, RoutingMode, ServerCheck},
};
use std::{collections::BTreeMap, fmt::Write};
use zeroize::Zeroizing;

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
}

#[cfg(test)]
#[path = "profile_attachments_tests.rs"]
mod attachment_tests;
#[cfg(test)]
#[path = "profile_material_tests.rs"]
mod material_tests;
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
        if self.ignored.is_empty() {
            return vec![];
        }
        let mut note = format!("Ignored options: {}.", self.ignored.join(", "));
        if self.ignored.contains(&"resolv-retry") {
            note.push_str(" Server hostnames are resolved when you connect, after your approval.");
        }
        if self.ignored.contains(&"redirect-gateway") {
            note.push_str(" Choose which traffic uses the VPN when you connect.");
        }
        if self
            .ignored
            .iter()
            .any(|n| matches!(*n, "mssfix" | "reneg-sec" | "float"))
        {
            note.push_str(
                " Packet size, renegotiation and server address handling use the engine defaults.",
            );
        }
        vec![note]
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
        Self::parse_with(source, false)
    }
    /// `allow_legacy` must come from the user's recorded per-profile consent.
    pub fn parse_with(source: Zeroizing<String>, allow_legacy: bool) -> Result<Self, ImportError> {
        input::parse(source, false, allow_legacy)?.complete(vec![])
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
}

impl MaterialKind {
    pub(super) fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "ca" => Some(Self::Ca),
            "cert" => Some(Self::ClientCertificate),
            "key" => Some(Self::PrivateKey),
            "tls-auth" => Some(Self::TlsAuth),
            "tls-crypt" => Some(Self::TlsCrypt),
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
        input::parse(source, true, allow_legacy)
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
        })
    }
}

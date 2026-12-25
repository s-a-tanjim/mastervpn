//! Protocol selection for profile storage. Each engine keeps its own typed input.
use crate::{
    config::{ImportError, ValidatedProfile, parse_profile},
    model::{EditableSettings, MaterialKind, ProfileSummary},
    openvpn::profile::{Consents, OpenVpnDraft, OpenVpnProfile},
    remote_access::{self, RemoteAccessProfile},
};
use serde::Deserialize;
use ts_rs::TS;
use zeroize::Zeroizing;

pub enum ImportedProfile {
    WireGuard(ValidatedProfile),
    OpenVpn(OpenVpnProfile),
    RemoteAccess(Box<RemoteAccessProfile>),
}

/// Explicitly selected file content. Never contains a filesystem capability.
#[derive(Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportMaterial {
    pub kind: MaterialKind,
    #[ts(type = "string")]
    pub content: Zeroizing<String>,
}

pub enum ImportDraft {
    Ready(ImportedProfile),
    NeedsMaterial(OpenVpnDraft),
}

pub fn start_import(source: Zeroizing<String>) -> Result<ImportDraft, ImportError> {
    start_import_with(source, false)
}

/// `allow_legacy` is the user's explicit consent for this one profile.
pub fn start_import_with(
    source: Zeroizing<String>,
    allow_legacy: bool,
) -> Result<ImportDraft, ImportError> {
    if is_wireguard(&source) {
        return parse_profile(source).map(|p| ImportDraft::Ready(p.into()));
    }
    if remote_access::is_json(&source) {
        return remote_access_import(&source, allow_legacy)
            .map(|p| ImportDraft::Ready(ImportedProfile::RemoteAccess(Box::new(p))));
    }
    let draft = OpenVpnDraft::prepare_with(source, allow_legacy)?;
    if draft.required().is_empty() {
        draft
            .complete(vec![])
            .map(|p| ImportDraft::Ready(ImportedProfile::OpenVpn(p)))
    } else {
        Ok(ImportDraft::NeedsMaterial(draft))
    }
}

/// After a refused import without consent: the legacy algorithms that consent
/// would allow, or the error that would remain even with it.
pub fn legacy_requirement(source: Zeroizing<String>) -> Result<Vec<String>, ImportError> {
    let draft = start_import_with(source, true)?;
    let algorithms = match &draft {
        ImportDraft::Ready(ImportedProfile::OpenVpn(profile)) => profile.legacy_algorithms(),
        ImportDraft::NeedsMaterial(draft) => draft.legacy_algorithms(),
        ImportDraft::Ready(ImportedProfile::RemoteAccess(profile)) => profile.legacy_algorithms(),
        ImportDraft::Ready(ImportedProfile::WireGuard(_)) => &[],
    };
    Ok(algorithms.iter().map(|&name| name.to_owned()).collect())
}

/// Storage needs only metadata and protected source, never engine internals.
pub trait ProfileSource {
    fn summary(&self) -> &ProfileSummary;
    fn source(&self) -> &Zeroizing<String>;
}

impl ProfileSource for ValidatedProfile {
    fn summary(&self) -> &ProfileSummary {
        &self.summary
    }
    fn source(&self) -> &Zeroizing<String> {
        &self.source
    }
}
impl ProfileSource for ImportedProfile {
    fn summary(&self) -> &ProfileSummary {
        match self {
            Self::WireGuard(profile) => &profile.summary,
            Self::OpenVpn(profile) => profile.summary(),
            Self::RemoteAccess(profile) => profile.summary(),
        }
    }
    fn source(&self) -> &Zeroizing<String> {
        match self {
            Self::WireGuard(profile) => &profile.source,
            Self::OpenVpn(profile) => profile.source(),
            Self::RemoteAccess(profile) => profile.source(),
        }
    }
}
impl ImportedProfile {
    pub fn settings(&self) -> EditableSettings {
        match self {
            Self::WireGuard(profile) => EditableSettings::WireGuard(profile.wireguard.settings()),
            Self::OpenVpn(profile) => EditableSettings::OpenVPN(profile.settings()),
            Self::RemoteAccess(profile) => EditableSettings::RemoteAccess(profile.settings()),
        }
    }

    pub fn with_settings(&self, settings: &EditableSettings) -> Result<Self, ImportError> {
        match (self, settings) {
            (Self::WireGuard(profile), EditableSettings::WireGuard(settings)) => profile
                .wireguard
                .with_settings(settings)
                .map(Self::WireGuard),
            (Self::OpenVpn(profile), EditableSettings::OpenVPN(settings)) => {
                profile.with_settings(settings).map(Self::OpenVpn)
            }
            (Self::RemoteAccess(profile), EditableSettings::RemoteAccess(settings)) => profile
                .with_settings(settings)
                .map(|profile| Self::RemoteAccess(Box::new(profile))),
            _ => Err(ImportError::new(
                "Import a new profile to change its VPN protocol.",
            )),
        }
    }
    /// Call at preview/save and before a future connection; stored-profile
    /// parsing deliberately does not invalidate records as the clock advances.
    pub fn validate_at(&self, now: std::time::SystemTime) -> Result<(), ImportError> {
        match self {
            Self::WireGuard(_) => Ok(()),
            Self::OpenVpn(profile) => profile.validate_at(now),
            Self::RemoteAccess(profile) => profile.validate_at(now),
        }
    }

    pub fn server_checks(&self) -> Vec<crate::model::ServerCheck> {
        match self {
            Self::WireGuard(_) | Self::RemoteAccess(_) => vec![],
            Self::OpenVpn(profile) => profile.server_checks(),
        }
    }

    /// Notes shown only while reviewing a fresh import, never stored.
    pub fn import_notes(&self) -> Vec<String> {
        match self {
            Self::WireGuard(_) | Self::OpenVpn(_) => vec![],
            Self::RemoteAccess(profile) => profile
                .unsupported_on(remote_access::Platform::current())
                .map(|reason| vec![reason.to_owned()])
                .unwrap_or_default(),
        }
    }

    /// Options this import dropped, each with its reason.
    pub fn ignored_options(&self) -> Vec<crate::model::IgnoredOption> {
        match self {
            Self::WireGuard(_) => vec![],
            Self::OpenVpn(profile) => profile.ignored_options(),
            Self::RemoteAccess(profile) => profile.ignored_options().to_vec(),
        }
    }

    pub fn proxy_sign_in(&self) -> Option<crate::model::ProxySignIn> {
        match self {
            Self::WireGuard(_) | Self::RemoteAccess(_) => None,
            Self::OpenVpn(profile) => profile.proxy().map(|proxy| proxy.sign_in()),
        }
    }

    pub fn wireguard(&self) -> Result<&ValidatedProfile, &'static str> {
        match self {
            Self::WireGuard(profile) => Ok(profile),
            Self::OpenVpn(_) => Err(
                "These controls require WireGuard. Use the OpenVPN connection options for this profile.",
            ),
            Self::RemoteAccess(_) => Err(
                "These controls require WireGuard. Use the connection options for this profile.",
            ),
        }
    }
}
impl From<ValidatedProfile> for ImportedProfile {
    fn from(profile: ValidatedProfile) -> Self {
        Self::WireGuard(profile)
    }
}

/// Parse and check static properties. Call `validate_at` before admitting a new
/// import or starting a connection; successful parsing does not establish trust.
pub fn parse_import(source: Zeroizing<String>) -> Result<ImportedProfile, ImportError> {
    parse_import_with(source, Consents::default())
}

/// Reparse stored source. `consents` come from the stored record, whose
/// summary must then still match, so source edits cannot add what they allow.
pub fn parse_import_with(
    source: Zeroizing<String>,
    consents: Consents,
) -> Result<ImportedProfile, ImportError> {
    if is_wireguard(&source) {
        parse_profile(source).map(ImportedProfile::WireGuard)
    } else if remote_access::is_json(&source) {
        let mut profile = RemoteAccessProfile::parse_with(source, consents.legacy_crypto)?;
        // A site approved while signing in is kept with the consents only.
        if let Some(web) = &consents.web_sign_in
            && profile.summary().web_sign_in.as_ref() != Some(web)
        {
            profile = profile.with_sign_in_sites(&web.sites)?;
        }
        Ok(ImportedProfile::RemoteAccess(Box::new(profile)))
    } else {
        OpenVpnProfile::parse_with(source, consents).map(ImportedProfile::OpenVpn)
    }
}

fn is_wireguard(source: &str) -> bool {
    let first = source
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with(['#', ';']));
    first.is_some_and(|line| line.starts_with('['))
}

/// A MasterVPN remote-access document, or a strongSwan `.sswan` file turned into one.
fn remote_access_import(
    source: &str,
    allow_legacy: bool,
) -> Result<RemoteAccessProfile, ImportError> {
    let canonical = source.contains(&format!("\"{}\"", remote_access::FORMAT));
    if canonical {
        RemoteAccessProfile::parse_with(Zeroizing::new(source.to_owned()), allow_legacy)
    } else {
        RemoteAccessProfile::from_sswan(source, allow_legacy)
    }
}

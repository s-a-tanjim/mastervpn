//! Assign explicitly selected files to material roles by their content, so a
//! person can select every file supplied with a profile at once. Filenames are
//! never consulted; roles come only from PEM labels and certificate structure.
use super::*;
use x509_cert::{Certificate, der::Decode, ext::pkix::BasicConstraints};

/// Bound on files considered in one selection.
pub const MAX_SELECTED_FILES: usize = 8;

fn error(message: impl Into<String>) -> ImportError {
    ImportError {
        message: message.into(),
    }
}

fn label(kind: MaterialKind) -> &'static str {
    match kind {
        MaterialKind::Ca => "server CA certificate",
        MaterialKind::ClientCertificate => "client certificate",
        MaterialKind::PrivateKey => "client private key",
        MaterialKind::TlsAuth => "TLS authentication key",
        MaterialKind::TlsCrypt => "TLS encryption key",
        MaterialKind::TlsCryptV2 => "TLS client encryption key",
    }
}

/// Role suggested by a file's first PEM envelope. `None` means the file is not
/// certificate/key material at all.
fn classify(content: &str, required: &BTreeMap<MaterialKind, usize>) -> Option<MaterialKind> {
    let first = content
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("-----BEGIN "))?;
    match first {
        "-----BEGIN OpenVPN Static key V1-----" => {
            // A profile can request at most one control-channel key type.
            if required.contains_key(&MaterialKind::TlsCrypt) {
                Some(MaterialKind::TlsCrypt)
            } else {
                Some(MaterialKind::TlsAuth)
            }
        }
        "-----BEGIN OpenVPN tls-crypt-v2 client key-----" => Some(MaterialKind::TlsCryptV2),
        "-----BEGIN PRIVATE KEY-----"
        | "-----BEGIN RSA PRIVATE KEY-----"
        | "-----BEGIN EC PRIVATE KEY-----"
        | "-----BEGIN ENCRYPTED PRIVATE KEY-----" => Some(MaterialKind::PrivateKey),
        "-----BEGIN CERTIFICATE-----" => {
            let certificates = pem::decode("ca", content, 1).ok()?;
            let cert = Certificate::from_der(&certificates.first()?.der).ok()?;
            let tbs = cert.tbs_certificate();
            let ca = match tbs.get_extension::<BasicConstraints>() {
                Ok(Some((_, constraints))) => constraints.ca,
                // Old roots may omit basic constraints; they are self-issued.
                Ok(None) => tbs.issuer() == tbs.subject(),
                Err(_) => return None,
            };
            Some(if ca {
                MaterialKind::Ca
            } else {
                MaterialKind::ClientCertificate
            })
        }
        _ => None,
    }
}

impl OpenVpnDraft {
    /// Complete the draft from unlabeled selections. Files for roles the
    /// profile already contains are ignored and never stored.
    pub fn complete_unlabeled(
        &self,
        contents: Vec<Zeroizing<String>>,
    ) -> Result<OpenVpnProfile, ImportError> {
        if contents.is_empty() || contents.len() > MAX_SELECTED_FILES {
            return Err(error(
                "Select the certificate and key files for this profile (at most 8 files).",
            ));
        }
        let mut assigned: BTreeMap<MaterialKind, Zeroizing<String>> = BTreeMap::new();
        for content in contents {
            if content.is_empty() || content.len() > 16_384 {
                return Err(error(
                    "Each certificate or key file must be nonempty and at most 16 KiB.",
                ));
            }
            let kind = classify(&content, &self.required).ok_or_else(|| {
                error(
                    "A selected file is not a readable certificate, private key or OpenVPN static key. Select only the files supplied with this profile.",
                )
            })?;
            if !self.required.contains_key(&kind) {
                continue;
            }
            match assigned.get(&kind) {
                // The same file selected twice is harmless.
                Some(existing) if existing.trim() == content.trim() => {}
                Some(_) => {
                    return Err(error(format!(
                        "More than one selected file looks like the {}. Select only the files for this profile.",
                        label(kind)
                    )));
                }
                None => {
                    assigned.insert(kind, content);
                }
            }
        }
        let missing: Vec<_> = self
            .required
            .keys()
            .filter(|kind| !assigned.contains_key(kind))
            .map(|kind| label(*kind))
            .collect();
        if !missing.is_empty() {
            return Err(error(format!(
                "Also select the {}.",
                missing.join(" and the ")
            )));
        }
        self.complete(
            assigned
                .into_iter()
                .map(|(kind, content)| ImportMaterial { kind, content })
                .collect(),
        )
    }
}

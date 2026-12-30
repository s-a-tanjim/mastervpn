//! PEM certificates and keys for IKEv2 profiles. Local checks only: the
//! engine still verifies the server's chain and identity on every connection.
use crate::config::ImportError;
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::{
    SignatureAlgorithm, crypto::aws_lc_rs::sign::any_supported_type, pki_types::PrivateKeyDer,
};
use std::time::SystemTime;
use x509_cert::{
    Certificate,
    der::{Decode, Encode},
};
use zeroize::Zeroizing;

fn error(message: &str) -> ImportError {
    ImportError::new(message)
}

pub struct Dates {
    from: SystemTime,
    until: SystemTime,
}

impl Dates {
    pub fn validate_at(&self, now: SystemTime) -> Result<(), ImportError> {
        if now < self.from {
            Err(error(
                "A certificate is not valid yet. Check your system clock or obtain a current profile.",
            ))
        } else if now > self.until {
            Err(error(
                "A certificate has expired. Obtain a renewed profile.",
            ))
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyKind {
    Pkcs8,
    Rsa,
    Ec,
}

/// An unencrypted private key. Never Debug, never logged.
pub struct PrivateKey {
    pub kind: KeyKind,
    pub der: Zeroizing<Vec<u8>>,
}

/// Every `(label, DER)` block in `text`. Anything else is refused.
/// A PEM block: its label and its DER.
type Block = (String, Zeroizing<Vec<u8>>);

fn blocks(text: &str) -> Result<Vec<Block>, ImportError> {
    let bad = || error("Use PEM text (-----BEGIN …-----). Encrypted keys are not supported.");
    let mut output = Vec::new();
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    while let Some(line) = lines.next() {
        let label = line
            .strip_prefix("-----BEGIN ")
            .and_then(|rest| rest.strip_suffix("-----"))
            .ok_or_else(bad)?
            .to_owned();
        let end = format!("-----END {label}-----");
        // Never grown, which would leave a copy of a key behind.
        let mut encoded = Zeroizing::new(String::with_capacity(text.len()));
        loop {
            let line = lines.next().ok_or_else(bad)?;
            if line == end {
                break;
            }
            if line.contains(':') {
                // RFC 1421 headers: encrypted keys.
                return Err(bad());
            }
            encoded.push_str(line);
        }
        let der = Zeroizing::new(STANDARD.decode(encoded.as_bytes()).map_err(|_| bad())?);
        output.push((label, der));
        if output.len() > 16 {
            return Err(error("Use at most 16 certificates in one field."));
        }
    }
    if output.is_empty() {
        return Err(bad());
    }
    Ok(output)
}

/// X.509 certificates with their validity dates.
pub fn certificates(text: &str) -> Result<Vec<(Vec<u8>, Dates)>, ImportError> {
    blocks(text)?
        .into_iter()
        .map(|(label, der)| {
            if label != "CERTIFICATE" {
                return Err(error(
                    "Expected a certificate (-----BEGIN CERTIFICATE-----).",
                ));
            }
            let certificate =
                Certificate::from_der(&der).map_err(|_| error("Invalid X.509 certificate."))?;
            let validity = certificate.tbs_certificate().validity();
            let dates = Dates {
                from: validity.not_before.to_system_time(),
                until: validity.not_after.to_system_time(),
            };
            if dates.from > dates.until {
                return Err(error("Invalid X.509 certificate dates."));
            }
            Ok((der.to_vec(), dates))
        })
        .collect()
}

/// Whether rustls takes the certificate as an authority to chain to.
pub fn check_authority(der: &[u8]) -> Result<(), ImportError> {
    rustls::RootCertStore::empty()
        .add(der.to_vec().into())
        .map_err(|_| error("This certificate cannot be used as a CA."))
}

/// The most certificates read from a system bundle.
const MAX_BUNDLE: usize = 1024;

/// The certificates of a system's PEM bundle, such as `/etc/ssl/cert.pem`,
/// which has names and comments between them. What is unreadable is skipped:
/// it vouches for nothing.
pub fn bundle(text: &str) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if line == "-----BEGIN CERTIFICATE-----" {
            body = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(encoded) = body.take()
                && let Ok(der) = STANDARD.decode(encoded)
            {
                found.push(der);
            }
        } else if let Some(encoded) = &mut body {
            encoded.push_str(line);
        }
        if found.len() >= MAX_BUNDLE {
            break;
        }
    }
    found
}

pub fn private_key(text: &str) -> Result<PrivateKey, ImportError> {
    let mut blocks = blocks(text)?;
    if blocks.len() != 1 {
        return Err(error("Give exactly one private key."));
    }
    let (label, der) = blocks.remove(0);
    let kind = match label.as_str() {
        "PRIVATE KEY" => KeyKind::Pkcs8,
        "RSA PRIVATE KEY" => KeyKind::Rsa,
        "EC PRIVATE KEY" => KeyKind::Ec,
        _ => return Err(error("Use an unencrypted RSA or EC private key.")),
    };
    let key = PrivateKey { kind, der };
    let signer = any_supported_type(&key.rustls()).map_err(|_| {
        error("Invalid or unsupported private key. Use unencrypted RSA or EC keys.")
    })?;
    if !matches!(
        signer.algorithm(),
        SignatureAlgorithm::RSA | SignatureAlgorithm::ECDSA | SignatureAlgorithm::ED25519
    ) {
        return Err(error("Unsupported private-key algorithm."));
    }
    Ok(key)
}

/// One client certificate with its dates, and the private key that belongs to it.
pub fn client_identity(
    certificate: &str,
    key: &str,
) -> Result<(Vec<u8>, Dates, PrivateKey), ImportError> {
    let mut certificates = certificates(certificate)?;
    if certificates.len() != 1 {
        return Err(error("Give exactly one client certificate."));
    }
    let (der, dates) = certificates.remove(0);
    let key = private_key(key)?;
    if !key.matches(&der) {
        return Err(error(
            "The private key does not match the client certificate.",
        ));
    }
    Ok((der, dates, key))
}

/// The PEM text of one certificate, for a program that reads files.
pub fn certificate_text(der: &[u8]) -> Zeroizing<String> {
    encode("CERTIFICATE", der)
}

fn encode(label: &str, der: &[u8]) -> Zeroizing<String> {
    let body = Zeroizing::new(STANDARD.encode(der));
    // Never grown, which would leave a copy behind.
    let mut text = Zeroizing::new(String::with_capacity(
        body.len() + body.len() / 64 + 2 * label.len() + 40,
    ));
    text.push_str("-----BEGIN ");
    text.push_str(label);
    text.push_str("-----\n");
    for start in (0..body.len()).step_by(64) {
        text.push_str(&body[start..body.len().min(start + 64)]);
        text.push('\n');
    }
    text.push_str("-----END ");
    text.push_str(label);
    text.push_str("-----\n");
    text
}

impl PrivateKey {
    /// The key's PEM text, for a program that reads files.
    pub fn text(&self) -> Zeroizing<String> {
        let label = match self.kind {
            KeyKind::Pkcs8 => "PRIVATE KEY",
            KeyKind::Rsa => "RSA PRIVATE KEY",
            KeyKind::Ec => "EC PRIVATE KEY",
        };
        encode(label, &self.der)
    }

    fn rustls(&self) -> PrivateKeyDer<'_> {
        match self.kind {
            KeyKind::Pkcs8 => PrivateKeyDer::Pkcs8(self.der.as_slice().into()),
            KeyKind::Rsa => PrivateKeyDer::Pkcs1(self.der.as_slice().into()),
            KeyKind::Ec => PrivateKeyDer::Sec1(self.der.as_slice().into()),
        }
    }

    /// Whether this key belongs to the certificate `der`.
    pub fn matches(&self, certificate: &[u8]) -> bool {
        let Ok(signer) = any_supported_type(&self.rustls()) else {
            return false;
        };
        let expected = Certificate::from_der(certificate)
            .and_then(|c| c.tbs_certificate().subject_public_key_info().to_der());
        match (signer.public_key(), expected) {
            (Some(derived), Ok(expected)) => derived.as_ref() == expected.as_slice(),
            _ => false,
        }
    }
}

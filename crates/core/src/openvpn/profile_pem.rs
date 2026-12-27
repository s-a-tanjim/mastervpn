use super::invalid;
use crate::config::ImportError;
use base64::{Engine, engine::general_purpose::STANDARD};
use x509_cert::der::{Decode, Tag, Tagged, asn1::AnyRef};
use zeroize::Zeroizing;

pub(super) struct Pem {
    pub label: &'static str,
    pub der: Zeroizing<Vec<u8>>,
}

/// A 2048-bit key and its wrapped copy: tag, key, metadata (at least its type)
/// and length, at most 1024 bytes in all.
const TLS_CRYPT_V2_BYTES: std::ops::RangeInclusive<usize> = 256 + 290..=256 + 1024;

pub(super) fn decode(name: &str, source: &str, line: usize) -> Result<Vec<Pem>, ImportError> {
    let bad = || {
        invalid(
            line,
            "Use supported, unencrypted inline certificate/key material. Paths and encrypted private keys are not supported.",
        )
    };
    let lines: Vec<_> = source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    if name == "tls-auth" || name == "tls-crypt" {
        if lines.len() < 3
            || lines[0] != "-----BEGIN OpenVPN Static key V1-----"
            || lines.last() != Some(&"-----END OpenVPN Static key V1-----")
        {
            return Err(bad());
        }
        let data = &lines[1..lines.len() - 1];
        if data.iter().map(|s| s.len()).sum::<usize>() != 512
            || data
                .iter()
                .any(|s| !s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(bad());
        }
        return Ok(vec![]);
    }
    if name == "tls-crypt-v2" {
        if lines.len() < 3
            || lines[0] != "-----BEGIN OpenVPN tls-crypt-v2 client key-----"
            || lines.last() != Some(&"-----END OpenVPN tls-crypt-v2 client key-----")
        {
            return Err(bad());
        }
        let encoded = Zeroizing::new(lines[1..lines.len() - 1].concat());
        let key = Zeroizing::new(STANDARD.decode(encoded.as_bytes()).map_err(|_| bad())?);
        if !TLS_CRYPT_V2_BYTES.contains(&key.len()) {
            return Err(bad());
        }
        return Ok(vec![]);
    }
    let mut position = 0;
    let mut count = 0;
    let mut output = Vec::new();
    while position < lines.len() {
        count += 1;
        if count
            > if matches!(name, "key" | "crl-verify") {
                1
            } else {
                16
            }
        {
            return Err(bad());
        }
        let label = match lines[position] {
            "-----BEGIN X509 CRL-----" if name == "crl-verify" => "X509 CRL",
            "-----BEGIN CERTIFICATE-----" if !matches!(name, "key" | "crl-verify") => "CERTIFICATE",
            "-----BEGIN PRIVATE KEY-----" if name == "key" => "PRIVATE KEY",
            "-----BEGIN RSA PRIVATE KEY-----" if name == "key" => "RSA PRIVATE KEY",
            "-----BEGIN EC PRIVATE KEY-----" if name == "key" => "EC PRIVATE KEY",
            _ => return Err(bad()),
        };
        position += 1;
        let ending = format!("-----END {label}-----");
        let mut encoded = Zeroizing::new(String::with_capacity(source.len()));
        while position < lines.len() && lines[position] != ending {
            if !lines[position]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            {
                return Err(bad());
            }
            encoded.push_str(lines[position]);
            position += 1;
        }
        if position == lines.len() || encoded.is_empty() {
            return Err(bad());
        }
        position += 1;
        let der = Zeroizing::new(STANDARD.decode(encoded.as_bytes()).map_err(|_| bad())?);
        // Reject trailing data before the crypto provider sees private material.
        let value = AnyRef::from_der(&der).map_err(|_| bad())?;
        if value.tag() != Tag::Sequence || value.value().is_empty() {
            return Err(bad());
        }
        output.push(Pem { label, der });
    }
    if count == 0 {
        return Err(bad());
    }
    Ok(output)
}

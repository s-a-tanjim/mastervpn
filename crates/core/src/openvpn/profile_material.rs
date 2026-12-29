use super::{invalid, pem};
use crate::config::ImportError;
use rustls::{
    SignatureAlgorithm, crypto::aws_lc_rs::sign::any_supported_type, pki_types::PrivateKeyDer,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::SystemTime,
};
use x509_cert::{
    AlgorithmIdentifier, Certificate, Version,
    crl::{CertificateList, RevokedCert, TbsCertList},
    der::{
        self, Decode, Encode, Reader, SliceReader, Tag,
        asn1::{BitString, ObjectIdentifier, UintRef},
        oid::AssociatedOid,
    },
    ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
    name::Name,
    spki::SubjectPublicKeyInfoOwned,
    time::Time,
};
use zeroize::Zeroizing;

pub(super) struct CertificateDates {
    line: usize,
    from: SystemTime,
    /// A revocation list may leave its end open.
    until: Option<SystemTime>,
    revocation_list: bool,
    /// An RSA key below [`RSA_BITS`], which the engine refuses too.
    short_key: bool,
}

const RSA_BITS: usize = 2048;

impl CertificateDates {
    pub(super) fn validate_at(&self, now: SystemTime) -> Result<(), ImportError> {
        if self.short_key {
            return Err(invalid(
                self.line,
                "A certificate has an RSA key shorter than 2048 bits. Obtain a renewed profile.",
            ));
        }
        let current = now >= self.from && self.until.is_none_or(|until| now <= until);
        if self.revocation_list {
            current.then_some(()).ok_or_else(|| {
                invalid(
                    self.line,
                    "The revocation list is out of date. Obtain a current profile.",
                )
            })
        } else if now < self.from {
            Err(invalid(
                self.line,
                "A certificate is not valid yet. Check your system clock or obtain a current profile.",
            ))
        } else if !current {
            Err(invalid(
                self.line,
                "A certificate has expired. Obtain a renewed profile.",
            ))
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy)]
enum Usage {
    ServerCa,
    Client,
    ClientCa,
}

fn certificate(der: &[u8], line: usize, usage: Usage) -> Result<CertificateDates, ImportError> {
    let bad = || invalid(line, "Invalid X.509 certificate or certificate extensions.");
    let cert = Certificate::from_der(der).map_err(|_| bad())?;
    let tbs = cert.tbs_certificate();
    if cert.signature_algorithm() != tbs.signature()
        || cert.signature().as_bytes().is_none_or(|s| s.is_empty())
        || tbs
            .subject_public_key_info()
            .subject_public_key
            .as_bytes()
            .is_none_or(|s| s.is_empty())
    {
        return Err(bad());
    }
    let mut seen = BTreeSet::new();
    for ext in tbs.extensions().into_iter().flatten() {
        if !seen.insert(ext.extn_id) {
            return Err(bad());
        }
        if ext.critical
            && ![BasicConstraints::OID, KeyUsage::OID, ExtendedKeyUsage::OID].contains(&ext.extn_id)
        {
            return Err(invalid(
                line,
                "This certificate uses a critical extension this importer cannot validate.",
            ));
        }
    }
    let ca = tbs.get_extension::<BasicConstraints>().map_err(|_| bad())?;
    let ku = tbs.get_extension::<KeyUsage>().map_err(|_| bad())?;
    let eku = tbs.get_extension::<ExtendedKeyUsage>().map_err(|_| bad())?;
    let is_ca = ca.as_ref().is_some_and(|(_, c)| c.ca);
    if ca
        .as_ref()
        .is_some_and(|(_, c)| !c.ca && c.path_len_constraint.is_some())
    {
        return Err(bad());
    }
    let expected_ca = !matches!(usage, Usage::Client);
    if is_ca != expected_ca
        || ku.as_ref().is_some_and(|(_, k)| {
            if expected_ca {
                !k.key_cert_sign()
            } else {
                !k.digital_signature() || k.key_cert_sign()
            }
        })
    {
        return Err(invalid(
            line,
            "Certificate basic constraints or key usage do not permit its role in this profile.",
        ));
    }
    let purpose = ObjectIdentifier::new_unwrap(if matches!(usage, Usage::ServerCa) {
        "1.3.6.1.5.5.7.3.1"
    } else {
        "1.3.6.1.5.5.7.3.2"
    });
    let any = ObjectIdentifier::new_unwrap("2.5.29.37.0");
    if eku
        .as_ref()
        .is_some_and(|(_, e)| !e.0.contains(&purpose) && !e.0.contains(&any))
    {
        return Err(invalid(
            line,
            "Certificate extended key usage does not permit the required TLS role.",
        ));
    }
    let validity = tbs.validity();
    let dates = CertificateDates {
        line,
        from: validity.not_before.to_system_time(),
        until: Some(validity.not_after.to_system_time()),
        revocation_list: false,
        short_key: rsa_bits(tbs.subject_public_key_info()).is_some_and(|bits| bits < RSA_BITS),
    };
    if dates.until.is_some_and(|until| dates.from > until) {
        return Err(bad());
    }
    Ok(dates)
}

/// The length of an RSA key; None for another kind.
fn rsa_bits(key: &SubjectPublicKeyInfoOwned) -> Option<usize> {
    const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
    const RSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
    if ![RSA, RSA_PSS].contains(&key.algorithm.oid) {
        return None;
    }
    let bits = |der: &[u8]| -> der::Result<usize> {
        SliceReader::new(der)?.sequence(|numbers| {
            let modulus = UintRef::decode(numbers)?;
            UintRef::decode(numbers)?;
            let bytes = modulus.as_bytes();
            let unused = bytes
                .first()
                .map_or(0, |byte| byte.leading_zeros() as usize);
            Ok(bytes.len() * 8 - unused)
        })
    };
    // An unreadable key has no length that would do.
    Some(bits(key.subject_public_key.as_bytes()?).unwrap_or(0))
}

/// A version 1 list has no version field, which [`CertificateList`] requires,
/// and no extensions, neither its own nor in an entry (RFC 5280, 5.1.2).
fn revocation_list_v1(der: &[u8]) -> der::Result<CertificateList> {
    let mut reader = SliceReader::new(der)?;
    let list = reader.sequence(|list| {
        let tbs_cert_list = list.sequence(|tbs| {
            let tbs = TbsCertList {
                version: Version::V1,
                signature: AlgorithmIdentifier::decode(tbs)?,
                issuer: Name::decode(tbs)?,
                this_update: Time::decode(tbs)?,
                next_update: Option::decode(tbs)?,
                revoked_certificates: Option::<Vec<RevokedCert>>::decode(tbs)?,
                crl_extensions: None,
            };
            let mut entries = tbs.revoked_certificates.iter().flatten();
            if entries.any(|entry| entry.crl_entry_extensions.is_some()) {
                return Err(der::Error::from(Tag::Sequence.value_error()));
            }
            Ok(tbs)
        })?;
        Ok::<_, der::Error>(CertificateList {
            tbs_cert_list,
            signature_algorithm: AlgorithmIdentifier::decode(list)?,
            signature: BitString::decode(list)?,
        })
    })?;
    reader.finish()?;
    Ok(list)
}

fn revocation_list(der: &[u8], line: usize) -> Result<CertificateDates, ImportError> {
    let list = CertificateList::from_der(der)
        .or_else(|_| revocation_list_v1(der))
        .map_err(|_| invalid(line, "Invalid revocation list."))?;
    let from = list.tbs_cert_list.this_update.to_system_time();
    let until = list
        .tbs_cert_list
        .next_update
        .map(|time| time.to_system_time());
    if list.signature_algorithm != list.tbs_cert_list.signature
        || until.is_some_and(|until| from > until)
    {
        return Err(invalid(line, "Invalid revocation list."));
    }
    Ok(CertificateDates {
        line,
        from,
        until,
        revocation_list: true,
        short_key: false,
    })
}

/// Local material checks only. Trust paths, revocation and the remote server's
/// identity must still be verified by the engine during each connection.
pub(super) fn validate(
    blocks: &BTreeMap<String, (usize, Zeroizing<String>)>,
) -> Result<Vec<CertificateDates>, ImportError> {
    let mut dates = Vec::new();
    let mut client = None;
    for (name, (line, source)) in blocks {
        if name == "key" {
            continue;
        }
        let decoded = pem::decode(name, source, *line)?;
        for (index, pem) in decoded.iter().enumerate() {
            if name == "crl-verify" {
                dates.push(revocation_list(&pem.der, *line)?);
                continue;
            }
            let usage = if name == "ca" {
                Usage::ServerCa
            } else if index == 0 {
                Usage::Client
            } else {
                Usage::ClientCa
            };
            dates.push(certificate(&pem.der, *line, usage)?);
        }
        if name == "cert" {
            client = Some(decoded);
        }
    }
    if let Some(chain) = client {
        let (line, source) = blocks
            .get("key")
            .ok_or_else(|| invalid(1, "A client certificate requires its private key."))?;
        let keys = pem::decode("key", source, *line)?;
        let key = &keys[0];
        let private = match key.label {
            "PRIVATE KEY" => PrivateKeyDer::Pkcs8(key.der.as_slice().into()),
            "RSA PRIVATE KEY" => PrivateKeyDer::Pkcs1(key.der.as_slice().into()),
            "EC PRIVATE KEY" => PrivateKeyDer::Sec1(key.der.as_slice().into()),
            _ => unreachable!(),
        };
        let signer = any_supported_type(&private).map_err(|_| invalid(*line, "Invalid or unsupported private key. Use unencrypted RSA, P-256/P-384/P-521, or Ed25519 material."))?;
        if !matches!(
            signer.algorithm(),
            SignatureAlgorithm::RSA | SignatureAlgorithm::ECDSA | SignatureAlgorithm::ED25519
        ) {
            return Err(invalid(*line, "Unsupported private-key algorithm."));
        }
        // Compare encoded SubjectPublicKeyInfo exactly. rustls' keys_match()
        // reparses with webpki, which refuses X.509 v1 certificates such as the
        // client certificates older SoftEther/VPN Gate servers issue.
        let mismatch = || {
            invalid(
                *line,
                "The private key does not match the first client certificate, or its public-key encoding is unsupported.",
            )
        };
        let expected = Certificate::from_der(&chain[0].der)
            .and_then(|c| c.tbs_certificate().subject_public_key_info().to_der())
            .map_err(|_| mismatch())?;
        let derived = signer.public_key().ok_or_else(mismatch)?;
        if derived.as_ref() != expected.as_slice() {
            return Err(mismatch());
        }
    }
    Ok(dates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    /// A version 1 list has no version field to say that it may have extensions.
    #[test]
    fn a_version_1_revocation_list_has_no_extensions() {
        let source = include_str!("../../../../tests/fixtures/openvpn/v1.crl");
        let v1 = &pem::decode("crl-verify", source, 1).unwrap()[0];
        let crl_number = || {
            Some(vec![x509_cert::ext::Extension {
                extn_id: ObjectIdentifier::new_unwrap("2.5.29.20"),
                critical: false,
                extn_value: der::asn1::OctetString::new([2, 1, 1]).unwrap(),
            }])
        };
        // Encodes the list as version 2 and takes the version out.
        let accepted = |in_entry, in_list| {
            let mut list = revocation_list_v1(&v1.der).unwrap();
            list.tbs_cert_list.version = Version::V2;
            list.tbs_cert_list.crl_extensions = in_list;
            let revoked = list.tbs_cert_list.revoked_certificates.as_mut().unwrap();
            revoked[0].crl_entry_extensions = in_entry;
            let sequence = |contents: Vec<u8>| {
                der::Any::new(Tag::Sequence, contents)
                    .unwrap()
                    .to_der()
                    .unwrap()
            };
            let tbs = list.tbs_cert_list.to_der().unwrap();
            let tbs = der::Any::from_der(&tbs).unwrap();
            let mut body = sequence(tbs.value().strip_prefix(&[2, 1, 1]).unwrap().to_vec());
            body.extend(list.signature_algorithm.to_der().unwrap());
            body.extend(list.signature.to_der().unwrap());
            revocation_list(&sequence(body), 1).is_ok()
        };
        assert!(accepted(None, None));
        assert!(!accepted(crl_number(), None));
        assert!(!accepted(None, crl_number()));
    }

    #[test]
    fn validity_bounds_are_inclusive() {
        let from = UNIX_EPOCH + Duration::from_secs(1_893_456_000);
        let dates = CertificateDates {
            line: 1,
            from,
            until: Some(from + Duration::from_secs(1)),
            revocation_list: false,
            short_key: false,
        };
        assert!(dates.validate_at(from).is_ok());
        assert!(dates.validate_at(from + Duration::from_secs(1)).is_ok());
        assert!(dates.validate_at(from - Duration::from_secs(1)).is_err());
        assert!(dates.validate_at(from + Duration::from_secs(2)).is_err());
    }
}

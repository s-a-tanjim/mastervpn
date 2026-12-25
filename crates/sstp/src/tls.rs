//! TLS for SSTP: 1.2 or 1.3 with rustls' own suites, and a certificate that
//! is proven for the server's name on every connection.
use crate::binding::certificate_hash;
use rustls::{
    AlertDescription, CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName,
    Error, RootCertStore, SignatureScheme,
    client::{
        Resumption, WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_name,
    },
    crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
};
use std::sync::Arc;

/// What vouches for the server's certificate. The certificate must name the
/// server either way.
pub enum Trust {
    /// DER certificates of authorities it must chain to.
    Authorities(Vec<Vec<u8>>),
    /// The SHA-256 of the one certificate accepted, in place of a chain. Its
    /// dates are not looked at: the user chose this very certificate.
    Certificate([u8; 32]),
    /// The system decides, where it does not hand out its authorities (iOS).
    System(Arc<dyn SystemTrust>),
}

/// A system's own check of a server's certificate chain.
pub trait SystemTrust: std::fmt::Debug + Send + Sync {
    /// Whether the system's trusted authorities vouch for `chain`, DER with
    /// the server's own certificate first, as that of the server `name`.
    fn vouches(&self, chain: &[&[u8]], name: &str) -> bool;
}

/// The settings for one connection. Nothing is resumed: every connection
/// proves the certificate its crypto binding signs.
pub fn config(trust: Trust) -> Result<Arc<ClientConfig>, Error> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier: Arc<dyn ServerCertVerifier> = match trust {
        Trust::Authorities(authorities) => {
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(authorities.into_iter().map(CertificateDer::from));
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|error| Error::General(error.to_string()))?
        }
        Trust::Certificate(hash) => Arc::new(Named {
            accepted: Accepted::Pin(hash),
            provider: provider.clone(),
        }),
        Trust::System(system) => Arc::new(Named {
            accepted: Accepted::By(system),
            provider: provider.clone(),
        }),
    };
    // `dangerous` is rustls' word for any verifier passed in: one is its own
    // WebPKI verifier, and the other takes a pin, which is stricter than a
    // chain, or the system's word for the chain.
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

/// The name, or address, the certificate must carry.
pub fn server_name(host: &str) -> Option<ServerName<'static>> {
    ServerName::try_from(host.to_owned()).ok()
}

#[derive(Debug)]
enum Accepted {
    Pin([u8; 32]),
    By(Arc<dyn SystemTrust>),
}

/// Checks that an accepted certificate names the server and that the server
/// holds its key.
#[derive(Debug)]
struct Named {
    accepted: Accepted,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Named {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if let Accepted::Pin(hash) = self.accepted
            && certificate_hash(certificate) != hash
        {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        verify_server_name(&ParsedCertificate::try_from(certificate)?, name)?;
        if let Accepted::By(system) = &self.accepted {
            let chain: Vec<&[u8]> = std::iter::once(certificate)
                .chain(intermediates)
                .map(AsRef::as_ref)
                .collect();
            if !system.vouches(&chain, &name.to_str()) {
                return Err(CertificateError::UnknownIssuer.into());
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        None
    }
}

/// Why a TLS connection failed, without any text from the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsFailure {
    Certificate(&'static str),
    /// No common version or cipher suite.
    Incompatible,
    Broken,
}

pub fn failure(error: &Error) -> TlsFailure {
    match error {
        Error::InvalidCertificate(reason) => TlsFailure::Certificate(match reason {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => "it has expired",
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                "it is not valid yet"
            }
            CertificateError::UnknownIssuer => "no trusted authority vouches for it",
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                "it names another server"
            }
            CertificateError::ApplicationVerificationFailure => "it is not the pinned one",
            _ => "it is not acceptable",
        }),
        Error::NoCertificatesPresented => TlsFailure::Certificate("there is none"),
        Error::PeerIncompatible(_)
        | Error::AlertReceived(
            AlertDescription::HandshakeFailure
            | AlertDescription::ProtocolVersion
            | AlertDescription::InsufficientSecurity,
        ) => TlsFailure::Incompatible,
        _ => TlsFailure::Broken,
    }
}

impl std::fmt::Display for TlsFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Certificate(reason) => {
                write!(formatter, "the server's certificate was refused: {reason}")
            }
            Self::Incompatible => write!(
                formatter,
                "the server shares no TLS 1.2 or 1.3 cipher suite"
            ),
            Self::Broken => write!(formatter, "the TLS connection failed"),
        }
    }
}

#[cfg(test)]
mod tests;

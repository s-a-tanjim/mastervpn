//! iOS's own check of a server's certificate. It has no list of its
//! authorities to ask for, so it judges each chain itself.
use mastervpn_service::mobile::SystemTrust;
use security_framework::{
    certificate::SecCertificate, policy::SecPolicy, secure_transport::SslProtocolSide, trust,
};

/// The policy for TLS servers that every app of the system gets by default:
/// Apple's authorities, and those that the user or an administrator installed
/// and turned full trust on for.
#[derive(Debug)]
pub(super) struct SecTrust;

impl SystemTrust for SecTrust {
    fn vouches(&self, chain: &[&[u8]], name: &str) -> bool {
        judge(chain, name).unwrap_or(false)
    }
}

fn judge(chain: &[&[u8]], name: &str) -> security_framework::base::Result<bool> {
    let chain = chain
        .iter()
        .map(|certificate| SecCertificate::from_der(certificate))
        .collect::<Result<Vec<_>, _>>()?;
    let policy = SecPolicy::create_ssl(SslProtocolSide::SERVER, Some(name));
    let mut trust = trust::SecTrust::create_with_certificates(&chain, &[policy])?;
    // The VPN blocks at this time, so a missing issuer cannot be fetched. The
    // server has to send it, as on a desktop.
    trust.set_network_fetch_allowed(false)?;
    Ok(trust.evaluate_with_error().is_ok())
}

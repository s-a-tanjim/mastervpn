//! strongSwan's `.sswan` profile files (the format of its Android and macOS
//! apps), turned into a MasterVPN document. Only username/password IKEv2
//! profiles map onto this app's model; the rest are refused with a reason.
use super::{Document, FORMAT, Ikev2Auth, Ikev2Document, RemoteProtocol, VERSION};
use crate::config::{ImportError, MAX_PROFILE_BYTES};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use zeroize::Zeroizing;

fn error(message: &str) -> ImportError {
    ImportError::new(message)
}

#[derive(Deserialize)]
struct Sswan {
    #[serde(rename = "type")]
    kind: String,
    remote: Remote,
    #[serde(default)]
    local: Option<Local>,
    #[serde(default, rename = "ike-proposal")]
    ike_proposal: Option<String>,
    #[serde(default, rename = "esp-proposal")]
    esp_proposal: Option<String>,
    #[serde(default, rename = "dns-servers")]
    dns_servers: Option<String>,
    #[serde(default)]
    mtu: Option<u16>,
}

#[derive(Deserialize)]
struct Remote {
    addr: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    id: Option<String>,
    /// Base64 DER of the certificate to trust for the server.
    #[serde(default)]
    cert: Option<String>,
}

#[derive(Deserialize)]
struct Local {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    p12: Option<serde::de::IgnoredAny>,
}

fn list(value: Option<String>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split([',', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A canonical MasterVPN document from `.sswan` JSON. The result still goes
/// through [`super::RemoteAccessProfile::from_document`].
pub fn from_sswan(text: &str) -> Result<Document, ImportError> {
    if text.len() > MAX_PROFILE_BYTES {
        return Err(error("The profile is too large."));
    }
    let sswan: Sswan = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|_| error("This is not a strongSwan .sswan profile."))?;
    match sswan.kind.as_str() {
        "ikev2-eap" => {}
        "ikev2-cert" | "ikev2-cert-eap" | "ikev2-eap-tls" => {
            return Err(error(
                "This .sswan profile signs in with a PKCS#12 certificate. Add it manually with the certificate and key as PEM.",
            ));
        }
        _ => return Err(error("This .sswan profile type is not supported.")),
    }
    if sswan
        .local
        .as_ref()
        .is_some_and(|local| local.p12.is_some())
    {
        return Err(error(
            "This .sswan profile carries a PKCS#12 certificate. Add it manually with the certificate and key as PEM.",
        ));
    }
    if sswan.remote.port.is_some_and(|port| port != 500) {
        return Err(error("Only IKEv2 servers on port 500 are supported."));
    }
    let ca_certificates = match sswan.remote.cert {
        Some(encoded) => {
            let der = STANDARD
                .decode(encoded.trim())
                .map_err(|_| error("The .sswan server certificate is not valid base64."))?;
            let body = STANDARD.encode(der);
            let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
            for chunk in body.as_bytes().chunks(64) {
                pem.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
                pem.push('\n');
            }
            pem.push_str("-----END CERTIFICATE-----\n");
            vec![pem]
        }
        None => vec![],
    };
    Ok(Document {
        format: FORMAT.into(),
        version: VERSION,
        protocol: RemoteProtocol::Ikev2,
        server: sswan.remote.addr,
        dns_servers: list(sswan.dns_servers),
        mtu: sswan.mtu,
        legacy_crypto: false,
        ikev2: Some(Ikev2Document {
            auth: Ikev2Auth::EapMschapv2,
            remote_id: sswan.remote.id,
            local_id: sswan.local.and_then(|local| local.id),
            ca_certificates,
            client_certificate: None,
            client_key: None::<Zeroizing<String>>,
            psk: None,
            ike_proposals: list(sswan.ike_proposal),
            esp_proposals: list(sswan.esp_proposal),
        }),
        l2tp: None,
        sstp: None,
        openconnect: None,
    })
}

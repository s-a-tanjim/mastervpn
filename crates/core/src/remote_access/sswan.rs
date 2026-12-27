//! strongSwan's `.sswan` profile files (the format of its Android and macOS
//! apps), turned into a MasterVPN document. Only username/password IKEv2
//! profiles map onto this app's model; the rest are refused with a reason. A
//! setting that asks for a stricter server check than the engines make, and one
//! this importer does not know, is refused by name; one that only concerns
//! routing or comfort is left out and shown to the user.
use super::{Document, FORMAT, Ikev2Auth, Ikev2Document, RemoteProtocol, VERSION};
use crate::config::{ImportError, MAX_PROFILE_BYTES};
use crate::model::IgnoredOption;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, de::IgnoredAny};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

fn error(message: impl Into<String>) -> ImportError {
    ImportError::new(message)
}

/// The settings of an object that its fields do not name.
type Others = BTreeMap<String, IgnoredAny>;

#[derive(Deserialize)]
struct Sswan {
    #[serde(rename = "type")]
    kind: String,
    /// The profile's own name and ID in strongSwan's app: MasterVPN names it.
    #[serde(default, rename = "uuid")]
    _uuid: IgnoredAny,
    #[serde(default, rename = "name")]
    _name: IgnoredAny,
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
    #[serde(flatten)]
    others: Others,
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
    #[serde(default)]
    revocation: Option<Revocation>,
    #[serde(flatten)]
    others: Others,
}

/// How the server certificate's revocation is checked. charon has no way to
/// fetch a CRL or an OCSP answer here, so MasterVPN promises no such check.
#[derive(Deserialize)]
struct Revocation {
    #[serde(default)]
    crl: Option<bool>,
    #[serde(default)]
    ocsp: Option<bool>,
    #[serde(default)]
    strict: Option<bool>,
    #[serde(flatten)]
    others: Others,
}

#[derive(Deserialize)]
struct Local {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    p12: Option<IgnoredAny>,
    #[serde(flatten)]
    others: Others,
}

/// Settings an import leaves out, by their place in the file, and why.
const IGNORED: &[(&str, &str)] = &[
    ("apps", CHOOSE_TRAFFIC),
    ("excluded-apps", CHOOSE_TRAFFIC),
    ("split-tunneling", CHOOSE_TRAFFIC),
    ("proxy", "The system's proxy settings are kept"),
    ("nat-keepalive", "The engine default is used"),
    ("ipv6-transport", "The server's address decides"),
    ("local.eap_id", "Entered when you connect"),
    ("local.shared_secret", "Entered when you connect"),
    ("local.rsa-pss", "Certificate sign-in only"),
    ("remote.certreq", "The engine default is used"),
    ("remote.revocation.crl", NOT_CHECKED),
    ("remote.revocation.ocsp", NOT_CHECKED),
];
const CHOOSE_TRAFFIC: &str = "You choose the traffic when you connect";
const NOT_CHECKED: &str = "Revocation is not checked";

/// The longest unknown name repeated to the user.
const MAX_NAME: usize = 32;

/// Notes the settings of `section` in `others`, or refuses one it does not know.
fn leave_out(
    section: &str,
    others: &Others,
    ignored: &mut Vec<IgnoredOption>,
) -> Result<(), ImportError> {
    for key in others.keys() {
        let name = format!("{section}{key}");
        let known = IGNORED.iter().find(|(option, _)| *option == name);
        let Some((option, reason)) = known else {
            // The file's own text: only what looks like a setting's name.
            let plain = key.len() <= MAX_NAME
                && !key.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b));
            return Err(error(if plain {
                format!("This .sswan profile has a setting that is not supported: {name}.")
            } else {
                "This .sswan profile has a setting that is not supported.".into()
            }));
        };
        ignored.push(IgnoredOption {
            option: (*option).into(),
            reason: (*reason).into(),
        });
    }
    Ok(())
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

/// A canonical MasterVPN document from `.sswan` JSON, and the settings it
/// leaves out. The result still goes through
/// [`super::RemoteAccessProfile::from_document`].
pub(super) fn read(text: &str) -> Result<(Document, Vec<IgnoredOption>), ImportError> {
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
    let mut ignored = Vec::new();
    leave_out("", &sswan.others, &mut ignored)?;
    if let Some(local) = &sswan.local {
        leave_out("local.", &local.others, &mut ignored)?;
    }
    leave_out("remote.", &sswan.remote.others, &mut ignored)?;
    if let Some(mut revocation) = sswan.remote.revocation {
        for (key, value) in [
            ("strict", revocation.strict),
            ("crl", revocation.crl),
            ("ocsp", revocation.ocsp),
        ] {
            if value == Some(true) {
                return Err(error(format!(
                    "This .sswan profile requires remote.revocation.{key}, but MasterVPN does not check revocation for IKEv2."
                )));
            }
        }
        for (key, value) in [("crl", revocation.crl), ("ocsp", revocation.ocsp)] {
            if value.is_some() {
                revocation.others.insert(key.into(), IgnoredAny);
            }
        }
        leave_out("remote.revocation.", &revocation.others, &mut ignored)?;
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
    let document = Document {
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
    };
    Ok((document, ignored))
}

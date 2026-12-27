//! What an IKEv2 profile asks of Android's own client
//! (`android.net.ipsec.ike`). Everything the client would leave out or replace
//! refuses the profile, with the reason the user reads.
use super::{Ikev2Auth, RemoteAccessProfile, pem};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `Ikev2VpnProfile.Builder.setMaxMtu` takes no less.
pub const MIN_MTU: u16 = 1280;
/// Many servers take one selector only, and each is a line of the server's
/// policy: a bound of ours, not of Android's.
pub const MAX_SELECTORS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Cipher {
    AesCbc,
    AesCtr,
    AesGcm8,
    AesGcm12,
    AesGcm16,
    /// Has one length of key, written as 0.
    Chacha20Poly1305,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Integrity {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    AesXcbc,
    AesCmac,
}

/// The pseudorandom functions have the same names.
pub type Prf = Integrity;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Group {
    Modp1536,
    Modp2048,
    Modp3072,
    Modp4096,
    Curve25519,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IkeProposal {
    /// With the length of the key in bits.
    pub encryption: Vec<(Cipher, u16)>,
    /// Empty for ciphers that prove their data whole.
    pub integrity: Vec<Integrity>,
    pub prf: Vec<Prf>,
    pub groups: Vec<Group>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EspProposal {
    pub encryption: Vec<(Cipher, u16)>,
    pub integrity: Vec<Integrity>,
    /// For new keys of their own (perfect forward secrecy).
    pub groups: Vec<Group>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposals {
    pub ike: Vec<IkeProposal>,
    pub esp: Vec<EspProposal>,
}

/// An IKE identity in the form that is sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum Identity {
    Name(String),
    Address(IpAddr),
    Email(String),
    /// Text that none of the others can hold.
    KeyId(String),
}

/// A traffic selector: from the first address to the last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    pub first: IpAddr,
    pub last: IpAddr,
}

const ALGORITHMS_REFUSED: &str = "Android cannot use an algorithm this IKEv2 profile lists.";

/// Why Android's client cannot run this IKEv2 profile as it is written.
pub(super) fn refusal(profile: &RemoteAccessProfile) -> Option<&'static str> {
    let ikev2 = profile.ikev2()?;
    if ikev2.auth == Ikev2Auth::Certificate {
        return Some("MasterVPN has no certificate sign-in for IKEv2 on Android.");
    }
    match profile.ca_certificates() {
        [] => {}
        // The key proves the server, and Android would never look at the CA.
        _ if ikev2.auth == Ikev2Auth::Psk => {
            return Some("Android checks no CA certificate with a pre-shared key.");
        }
        [authority] => {
            if pem::check_authority(authority).is_err() {
                return Some("This certificate cannot be used as a CA.");
            }
        }
        _ => return Some("Android takes one CA certificate for IKEv2."),
    }
    if profile.document.legacy_crypto {
        return Some("Legacy algorithms are not offered for IKEv2 on Android.");
    }
    if !profile.dns_servers().is_empty() {
        return Some("Android uses only the DNS servers an IKEv2 server assigns.");
    }
    if profile.mtu().is_some_and(|mtu| mtu < MIN_MTU) {
        return Some("Android needs an MTU of at least 1280 for IKEv2.");
    }
    remote_id(profile)
        .map(drop)
        .and_then(|()| local_id(profile, "").map(drop))
        .and_then(|()| proposals(profile).map(drop))
        .err()
}

/// What the server must prove. Never empty and never "any": Android compares
/// the certificate with it.
pub fn remote_id(profile: &RemoteAccessProfile) -> Result<Identity, &'static str> {
    let identity = profile.remote_identity();
    let identity = identity.trim().trim_end_matches('.');
    if let Ok(address) = identity.parse() {
        return Ok(Identity::Address(address));
    }
    if super::dns_name(identity) {
        Ok(Identity::Name(identity.into()))
    } else {
        Err("Android needs the server identity to be a name or an address.")
    }
}

/// Who the client says it is, as strongSwan reads the same text on a desktop:
/// the profile's, else the username. `None` where neither names one; the
/// device's address then stands in.
pub fn local_id(
    profile: &RemoteAccessProfile,
    username: &str,
) -> Result<Option<Identity>, &'static str> {
    let own = profile.ikev2().and_then(|ikev2| ikev2.local_id.as_deref());
    if let Some(own) = own {
        // Typed and encoded forms, wildcards and certificate subjects.
        let special = own.starts_with(['@', '%', '{']) || own.contains(['=', '#', '*']);
        let typed = own.contains(':') && own.parse::<IpAddr>().is_err();
        if special || typed {
            return Err("Android needs the client identity to be a name, an address or an email.");
        }
    }
    let text = own.unwrap_or(username).trim();
    Ok((!text.is_empty()).then(|| identity(text)))
}

fn identity(text: &str) -> Identity {
    if let Ok(address) = text.parse() {
        Identity::Address(address)
    } else if !text.is_ascii() {
        Identity::KeyId(text.into())
    } else if text.contains('@') {
        Identity::Email(text.into())
    } else {
        Identity::Name(text.into())
    }
}

/// The profile's proposals, or the desktops' without those of the NIST curves,
/// which Android's client does not have.
pub fn proposals(profile: &RemoteAccessProfile) -> Result<Proposals, &'static str> {
    let ikev2 = profile.ikev2().ok_or(ALGORITHMS_REFUSED)?;
    let ike = if ikev2.ike_proposals.is_empty() {
        super::IKEV2_PROPOSALS
            .iter()
            .filter_map(|proposal| ike_proposal(proposal).ok())
            .collect()
    } else {
        translate(&ikev2.ike_proposals, ike_proposal)?
    };
    let esp = if ikev2.esp_proposals.is_empty() {
        super::IKEV2_ESP_PROPOSALS
            .iter()
            .filter_map(|proposal| esp_proposal(proposal).ok())
            .collect()
    } else {
        translate(&ikev2.esp_proposals, esp_proposal)?
    };
    Ok(Proposals { ike, esp })
}

fn translate<T>(
    proposals: &[String],
    translate: fn(&str) -> Result<T, &'static str>,
) -> Result<Vec<T>, &'static str> {
    proposals
        .iter()
        .map(|proposal| translate(proposal))
        .collect()
}

#[derive(Default)]
struct Parts {
    encryption: Vec<(Cipher, u16)>,
    integrity: Vec<Integrity>,
    prf: Vec<Prf>,
    groups: Vec<Group>,
}

impl Parts {
    fn read(proposal: &str) -> Result<Self, &'static str> {
        let mut parts = Self::default();
        for token in proposal.split('-') {
            if let Some(cipher) = cipher(token) {
                parts.encryption.push(cipher);
            } else if let Some(integrity) = integrity(token) {
                parts.integrity.push(integrity);
            } else if let Some(prf) = token.strip_prefix("prf").and_then(integrity) {
                parts.prf.push(prf);
            } else if let Some(group) = group(token) {
                parts.groups.push(group);
            } else if token != "noesn" {
                // Android never offers extended sequence numbers.
                return Err(ALGORITHMS_REFUSED);
            }
        }
        Ok(parts)
    }

    /// Whether the ciphers need no integrity algorithm. The parser of profiles
    /// lets no proposal mix both kinds.
    fn combined(&self) -> bool {
        !self
            .encryption
            .iter()
            .any(|(cipher, _)| matches!(cipher, Cipher::AesCbc | Cipher::AesCtr))
    }
}

/// strongSwan takes the integrity algorithms for the pseudorandom functions
/// where a proposal names none.
fn ike_proposal(proposal: &str) -> Result<IkeProposal, &'static str> {
    let parts = Parts::read(proposal)?;
    let combined = parts.combined();
    if combined && !parts.prf.is_empty() && !parts.integrity.is_empty() {
        return Err(ALGORITHMS_REFUSED);
    }
    Ok(IkeProposal {
        prf: if parts.prf.is_empty() {
            parts.integrity.clone()
        } else {
            parts.prf
        },
        integrity: if combined {
            Vec::new()
        } else {
            parts.integrity
        },
        encryption: parts.encryption,
        groups: parts.groups,
    })
}

fn esp_proposal(proposal: &str) -> Result<EspProposal, &'static str> {
    let parts = Parts::read(proposal)?;
    // Neither has a use there.
    if !parts.prf.is_empty() || (parts.combined() && !parts.integrity.is_empty()) {
        return Err(ALGORITHMS_REFUSED);
    }
    Ok(EspProposal {
        encryption: parts.encryption,
        integrity: parts.integrity,
        groups: parts.groups,
    })
}

fn cipher(token: &str) -> Option<(Cipher, u16)> {
    if token == "chacha20poly1305" {
        return Some((Cipher::Chacha20Poly1305, 0));
    }
    let rest = token.strip_prefix("aes")?;
    let (bits, mode) = match rest.get(..3) {
        Some("128") => (128, &rest[3..]),
        Some("192") => (192, &rest[3..]),
        Some("256") => (256, &rest[3..]),
        _ => (128, rest),
    };
    let cipher = match mode {
        "" => Cipher::AesCbc,
        "ctr" => Cipher::AesCtr,
        // strongSwan has each length in bytes and in bits.
        "gcm8" | "gcm64" => Cipher::AesGcm8,
        "gcm12" | "gcm96" => Cipher::AesGcm12,
        "gcm16" | "gcm128" | "gcm" => Cipher::AesGcm16,
        _ => return None,
    };
    Some((cipher, bits))
}

fn integrity(token: &str) -> Option<Integrity> {
    Some(match token {
        "sha" | "sha1" => Integrity::Sha1,
        "sha256" => Integrity::Sha256,
        "sha384" => Integrity::Sha384,
        "sha512" => Integrity::Sha512,
        "aesxcbc" => Integrity::AesXcbc,
        "aescmac" => Integrity::AesCmac,
        _ => return None,
    })
}

fn group(token: &str) -> Option<Group> {
    Some(match token {
        "modp1536" => Group::Modp1536,
        "modp2048" => Group::Modp2048,
        "modp3072" => Group::Modp3072,
        "modp4096" => Group::Modp4096,
        "curve25519" | "x25519" => Group::Curve25519,
        _ => return None,
    })
}

/// The fewest selectors that hold exactly these networks: neighbours become one
/// range. `None` for more than [`MAX_SELECTORS`], or for no network.
pub fn selectors(networks: &[IpNet]) -> Option<Vec<Selector>> {
    let mut networks = networks.to_vec();
    networks.sort_by_key(|network| (network.addr().is_ipv6(), network.network()));
    let mut selectors: Vec<Selector> = Vec::new();
    for network in networks {
        let (first, last) = (network.network(), network.broadcast());
        match selectors.last_mut() {
            Some(before) if reaches(before.last, first) => before.last = before.last.max(last),
            _ => selectors.push(Selector { first, last }),
        }
    }
    (1..=MAX_SELECTORS)
        .contains(&selectors.len())
        .then_some(selectors)
}

/// Whether nothing lies between a range that ends with `last` and one that
/// begins with `first`.
fn reaches(last: IpAddr, first: IpAddr) -> bool {
    match (last, first) {
        (IpAddr::V4(last), IpAddr::V4(first)) => {
            let next = u32::from(last).checked_add(1);
            next.is_none_or(|next| first <= Ipv4Addr::from(next))
        }
        (IpAddr::V6(last), IpAddr::V6(first)) => {
            let next = u128::from(last).checked_add(1);
            next.is_none_or(|next| first <= Ipv6Addr::from(next))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;

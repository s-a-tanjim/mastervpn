//! MS-CHAPv2 (RFC 2759): the client's response and the check of the
//! server's authenticator response. MD4 and DES are broken; they are what the
//! protocol requires, and PPTP is offered only as insecure.
use des::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use md4::{Digest as _, Md4};
use sha1::Sha1;
use zeroize::Zeroizing;

const MAGIC1: &[u8] = b"Magic server to client signing constant";
const MAGIC2: &[u8] = b"Pad to make it do more than one iteration";

/// The longest password and user name accepted, in characters.
pub const MAX_CREDENTIAL: usize = 256;

/// MD4 of the password as UTF-16LE.
pub fn password_hash(password: &str) -> Zeroizing<[u8; 16]> {
    let mut unicode = Zeroizing::new(Vec::with_capacity(password.len() * 2));
    for unit in password.encode_utf16() {
        unicode.extend_from_slice(&unit.to_le_bytes());
    }
    let mut hash = Zeroizing::new([0u8; 16]);
    hash.copy_from_slice(&Md4::digest(unicode.as_slice()));
    hash
}

pub fn password_hash_hash(hash: &[u8; 16]) -> Zeroizing<[u8; 16]> {
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&Md4::digest(hash));
    out
}

/// The first 8 bytes of SHA1(peer challenge, authenticator challenge, name).
pub fn challenge_hash(peer: &[u8; 16], authenticator: &[u8; 16], username: &str) -> [u8; 8] {
    let mut sha = Sha1::new();
    sha.update(peer);
    sha.update(authenticator);
    sha.update(username.as_bytes());
    let digest = sha.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// Spreads 7 key bytes over 8, leaving each byte's low (parity) bit clear.
fn des_key(seven: &[u8]) -> [u8; 8] {
    let mut bits = 0u64;
    for byte in seven {
        bits = (bits << 8) | u64::from(*byte);
    }
    let mut key = [0u8; 8];
    for (index, slot) in key.iter_mut().enumerate() {
        *slot = (((bits >> (49 - 7 * index)) & 0x7f) as u8) << 1;
    }
    key
}

fn des_encrypt(seven: &[u8], clear: &[u8; 8]) -> [u8; 8] {
    let cipher = des::Des::new_from_slice(&des_key(seven)).expect("8-byte key");
    let mut block = GenericArray::clone_from_slice(clear);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 8];
    out.copy_from_slice(&block);
    out
}

/// The 24-byte NT-Response: the challenge hash encrypted under three DES keys
/// cut from the zero-padded password hash.
pub fn nt_response(challenge: &[u8; 8], hash: &[u8; 16]) -> [u8; 24] {
    let mut padded = Zeroizing::new([0u8; 21]);
    padded[..16].copy_from_slice(hash);
    let mut out = [0u8; 24];
    for part in 0..3 {
        out[part * 8..part * 8 + 8]
            .copy_from_slice(&des_encrypt(&padded[part * 7..part * 7 + 7], challenge));
    }
    out
}

/// The 20-byte authenticator response the server must prove (`S=` in hex).
pub fn authenticator_response(
    hash: &[u8; 16],
    nt_response: &[u8; 24],
    challenge: &[u8; 8],
) -> [u8; 20] {
    let hash_hash = password_hash_hash(hash);
    let mut sha = Sha1::new();
    sha.update(hash_hash.as_slice());
    sha.update(nt_response);
    sha.update(MAGIC1);
    let digest = sha.finalize();
    let mut sha = Sha1::new();
    sha.update(digest);
    sha.update(challenge);
    sha.update(MAGIC2);
    let mut out = [0u8; 20];
    out.copy_from_slice(&sha.finalize());
    out
}

/// What the client computes for one challenge.
pub struct Answer {
    pub nt_response: [u8; 24],
    /// The authenticator response the server must send back.
    pub expected: [u8; 20],
    pub hash: Zeroizing<[u8; 16]>,
}

pub fn answer(username: &str, password: &str, authenticator: &[u8; 16], peer: &[u8; 16]) -> Answer {
    let hash = password_hash(password);
    let challenge = challenge_hash(peer, authenticator, username);
    let nt_response = nt_response(&challenge, &hash);
    let expected = authenticator_response(&hash, &nt_response, &challenge);
    Answer {
        nt_response,
        expected,
        hash,
    }
}

/// Whether a Success message proves the server knew the password: it must
/// start with `S=` and 40 hex digits equal to `expected`, compared in full.
pub fn success_proves(message: &[u8], expected: &[u8; 20]) -> bool {
    let Some(hex) = message.strip_prefix(b"S=") else {
        return false;
    };
    if hex.len() < 40 || (hex.len() > 40 && hex[40] != b' ') {
        return false;
    }
    let mut difference = 0u8;
    for (index, byte) in expected.iter().enumerate() {
        match (nibble(hex[index * 2]), nibble(hex[index * 2 + 1])) {
            (Some(high), Some(low)) => difference |= ((high << 4) | low) ^ byte,
            _ => return false,
        }
    }
    difference == 0
}

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// `S=` and the response in upper-case hex, as a server sends it.
pub fn success_message(response: &[u8; 20]) -> Vec<u8> {
    let mut text = b"S=".to_vec();
    for byte in response {
        text.extend_from_slice(format!("{byte:02X}").as_bytes());
    }
    text
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| (nibble(pair[0]).unwrap() << 4) | nibble(pair[1]).unwrap())
            .collect()
    }

    pub(crate) const AUTHENTICATOR: &str = "5B5D7C7D7B3F2F3E3C2C602132262628";
    pub(crate) const PEER: &str = "21402324255E262A28295F2B3A337C7E";

    /// RFC 2759 section 9.2.
    #[test]
    fn the_rfc_2759_example_is_reproduced() {
        let authenticator: [u8; 16] = hex(AUTHENTICATOR).try_into().unwrap();
        let peer: [u8; 16] = hex(PEER).try_into().unwrap();
        let challenge = challenge_hash(&peer, &authenticator, "User");
        assert_eq!(challenge.to_vec(), hex("D02E4386BCE91226"));
        let hash = password_hash("clientPass");
        assert_eq!(hash.to_vec(), hex("44EBBA8D5312B8D611474411F56989AE"));
        let response = nt_response(&challenge, &hash);
        assert_eq!(
            response.to_vec(),
            hex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
        );
        assert_eq!(
            password_hash_hash(&hash).to_vec(),
            hex("41C00C584BD2D91C4017A2A12FA59F3F")
        );
        let proof = authenticator_response(&hash, &response, &challenge);
        assert_eq!(
            success_message(&proof),
            b"S=407A5589115FD0D6209F510FE9C04566932CDA56".to_vec()
        );
        let answer = answer("User", "clientPass", &authenticator, &peer);
        assert_eq!(answer.nt_response, response);
        assert!(success_proves(
            b"S=407A5589115FD0D6209F510FE9C04566932CDA56 M=Access granted",
            &answer.expected
        ));
        assert!(success_proves(
            b"S=407a5589115fd0d6209f510fe9c04566932cda56",
            &answer.expected
        ));
    }

    #[test]
    fn a_forged_or_malformed_success_is_refused() {
        let expected = [0x40u8; 20];
        let good = success_message(&expected);
        assert!(success_proves(&good, &expected));
        let mut forged = good.clone();
        forged[41] = b'1';
        assert!(!success_proves(&forged, &expected));
        for bad in [
            &b""[..],
            b"S=",
            b"M=Access granted",
            &good[..41],
            b"S=ZZ40404040404040404040404040404040404040",
        ] {
            assert!(!success_proves(bad, &expected));
        }
        let mut glued = good.clone();
        glued.push(b'0');
        assert!(!success_proves(&glued, &expected));
    }
}

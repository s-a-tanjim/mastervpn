//! The crypto binding ([MS-SSTP] 2.2.7, 2.2.11 and 3.2.5.2): the Call
//! Connected message, signed with a key only the two ends of the MS-CHAPv2
//! sign-in can compute, over the certificate this side saw.
//!
//! The Higher-Layer Authentication Key (3.2.5.2.4) of an MS-CHAPv2 client is
//! its MasterSendKey followed by its MasterReceiveKey, which is what
//! [`mastervpn_pptp::link::Ppp::binding_key`] returns. The specification
//! defines an all-zero key for a sign-in that yields none; there is no way to
//! ask for that here.
use aws_lc_rs::{digest, hmac};
use zeroize::Zeroizing;

/// CERT_HASH_PROTOCOL_SHA256. SHA-1 (bit 0) is never used.
pub const SHA256: u8 = 2;
const SEED: &[u8] = b"SSTP inner method derived CMK";
/// Header, type and count (8), attribute header (4), reserved and hash (4).
const NONCE: usize = 16;
const CERTIFICATE: usize = NONCE + 32;
const MAC: usize = CERTIFICATE + 32;
pub const CALL_CONNECTED: usize = MAC + 32;

pub fn certificate_hash(der: &[u8]) -> [u8; 32] {
    let mut hash = [0; 32];
    hash.copy_from_slice(digest::digest(&digest::SHA256, der).as_ref());
    hash
}

/// The Compound MAC key: the first block of the specification's PRF+, whose
/// output length, 32, is a little-endian 16-bit number.
fn compound_key(key: &[u8; 32]) -> hmac::Key {
    let mut input = Vec::with_capacity(SEED.len() + 3);
    input.extend_from_slice(SEED);
    input.extend_from_slice(&32u16.to_le_bytes());
    input.push(1);
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), &input);
    let mut compound = Zeroizing::new([0u8; 32]);
    compound.copy_from_slice(tag.as_ref());
    hmac::Key::new(hmac::HMAC_SHA256, compound.as_slice())
}

/// The whole Call Connected message. The MAC covers all of it with the MAC
/// field zeroed (3.2.5.2.3).
pub fn call_connected(
    key: &[u8; 32],
    nonce: &[u8; 32],
    certificate: &[u8; 32],
) -> [u8; CALL_CONNECTED] {
    let mut message = [0u8; CALL_CONNECTED];
    message[..NONCE].copy_from_slice(&[
        0x10, 0x01, 0x00, 0x70, 0x00, 0x04, 0x00, 0x01, 0x00, 0x03, 0x00, 0x68, 0, 0, 0, SHA256,
    ]);
    message[NONCE..CERTIFICATE].copy_from_slice(nonce);
    message[CERTIFICATE..MAC].copy_from_slice(certificate);
    let tag = hmac::sign(&compound_key(key), &message);
    message[MAC..].copy_from_slice(tag.as_ref());
    message
}

/// The server's check of a Call Connected message.
#[cfg(any(test, feature = "test-peer"))]
pub fn verify(message: &[u8], key: &[u8; 32], nonce: &[u8; 32], certificate: &[u8; 32]) -> bool {
    message == call_connected(key, nonce, certificate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// [MS-SSTP] section 4.7, the SHA-256 example.
    #[test]
    fn the_specifications_example_is_reproduced() {
        let key = hex("2A1BB40D55AB0F5EF32F06F2B3CC73C48FD3FAC41D7A1315A19228D9024CA164");
        let nonce = hex("412B489AEBD7ECC7D08966F26BE7CD72B231A0E9210D7C91B308862B0344C435");
        let certificate = hex("7993EF314C493DACE9F02D60E7E61C84B6690AAFE9D7AEEA92CBBE8AD599422D");
        let expected = hex("10 01 00 70 00 04 00 01 00 03 00 68 00 00 00 02
             41 2B 48 9A EB D7 EC C7 D0 89 66 F2 6B E7 CD 72
             B2 31 A0 E9 21 0D 7C 91 B3 08 86 2B 03 44 C4 35
             79 93 EF 31 4C 49 3D AC E9 F0 2D 60 E7 E6 1C 84
             B6 69 0A AF E9 D7 AE EA 92 CB BE 8A D5 99 42 2D
             52 A6 8E FD 8C FF BF 52 77 0B 8F 0F E8 EC 73 71
             65 83 AF 6D 61 1E B6 D1 79 B3 B2 08 40 98 54 49");
        let array = |bytes: &[u8]| <[u8; 32]>::try_from(bytes).unwrap();
        let message = call_connected(&array(&key), &array(&nonce), &array(&certificate));
        assert_eq!(message.to_vec(), expected);
    }
}

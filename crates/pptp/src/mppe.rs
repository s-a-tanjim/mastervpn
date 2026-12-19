//! MPPE (RFC 3078) with 128-bit keys from MS-CHAPv2 (RFC 3079), stateless
//! mode only: every packet has its own key, so a lost packet never stalls the
//! link and no CCP Reset exchange exists. RC4 has no integrity; a packet is
//! accepted only when it decrypts to a protocol this client handles, and the
//! receive key moves forward only then.
use rc4::{KeyInit, Rc4, StreamCipher, consts::U16};
use sha1::{Digest as _, Sha1};
use zeroize::{Zeroize, Zeroizing};

const MASTER_MAGIC: &[u8] = b"This is the MPPE Master Key";
const CLIENT_SEND: &[u8] =
    b"On the client side, this is the send key; on the server side, it is the receive key.";
const CLIENT_RECEIVE: &[u8] =
    b"On the client side, this is the receive key; on the server side, it is the send key.";
const PAD1: [u8; 40] = [0; 40];
const PAD2: [u8; 40] = [0xf2; 40];

/// The CCP option's bits (RFC 3078 section 2.1), big-endian on the wire.
pub const BIT_STATELESS: u32 = 0x0100_0000;
pub const BIT_128: u32 = 0x0000_0040;
pub const BIT_56: u32 = 0x0000_0080;
pub const BIT_40: u32 = 0x0000_0020;
pub const BIT_OBSOLETE: u32 = 0x0000_0010;
pub const BIT_MPPC: u32 = 0x0000_0001;
/// The only combination offered and accepted.
pub const SUPPORTED: u32 = BIT_STATELESS | BIT_128;

const FLUSHED: u8 = 0x80;
const COMPRESSED: u8 = 0x20;
const ENCRYPTED: u8 = 0x10;
const COUNT_SPACE: u16 = 0x1000;
/// The most packets a receive key skips ahead for one arriving packet.
const MAX_GAP: u16 = 256;

pub fn master_key(hash_hash: &[u8; 16], nt_response: &[u8; 24]) -> Zeroizing<[u8; 16]> {
    let mut sha = Sha1::new();
    sha.update(hash_hash);
    sha.update(nt_response);
    sha.update(MASTER_MAGIC);
    let mut key = Zeroizing::new([0u8; 16]);
    key.copy_from_slice(&sha.finalize()[..16]);
    key
}

/// The start key of one direction. The client's send key is the server's
/// receive key.
pub fn start_key(master: &[u8; 16], send: bool, server: bool) -> Zeroizing<[u8; 16]> {
    let magic = if send != server {
        CLIENT_SEND
    } else {
        CLIENT_RECEIVE
    };
    let mut sha = Sha1::new();
    sha.update(master);
    sha.update(PAD1);
    sha.update(magic);
    sha.update(PAD2);
    let mut key = Zeroizing::new([0u8; 16]);
    key.copy_from_slice(&sha.finalize()[..16]);
    key
}

fn interim(start: &[u8; 16], session: &[u8; 16]) -> Zeroizing<[u8; 16]> {
    let mut sha = Sha1::new();
    sha.update(start);
    sha.update(PAD1);
    sha.update(session);
    sha.update(PAD2);
    let mut key = Zeroizing::new([0u8; 16]);
    key.copy_from_slice(&sha.finalize()[..16]);
    key
}

fn rc4(key: &[u8; 16], data: &mut [u8]) {
    let mut cipher = Rc4::<U16>::new(key.into());
    cipher.apply_keystream(data);
}

/// One direction's keys and coherency count.
struct Direction {
    start: Zeroizing<[u8; 16]>,
    session: Zeroizing<[u8; 16]>,
    /// The count of the last packet sent or accepted.
    count: u16,
}

impl Direction {
    fn new(start: Zeroizing<[u8; 16]>) -> Self {
        let session = interim(&start, &start);
        Self {
            start,
            session,
            count: COUNT_SPACE - 1,
        }
    }

    /// RFC 3078 section 7.3: the next session key.
    fn next(&self, session: &[u8; 16]) -> Zeroizing<[u8; 16]> {
        let key = interim(&self.start, session);
        let mut next = Zeroizing::new(*key);
        rc4(&key, next.as_mut_slice());
        next
    }
}

/// Why a received packet was dropped. Drops are expected (loss, reordering,
/// spoofing) and never end the session by themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dropped {
    Malformed,
    /// Compressed (MPPC), or not marked encrypted and flushed.
    Unsupported,
    /// Late, repeated, or too far ahead.
    OutOfWindow,
    /// Decrypted to no protocol this client accepts: forged or corrupt.
    Undecryptable,
}

pub struct Mppe {
    send: Direction,
    receive: Direction,
}

impl Mppe {
    /// After MS-CHAPv2: the client's (`server` false) or the server's keys.
    pub fn new(hash_hash: &[u8; 16], nt_response: &[u8; 24], server: bool) -> Self {
        let master = master_key(hash_hash, nt_response);
        Self {
            send: Direction::new(start_key(&master, true, server)),
            receive: Direction::new(start_key(&master, false, server)),
        }
    }

    /// The protocol and payload of one PPP frame, encrypted with a fresh key.
    pub fn encrypt(&mut self, protocol: u16, payload: &[u8]) -> Vec<u8> {
        let send = &mut self.send;
        send.count = (send.count + 1) % COUNT_SPACE;
        send.session = send.next(&send.session);
        let mut packet = Vec::with_capacity(payload.len() + 4);
        packet.push(FLUSHED | ENCRYPTED | (send.count >> 8) as u8);
        packet.push(send.count as u8);
        packet.extend_from_slice(&protocol.to_be_bytes());
        packet.extend_from_slice(payload);
        rc4(&send.session, &mut packet[2..]);
        packet
    }

    /// The protocol and payload inside an MPPE packet. `accept` names the
    /// protocols the caller handles; anything else is treated as forged.
    pub fn decrypt(
        &mut self,
        packet: &[u8],
        accept: impl Fn(u16) -> bool,
    ) -> Result<(u16, Vec<u8>), Dropped> {
        if packet.len() < 4 {
            return Err(Dropped::Malformed);
        }
        let bits = packet[0] & 0xf0;
        if bits & COMPRESSED != 0 || bits & ENCRYPTED == 0 || bits & FLUSHED == 0 {
            return Err(Dropped::Unsupported);
        }
        let count = (u16::from(packet[0] & 0x0f) << 8) | u16::from(packet[1]);
        let gap = (count + COUNT_SPACE - self.receive.count) % COUNT_SPACE;
        if gap == 0 || gap > MAX_GAP {
            return Err(Dropped::OutOfWindow);
        }
        let mut session = Zeroizing::new(*self.receive.session);
        for _ in 0..gap {
            session = self.receive.next(&session);
        }
        let mut clear = packet[2..].to_vec();
        rc4(&session, &mut clear);
        // A one-byte protocol (PFC) is odd; the usual two-byte one is even in
        // its first byte (RFC 1661 section 2).
        let (protocol, offset) = if clear[0] & 1 == 1 {
            (u16::from(clear[0]), 1)
        } else {
            (u16::from_be_bytes([clear[0], clear[1]]), 2)
        };
        if protocol & 1 == 0 || !accept(protocol) {
            clear.zeroize();
            return Err(Dropped::Undecryptable);
        }
        self.receive.session = session;
        self.receive.count = count;
        clear.drain(..offset);
        Ok((protocol, clear))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mschapv2::{self, tests::hex};

    /// RFC 3079 section 3.5.3, 128-bit keys.
    #[test]
    fn the_rfc_3079_example_is_reproduced() {
        let hash_hash: [u8; 16] = hex("41C00C584BD2D91C4017A2A12FA59F3F").try_into().unwrap();
        let response: [u8; 24] = hex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
            .try_into()
            .unwrap();
        let master = master_key(&hash_hash, &response);
        assert_eq!(master.to_vec(), hex("FDECE3717A8C838CB388E527AE3CDD31"));
        // The example takes the server's side.
        let send = start_key(&master, true, true);
        assert_eq!(send.to_vec(), hex("8B7CDC149B993A1BA118CB153F56DCCB"));
        let direction = Direction::new(send);
        assert_eq!(
            direction.session.to_vec(),
            hex("405CB2247A7956E6E211007AE27B22D4")
        );
        // The server's receive key is the client's send key.
        assert_eq!(
            *start_key(&master, false, true),
            *start_key(&master, true, false)
        );
        assert_eq!(
            *start_key(&master, true, true),
            *start_key(&master, false, false)
        );
    }

    fn pair() -> (Mppe, Mppe) {
        let answer = mschapv2::answer("User", "clientPass", &[1; 16], &[2; 16]);
        let hash_hash = mschapv2::password_hash_hash(&answer.hash);
        (
            Mppe::new(&hash_hash, &answer.nt_response, false),
            Mppe::new(&hash_hash, &answer.nt_response, true),
        )
    }

    const IPV4: u16 = 0x0021;

    #[test]
    fn each_packet_has_its_own_key_and_survives_loss() {
        let (mut client, mut server) = pair();
        let first = client.encrypt(IPV4, b"first");
        let second = client.encrypt(IPV4, b"first");
        assert_ne!(first[2..], second[2..], "a fresh key per packet");
        assert_eq!(first[0] & 0xf0, 0x90);
        assert_eq!(
            server.decrypt(&first, |p| p == IPV4).unwrap(),
            (IPV4, b"first".to_vec())
        );
        // A lost packet: the next one still decrypts.
        let _lost = client.encrypt(IPV4, b"lost");
        let after = client.encrypt(IPV4, b"after");
        assert_eq!(server.decrypt(&after, |p| p == IPV4).unwrap().1, b"after");
        // Late and repeated packets are dropped.
        assert_eq!(
            server.decrypt(&second, |p| p == IPV4),
            Err(Dropped::OutOfWindow)
        );
        assert_eq!(
            server.decrypt(&after, |p| p == IPV4),
            Err(Dropped::OutOfWindow)
        );
        // And the other direction works too.
        let reply = server.encrypt(IPV4, b"reply");
        assert_eq!(client.decrypt(&reply, |p| p == IPV4).unwrap().1, b"reply");
    }

    #[test]
    fn the_count_wraps() {
        let (mut client, mut server) = pair();
        for round in 0..5000u32 {
            let packet = client.encrypt(IPV4, &round.to_be_bytes());
            assert_eq!(
                server.decrypt(&packet, |p| p == IPV4).unwrap().1,
                round.to_be_bytes()
            );
        }
    }

    #[test]
    fn forged_compressed_and_far_packets_leave_the_key_alone() {
        let (mut client, mut server) = pair();
        let good = client.encrypt(IPV4, b"good");
        // Same count, garbage body: refused, and the real one still works.
        let mut forged = good.clone();
        for byte in &mut forged[2..] {
            *byte ^= 0x5a;
        }
        assert!(server.decrypt(&forged, |p| p == IPV4).is_err());
        assert_eq!(server.decrypt(&good, |p| p == IPV4).unwrap().1, b"good");

        let mut far = client.encrypt(IPV4, b"x");
        far[0] = (far[0] & 0xf0) | 0x08;
        assert_eq!(
            server.decrypt(&far, |p| p == IPV4),
            Err(Dropped::OutOfWindow)
        );
        let mut compressed = client.encrypt(IPV4, b"x");
        compressed[0] |= COMPRESSED;
        assert_eq!(
            server.decrypt(&compressed, |p| p == IPV4),
            Err(Dropped::Unsupported)
        );
        let mut clear = client.encrypt(IPV4, b"x");
        clear[0] &= !ENCRYPTED;
        assert_eq!(
            server.decrypt(&clear, |p| p == IPV4),
            Err(Dropped::Unsupported)
        );
        for short in [&[][..], &[0x90], &[0x90, 0, 0]] {
            assert_eq!(
                server.decrypt(short, |p| p == IPV4),
                Err(Dropped::Malformed)
            );
        }
    }
}

//! The kernel's list of IPsec security associations over PF_KEY (RFC 2367,
//! with the numbers of macOS's `net/pfkeyv2.h`). `setkey -D` shows the same
//! list, but prints the keys.
use std::net::Ipv4Addr;

/// The protocol of a PF_KEY socket.
pub(crate) const VERSION: u8 = 2;
/// Above every message of a dump; its length counts in 64-bit words.
pub(crate) const MAX_MESSAGE: usize = 4096;

const DUMP: u8 = 10;
const ESP: u8 = 3;
const HEADER: usize = 16;
const NOT_FOUND: u8 = libc::ENOENT as u8;

const ASSOCIATION: u16 = 1;
const SOURCE: u16 = 5;
const DESTINATION: u16 = 6;
/// Usable: `MATURE`, and `DYING`, which is only due to be replaced.
const USABLE: [u8; 2] = [1, 2];
/// 3DES and AES-CBC, which need one of [`INTEGRITY`].
const CIPHERS: [u8; 2] = [2, 12];
/// AES-GCM and ChaCha20-Poly1305.
const AUTHENTICATED_CIPHERS: [u8; 2] = [13, 14];
/// HMAC with SHA-1, SHA-256, SHA-384 and SHA-512.
const INTEGRITY: [u8; 4] = [2, 6, 7, 8];
/// `AF_INET` of macOS, whatever system compiles this.
const IPV4: u8 = 2;

/// Asks for every ESP association; `process` marks the answers.
pub(crate) fn dump_request(process: u32) -> [u8; HEADER] {
    let mut message = [0; HEADER];
    message[..4].copy_from_slice(&[VERSION, DUMP, 0, ESP]);
    message[4..6].copy_from_slice(&((HEADER / 8) as u16).to_ne_bytes());
    message[12..].copy_from_slice(&process.to_ne_bytes());
    message
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Invalid {
    #[error("the kernel's list of IPsec associations is not valid")]
    Malformed,
    #[error("the kernel refused to list its IPsec associations (error {0})")]
    Refused(u8),
}

/// Which directions of the traffic with one server are protected.
pub(crate) struct Protection {
    server: Ipv4Addr,
    process: u32,
    outbound: bool,
    inbound: bool,
}

impl Protection {
    pub fn new(server: Ipv4Addr, process: u32) -> Self {
        Self {
            server,
            process,
            outbound: false,
            inbound: false,
        }
    }

    pub fn complete(&self) -> bool {
        self.outbound && self.inbound
    }

    /// Takes one message of the socket's; `true` after the last of the list.
    pub fn take(&mut self, message: &[u8]) -> Result<bool, Invalid> {
        let header: &[u8; HEADER] = message.first_chunk().ok_or(Invalid::Malformed)?;
        let word = |at: usize| u32::from_ne_bytes([0, 1, 2, 3].map(|byte| header[at + byte]));
        // The kernel also tells every socket of what others change.
        if header[1] != DUMP || word(12) != self.process {
            return Ok(false);
        }
        match header[2] {
            0 => {}
            NOT_FOUND => return Ok(true),
            error => return Err(Invalid::Refused(error)),
        }
        let length = usize::from(u16::from_ne_bytes([header[4], header[5]])) * 8;
        if header[0] != VERSION || length != message.len() {
            return Err(Invalid::Malformed);
        }
        if header[3] == ESP {
            self.association(&message[HEADER..])?;
        }
        Ok(word(8) == 0)
    }

    /// The extensions of one association. Its keys are among them and are
    /// passed over.
    fn association(&mut self, mut rest: &[u8]) -> Result<(), Invalid> {
        let (mut encrypts, mut source, mut destination) = (None, None, None);
        while !rest.is_empty() {
            let start: &[u8; 4] = rest.first_chunk().ok_or(Invalid::Malformed)?;
            let length = usize::from(u16::from_ne_bytes([start[0], start[1]])) * 8;
            if length == 0 {
                return Err(Invalid::Malformed);
            }
            let (extension, others) = rest.split_at_checked(length).ok_or(Invalid::Malformed)?;
            rest = others;
            match u16::from_ne_bytes([start[2], start[3]]) {
                ASSOCIATION => {
                    let body: &[u8; 16] = extension.first_chunk().ok_or(Invalid::Malformed)?;
                    let (state, integrity, cipher) = (body[9], body[10], body[11]);
                    let sound = AUTHENTICATED_CIPHERS.contains(&cipher)
                        || CIPHERS.contains(&cipher) && INTEGRITY.contains(&integrity);
                    encrypts = Some(USABLE.contains(&state) && sound);
                }
                SOURCE => source = Some(address(extension)?),
                DESTINATION => destination = Some(address(extension)?),
                _ => {}
            }
        }
        let (Some(encrypts), Some(source), Some(destination)) = (encrypts, source, destination)
        else {
            return Err(Invalid::Malformed);
        };
        self.outbound |= encrypts && destination == Some(self.server);
        self.inbound |= encrypts && source == Some(self.server);
        Ok(())
    }
}

/// The address of an address extension: eight bytes, then a `sockaddr`.
/// `None` for one that is not IPv4.
fn address(extension: &[u8]) -> Result<Option<Ipv4Addr>, Invalid> {
    let socket = extension.get(8..).ok_or(Invalid::Malformed)?;
    if socket.get(1) != Some(&IPV4) {
        return Ok(None);
    }
    let octets: [u8; 4] = socket
        .get(4..8)
        .and_then(|octets| octets.try_into().ok())
        .ok_or(Invalid::Malformed)?;
    Ok(Some(octets.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 5);
    const OWN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
    const PROCESS: u32 = 77;

    fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = (((body.len() + 4).div_ceil(8)) as u16)
            .to_ne_bytes()
            .to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(body);
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        bytes
    }

    fn address_extension(kind: u16, address: Ipv4Addr) -> Vec<u8> {
        let mut body = vec![255, 32, 0, 0, 16, IPV4, 0, 0];
        body.extend(address.octets());
        body.extend([0; 8]);
        extension(kind, &body)
    }

    fn message(
        left: u32,
        (state, integrity, cipher): (u8, u8, u8),
        from: Ipv4Addr,
        to: Ipv4Addr,
    ) -> Vec<u8> {
        let mut body = extension(8, &[0xEE; 20]);
        body.extend(address_extension(SOURCE, from));
        body.extend(address_extension(DESTINATION, to));
        let association = [0, 0, 0, 9, 4, state, integrity, cipher, 0, 0, 0, 0];
        body.extend(extension(ASSOCIATION, &association));
        let mut message = dump_request(PROCESS).to_vec();
        message[8..12].copy_from_slice(&left.to_ne_bytes());
        message.extend(body);
        let words = (message.len() / 8) as u16;
        message[4..6].copy_from_slice(&words.to_ne_bytes());
        message
    }

    const AES_SHA1: (u8, u8, u8) = (1, 2, 12);

    #[test]
    fn both_directions_need_encryption_with_integrity() {
        let after = |association, from, to| {
            let mut protection = Protection::new(SERVER, PROCESS);
            assert_eq!(
                protection.take(&message(1, AES_SHA1, SERVER, OWN)),
                Ok(false)
            );
            assert!(!protection.complete(), "one direction is not enough");
            assert_eq!(
                protection.take(&message(0, association, from, to)),
                Ok(true)
            );
            protection.complete()
        };
        for sound in [AES_SHA1, (2, 6, 2), (1, 0, 13)] {
            assert!(after(sound, OWN, SERVER), "{sound:?}");
        }
        // Larval or dead; no or MD5 integrity; no cipher, DES or null.
        for (state, integrity, cipher) in [
            (0, 2, 12),
            (3, 2, 12),
            (1, 0, 12),
            (1, 1, 12),
            (1, 5, 12),
            (1, 2, 0),
            (1, 2, 1),
            (1, 2, 3),
        ] {
            assert!(!after((state, integrity, cipher), OWN, SERVER));
        }
        assert!(!after(AES_SHA1, OWN, Ipv4Addr::new(203, 0, 113, 6)));
    }

    #[test]
    fn an_empty_list_ends_and_messages_of_others_do_not_count() {
        let mut protection = Protection::new(SERVER, PROCESS);
        let mut other = message(0, AES_SHA1, OWN, SERVER);
        other[12..16].copy_from_slice(&5u32.to_ne_bytes());
        assert_eq!(protection.take(&other), Ok(false));
        let mut added = message(0, AES_SHA1, OWN, SERVER);
        added[1] = 3;
        assert_eq!(protection.take(&added), Ok(false));
        assert!(!protection.outbound);
        let mut empty = dump_request(PROCESS);
        empty[2] = NOT_FOUND;
        assert_eq!(protection.take(&empty), Ok(true));
        assert!(!protection.complete());
        empty[2] = 1;
        assert_eq!(protection.take(&empty), Err(Invalid::Refused(1)));
    }

    #[test]
    fn a_damaged_message_is_an_error() {
        let whole = message(0, AES_SHA1, OWN, SERVER);
        for length in 0..whole.len() {
            let mut protection = Protection::new(SERVER, PROCESS);
            assert_eq!(
                protection.take(&whole[..length]),
                Err(Invalid::Malformed),
                "{length}"
            );
        }
        for at in HEADER..whole.len() {
            for value in [0, 1, 0xFF] {
                let mut changed = whole.clone();
                changed[at] = value;
                let _ = Protection::new(SERVER, PROCESS).take(&changed);
            }
        }
        let mut endless = whole;
        endless[HEADER..HEADER + 2].fill(0);
        assert_eq!(
            Protection::new(SERVER, PROCESS).take(&endless),
            Err(Invalid::Malformed)
        );
    }
}

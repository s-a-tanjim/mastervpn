//! Enhanced GRE (RFC 2637 section 4.1): the PPTP data channel, IP protocol 47.

const PROTOCOL_PPP: u16 = 0x880b;
const KEY: u8 = 0x20;
const SEQUENCE: u8 = 0x10;
const ACK: u8 = 0x80;
const VERSION: u8 = 0x01;
/// The largest PPP frame accepted inside one packet.
pub const MAX_PAYLOAD: usize = 2048;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    /// The receiver's call ID.
    pub call: u16,
    pub sequence: Option<u32>,
    pub ack: Option<u32>,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn encode(&self) -> Vec<u8> {
        let mut first = KEY;
        if self.sequence.is_some() {
            first |= SEQUENCE;
        }
        let second = VERSION | if self.ack.is_some() { ACK } else { 0 };
        let mut out = Vec::with_capacity(self.payload.len() + 16);
        out.extend_from_slice(&[first, second]);
        out.extend_from_slice(&PROTOCOL_PPP.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.call.to_be_bytes());
        if let Some(sequence) = self.sequence {
            out.extend_from_slice(&sequence.to_be_bytes());
        }
        if let Some(ack) = self.ack {
            out.extend_from_slice(&ack.to_be_bytes());
        }
        out.extend_from_slice(&self.payload);
        out
    }

    /// A GRE packet without its IP header. Anything but PPTP's version-1
    /// GRE with a key is refused.
    pub fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() < 8 {
            return None;
        }
        let (first, second) = (packet[0], packet[1]);
        // C, R, s and recursion must be clear, K set; the flags and version
        // byte holds only A and version 1.
        if first & !(SEQUENCE) != KEY || second & !ACK != VERSION {
            return None;
        }
        if u16::from_be_bytes([packet[2], packet[3]]) != PROTOCOL_PPP {
            return None;
        }
        let length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
        let call = u16::from_be_bytes([packet[6], packet[7]]);
        let mut at = 8;
        let mut word = || -> Option<u32> {
            let value = u32::from_be_bytes(packet.get(at..at + 4)?.try_into().ok()?);
            at += 4;
            Some(value)
        };
        let sequence = if first & SEQUENCE != 0 {
            Some(word()?)
        } else {
            None
        };
        let ack = if second & ACK != 0 {
            Some(word()?)
        } else {
            None
        };
        let payload = packet.get(at..)?;
        if length > MAX_PAYLOAD || payload.len() < length || (sequence.is_none() && length != 0) {
            return None;
        }
        Some(Self {
            call,
            sequence,
            ack,
            payload: payload[..length].to_vec(),
        })
    }
}

/// The GRE packet inside a received IPv4 datagram (raw sockets deliver the
/// IP header), if it came from `source`. The kernel has reassembled
/// fragments; BSD kernels may hand over the length and offset fields in host
/// byte order, so neither is read: GRE carries its own payload length.
pub fn from_ipv4(datagram: &[u8], source: [u8; 4]) -> Option<&[u8]> {
    let first = *datagram.first()?;
    let header = usize::from(first & 0x0f) * 4;
    if first >> 4 != 4 || header < 20 || datagram.len() < header || datagram[9] != 47 {
        return None;
    }
    (datagram[12..16] == source).then(|| &datagram[header..])
}

/// Whether `sequence` is newer than `last` in 32-bit serial arithmetic.
pub fn newer(sequence: u32, last: Option<u32>) -> bool {
    match last {
        None => true,
        Some(last) => {
            let ahead = sequence.wrapping_sub(last);
            ahead != 0 && ahead < 0x8000_0000
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_round_trip_with_and_without_sequence_and_ack() {
        for packet in [
            Packet {
                call: 7,
                sequence: Some(1),
                ack: Some(9),
                payload: vec![0xff, 0x03, 0xc0, 0x21],
            },
            Packet {
                call: 7,
                sequence: Some(0),
                ack: None,
                payload: vec![1],
            },
            Packet {
                call: 7,
                sequence: None,
                ack: Some(3),
                payload: Vec::new(),
            },
        ] {
            assert_eq!(Packet::parse(&packet.encode()), Some(packet));
        }
    }

    #[test]
    fn other_gre_and_short_packets_are_refused() {
        let good = Packet {
            call: 7,
            sequence: Some(1),
            ack: None,
            payload: vec![1, 2],
        }
        .encode();
        let mut version0 = good.clone();
        version0[1] = 0;
        let mut checksum = good.clone();
        checksum[0] |= 0x80;
        let mut ethernet = good.clone();
        ethernet[2..4].copy_from_slice(&0x6558u16.to_be_bytes());
        let mut long = good.clone();
        long[4..6].copy_from_slice(&9u16.to_be_bytes());
        for bad in [&version0, &checksum, &ethernet, &long, &good[..7].to_vec()] {
            assert_eq!(Packet::parse(bad), None);
        }
        // A payload without a sequence number is not allowed.
        let mut unsequenced = good.clone();
        unsequenced[0] = KEY;
        assert_eq!(Packet::parse(&unsequenced[..]), None);
    }

    #[test]
    fn the_ip_header_is_removed_only_for_gre_from_the_server() {
        let gre = [0x30u8, 0x01, 0x88, 0x0b, 0, 0, 0, 7, 0, 0, 0, 1];
        let mut datagram = vec![
            0x45, 0, 0, 32, 0, 0, 0, 0, 64, 47, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
        ];
        datagram.extend_from_slice(&gre);
        assert_eq!(from_ipv4(&datagram, [192, 0, 2, 1]), Some(&gre[..]));
        assert_eq!(from_ipv4(&datagram, [192, 0, 2, 9]), None);
        let mut udp = datagram.clone();
        udp[9] = 17;
        assert_eq!(from_ipv4(&udp, [192, 0, 2, 1]), None);
        assert_eq!(from_ipv4(&datagram[..10], [192, 0, 2, 1]), None);
    }

    #[test]
    fn sequence_numbers_compare_across_the_wrap() {
        assert!(newer(1, None));
        assert!(newer(2, Some(1)));
        assert!(!newer(1, Some(1)));
        assert!(!newer(0, Some(1)));
        assert!(newer(0, Some(u32::MAX)));
    }

    #[test]
    fn arbitrary_input_never_panics() {
        let mut state = 0x9e37_79b9_u32;
        for _ in 0..20_000 {
            let length = (state % 48) as usize;
            let mut bytes: Vec<u8> = (0..length)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    state as u8
                })
                .collect();
            if bytes.len() > 4 {
                bytes[0] = 0x30;
                bytes[1] = 0x81;
                bytes[2] = 0x88;
                bytes[3] = 0x0b;
            }
            let _ = Packet::parse(&bytes);
            let _ = from_ipv4(&bytes, [0; 4]);
        }
    }
}

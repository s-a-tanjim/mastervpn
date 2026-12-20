//! PPP frames (RFC 1661) as PPTP carries them in GRE: no HDLC framing, an
//! optional `FF 03` address and control field, and a one- or two-byte
//! protocol. Control packets (LCP, CHAP, CCP, IPCP) share one layout.

pub const LCP: u16 = 0xc021;
pub const CHAP: u16 = 0xc223;
pub const CCP: u16 = 0x80fd;
pub const IPCP: u16 = 0x8021;
pub const IPV4: u16 = 0x0021;
pub const MPPE: u16 = 0x00fd;

/// One PPP frame's protocol and information field.
pub fn parse_frame(frame: &[u8]) -> Option<(u16, &[u8])> {
    let frame = frame.strip_prefix(&[0xff, 0x03]).unwrap_or(frame);
    let first = *frame.first()?;
    if first & 1 == 1 {
        return Some((u16::from(first), &frame[1..]));
    }
    let second = *frame.get(1)?;
    let protocol = u16::from_be_bytes([first, second]);
    // The low bit of the last protocol byte is always set.
    (protocol & 1 == 1).then(|| (protocol, &frame[2..]))
}

/// A frame with the address and control field and a two-byte protocol, as
/// sent before LCP has agreed to compress them.
pub fn frame(protocol: u16, information: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(information.len() + 4);
    out.extend_from_slice(&[0xff, 0x03]);
    out.extend_from_slice(&protocol.to_be_bytes());
    out.extend_from_slice(information);
    out
}

/// A control packet: code, identifier, length, data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub code: u8,
    pub id: u8,
    pub data: Vec<u8>,
}

impl Packet {
    pub fn parse(information: &[u8]) -> Option<Self> {
        if information.len() < 4 {
            return None;
        }
        let length = usize::from(u16::from_be_bytes([information[2], information[3]]));
        // Padding after the stated length is allowed and ignored.
        if length < 4 || length > information.len() {
            return None;
        }
        Some(Self {
            code: information[0],
            id: information[1],
            data: information[4..length].to_vec(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let length = (self.data.len() + 4) as u16;
        let mut out = vec![self.code, self.id];
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }
}

/// One configuration option: type and value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opt {
    pub kind: u8,
    pub value: Vec<u8>,
}

impl Opt {
    pub fn new(kind: u8, value: &[u8]) -> Self {
        Self {
            kind,
            value: value.to_vec(),
        }
    }
}

/// The most options one request may carry.
const MAX_OPTIONS: usize = 32;

pub fn parse_options(mut data: &[u8]) -> Option<Vec<Opt>> {
    let mut options = Vec::new();
    while !data.is_empty() {
        if data.len() < 2 || options.len() == MAX_OPTIONS {
            return None;
        }
        let length = usize::from(data[1]);
        if length < 2 || length > data.len() {
            return None;
        }
        options.push(Opt::new(data[0], &data[2..length]));
        data = &data[length..];
    }
    Some(options)
}

pub fn encode_options(options: &[Opt]) -> Vec<u8> {
    let mut out = Vec::new();
    for option in options {
        out.push(option.kind);
        out.push((option.value.len() + 2) as u8);
        out.extend_from_slice(&option.value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_parse_with_and_without_compressed_fields() {
        assert_eq!(parse_frame(&frame(LCP, b"x")), Some((LCP, &b"x"[..])));
        assert_eq!(parse_frame(&[0xc0, 0x21, 1]), Some((LCP, &[1u8][..])));
        assert_eq!(parse_frame(&[0x21, 9]), Some((IPV4, &[9u8][..])));
        // An even final protocol byte is not a protocol.
        assert_eq!(parse_frame(&[0xc0, 0x22]), None);
        assert_eq!(parse_frame(&[]), None);
        assert_eq!(parse_frame(&[0xff, 0x03]), None);
        assert_eq!(parse_frame(&[0xc0]), None);
    }

    #[test]
    fn packets_and_options_are_bounded() {
        let packet = Packet {
            code: 1,
            id: 7,
            data: encode_options(&[Opt::new(1, &[5, 220]), Opt::new(7, &[])]),
        };
        let mut wire = packet.encode();
        wire.extend_from_slice(&[0, 0]); // padding
        assert_eq!(Packet::parse(&wire), Some(packet.clone()));
        assert_eq!(
            parse_options(&packet.data),
            Some(vec![Opt::new(1, &[5, 220]), Opt::new(7, &[])])
        );
        assert_eq!(Packet::parse(&[1, 1, 0, 3]), None);
        assert_eq!(Packet::parse(&[1, 1, 0, 9, 0]), None);
        assert_eq!(parse_options(&[1]), None);
        assert_eq!(parse_options(&[1, 1]), None);
        assert_eq!(parse_options(&[1, 5, 0]), None);
        assert_eq!(parse_options(&[7, 2].repeat(40)), None);
    }

    #[test]
    fn arbitrary_input_never_panics() {
        let mut state = 0x2545_f491_u32;
        for _ in 0..20_000 {
            let length = (state % 40) as usize;
            let bytes: Vec<u8> = (0..length)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    state as u8
                })
                .collect();
            let _ = parse_frame(&bytes);
            let _ = Packet::parse(&bytes);
            let _ = parse_options(&bytes);
        }
    }
}

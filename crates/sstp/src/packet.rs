//! SSTP packets ([MS-SSTP] 2.2): a 4-byte header with a 12-bit length that
//! includes it, then a PPP frame or a control message with attributes.
//! Reserved bits are ignored, as the specification asks; everything else is
//! checked to the byte.
use crate::binding::SHA256;
use Malformed::{Message as Bad, Stream};

const VERSION: u8 = 0x10;
const HEADER: usize = 4;
/// The longest packet a 12-bit length can state.
pub const MAX_PACKET: usize = 4095;

const CONNECT_REQUEST: u16 = 1;
const CONNECT_ACK: u16 = 2;
const CONNECT_NAK: u16 = 3;
const CALL_CONNECTED: u16 = 4;
const ABORT: u16 = 5;
const DISCONNECT: u16 = 6;
const DISCONNECT_ACK: u16 = 7;
const ECHO_REQUEST: u16 = 8;
const ECHO_RESPONSE: u16 = 9;

const STATUS_INFO: u8 = 2;
pub const CRYPTO_BINDING: u8 = 3;
pub const CRYPTO_BINDING_REQUEST: u8 = 4;

/// Status codes this side sends or reads (2.2.8).
pub const VALUE_NOT_SUPPORTED: u32 = 4;
pub const UNACCEPTED_FRAME: u32 = 5;
pub const INVALID_FRAME: u32 = 7;
pub const NEGOTIATION_TIMEOUT: u32 = 8;

/// A Status Info attribute: the attribute it is about, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub attribute: u8,
    pub status: u32,
}

/// A control message from the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    ConnectAck {
        /// Whether the server takes a SHA-256 binding.
        sha256: bool,
        nonce: [u8; 32],
    },
    ConnectNak,
    /// A message only a client sends.
    ClientOnly,
    Abort(Option<Status>),
    Disconnect,
    DisconnectAck,
    EchoRequest,
    EchoResponse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Packet<'a> {
    Data(&'a [u8]),
    Control(Control),
}

/// Bytes that are no SSTP packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// The header makes no sense: where the next packet starts is unknown,
    /// so nothing more is said on the stream (3.1.5.1).
    Stream,
    /// A control message that breaks its own format.
    Message,
}

/// The first packet in `bytes` and its length, once all of it is there.
pub fn parse(bytes: &[u8]) -> Result<Option<(Packet<'_>, usize)>, Malformed> {
    // The version is checked first: a stream that is not SSTP ends at once
    // instead of waiting for the length its bytes happen to state.
    if bytes.first().is_some_and(|version| *version != VERSION) {
        return Err(Stream);
    }
    let Some(header) = bytes.first_chunk::<HEADER>() else {
        return Ok(None);
    };
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]) & 0x0fff);
    if length < HEADER {
        return Err(Stream);
    }
    let Some(body) = bytes.get(HEADER..length) else {
        return Ok(None);
    };
    let packet = if header[1] & 1 == 0 {
        Packet::Data(body)
    } else {
        Packet::Control(control(body)?)
    };
    Ok(Some((packet, length)))
}

/// A control message: type, attribute count, attributes.
pub fn control(body: &[u8]) -> Result<Control, Malformed> {
    let (head, mut rest) = body.split_first_chunk::<4>().ok_or(Bad)?;
    let kind = u16::from_be_bytes([head[0], head[1]]);
    let count = u16::from_be_bytes([head[2], head[3]]);
    let mut request = None;
    let mut status = None;
    for _ in 0..count {
        let header = rest.first_chunk::<HEADER>().ok_or(Bad)?;
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]) & 0x0fff);
        let value = rest.get(HEADER..length).ok_or(Bad)?;
        match (header[1], kind) {
            (CRYPTO_BINDING_REQUEST, CONNECT_ACK) if request.is_none() => {
                request = Some(binding_request(value)?);
            }
            (STATUS_INFO, CONNECT_NAK) => status = Some(status_info(value)?),
            (STATUS_INFO, ABORT | DISCONNECT) if status.is_none() => {
                status = Some(status_info(value)?);
            }
            // Its attributes do not matter: it is refused by its type.
            (_, CONNECT_REQUEST | CALL_CONNECTED) => {}
            // Unknown, repeated, or not of this message.
            _ => return Err(Bad),
        }
        rest = &rest[length..];
    }
    if !rest.is_empty() {
        return Err(Bad);
    }
    Ok(match kind {
        CONNECT_ACK => {
            let (sha256, nonce) = request.ok_or(Bad)?;
            Control::ConnectAck { sha256, nonce }
        }
        CONNECT_NAK => status.map(|_| Control::ConnectNak).ok_or(Bad)?,
        CONNECT_REQUEST | CALL_CONNECTED => Control::ClientOnly,
        ABORT => Control::Abort(status),
        DISCONNECT => Control::Disconnect,
        DISCONNECT_ACK => Control::DisconnectAck,
        ECHO_REQUEST => Control::EchoRequest,
        ECHO_RESPONSE => Control::EchoResponse,
        _ => return Err(Bad),
    })
}

/// Reserved (3), hash protocol bitmask, nonce.
fn binding_request(value: &[u8]) -> Result<(bool, [u8; 32]), Malformed> {
    let value: &[u8; 36] = value.try_into().map_err(|_| Bad)?;
    let mut nonce = [0; 32];
    nonce.copy_from_slice(&value[4..]);
    Ok((value[3] & SHA256 != 0, nonce))
}

/// Reserved (3), attribute, status, and up to 64 bytes of the refused value.
fn status_info(value: &[u8]) -> Result<Status, Malformed> {
    let (head, original) = value.split_first_chunk::<8>().ok_or(Bad)?;
    if original.len() > 64 {
        return Err(Bad);
    }
    Ok(Status {
        attribute: head[3],
        status: u32::from_be_bytes([head[4], head[5], head[6], head[7]]),
    })
}

/// A data packet; `None` for a frame longer than a packet carries.
pub fn data(frame: &[u8]) -> Option<Vec<u8>> {
    let length = HEADER + frame.len();
    if length > MAX_PACKET {
        return None;
    }
    let mut packet = vec![VERSION, 0];
    packet.extend_from_slice(&(length as u16).to_be_bytes());
    packet.extend_from_slice(frame);
    Some(packet)
}

/// A control message with at most one attribute, of fixed and short values.
fn message(kind: u16, attribute: Option<(u8, &[u8])>) -> Vec<u8> {
    let length = HEADER + 4 + attribute.map_or(0, |(_, value)| HEADER + value.len());
    let mut packet = vec![VERSION, 1];
    packet.extend_from_slice(&(length as u16).to_be_bytes());
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&u16::from(attribute.is_some()).to_be_bytes());
    if let Some((id, value)) = attribute {
        packet.extend_from_slice(&[0, id]);
        packet.extend_from_slice(&((HEADER + value.len()) as u16).to_be_bytes());
        packet.extend_from_slice(value);
    }
    packet
}

/// Asks for PPP, the one encapsulated protocol there is.
pub fn connect_request() -> Vec<u8> {
    message(CONNECT_REQUEST, Some((1, &[0, 1])))
}

pub fn abort(attribute: u8, status: u32) -> Vec<u8> {
    let mut value = [0; 8];
    value[3] = attribute;
    value[4..].copy_from_slice(&status.to_be_bytes());
    message(ABORT, Some((STATUS_INFO, &value)))
}

/// The user's own disconnect: no error.
pub fn disconnect() -> Vec<u8> {
    message(DISCONNECT, Some((STATUS_INFO, &[0; 8])))
}

pub fn disconnect_ack() -> Vec<u8> {
    message(DISCONNECT_ACK, None)
}

pub fn echo_response() -> Vec<u8> {
    message(ECHO_RESPONSE, None)
}

#[cfg(any(test, feature = "test-peer"))]
pub fn echo_request() -> Vec<u8> {
    message(ECHO_REQUEST, None)
}

#[cfg(any(test, feature = "test-peer"))]
pub fn connect_ack(hashes: u8, nonce: &[u8; 32]) -> Vec<u8> {
    let mut value = vec![0, 0, 0, hashes];
    value.extend_from_slice(nonce);
    message(CONNECT_ACK, Some((CRYPTO_BINDING_REQUEST, &value)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn only(bytes: &[u8]) -> Control {
        match parse(bytes) {
            Ok(Some((Packet::Control(control), length))) if length == bytes.len() => control,
            other => panic!("{other:?}"),
        }
    }

    /// [MS-SSTP] section 4.7.
    #[test]
    fn the_specifications_messages_are_read_and_written() {
        assert_eq!(
            connect_request(),
            [0x10, 1, 0, 0x0e, 0, 1, 0, 1, 0, 1, 0, 6, 0, 1]
        );
        let nonce = [0x41; 32];
        let ack = connect_ack(SHA256, &nonce);
        assert_eq!(
            ack[..16],
            [0x10, 1, 0, 0x30, 0, 2, 0, 1, 0, 4, 0, 0x28, 0, 0, 0, 2]
        );
        assert_eq!(
            only(&ack),
            Control::ConnectAck {
                sha256: true,
                nonce
            }
        );
        let ack = |hashes| only(&connect_ack(hashes, &nonce));
        assert_eq!(
            ack(1),
            Control::ConnectAck {
                sha256: false,
                nonce
            }
        );
        assert_eq!(
            ack(3),
            Control::ConnectAck {
                sha256: true,
                nonce
            }
        );
    }

    #[test]
    fn each_message_round_trips() {
        assert_eq!(
            only(&abort(CRYPTO_BINDING, VALUE_NOT_SUPPORTED)),
            Control::Abort(Some(Status {
                attribute: CRYPTO_BINDING,
                status: VALUE_NOT_SUPPORTED
            }))
        );
        assert_eq!(only(&message(ABORT, None)), Control::Abort(None));
        assert_eq!(only(&disconnect()), Control::Disconnect);
        assert_eq!(only(&disconnect_ack()), Control::DisconnectAck);
        assert_eq!(only(&echo_request()), Control::EchoRequest);
        assert_eq!(only(&echo_response()), Control::EchoResponse);
        assert_eq!(only(&connect_request()), Control::ClientOnly);
        let packet = data(b"\xff\x03\xc0\x21").unwrap();
        assert_eq!(
            parse(&packet),
            Ok(Some((Packet::Data(b"\xff\x03\xc0\x21"), 8)))
        );
        assert_eq!(data(&[0; MAX_PACKET - 4]).unwrap().len(), MAX_PACKET);
        assert_eq!(data(&[0; MAX_PACKET - 3]), None);
    }

    #[test]
    fn a_partial_packet_waits_and_a_wrong_one_is_refused() {
        let ack = connect_ack(SHA256, &[7; 32]);
        for cut in 0..ack.len() {
            assert_eq!(parse(&ack[..cut]), Ok(None), "{cut}");
        }
        assert_eq!(parse(b"H"), Err(Stream));
        assert_eq!(parse(&[0x11, 1, 0, 8]), Err(Stream));
        for length in 0..4 {
            assert_eq!(parse(&[0x10, 0, 0, length]), Err(Stream));
        }
        // The reserved bits around the flag and the length are ignored.
        assert_eq!(
            parse(&[0x10, 0xfe, 0xf0, 4]),
            Ok(Some((Packet::Data(&[]), 4)))
        );
    }

    #[test]
    fn attributes_that_are_unknown_repeated_misplaced_or_misstated_are_refused() {
        let nonce = [7; 32];
        let ack = connect_ack(SHA256, &nonce);
        let change = |at: usize, value: u8| {
            let mut bytes = ack.clone();
            bytes[at] = value;
            control(&bytes[4..])
        };
        assert!(change(9, 9).is_err(), "unknown attribute");
        assert!(change(9, STATUS_INFO).is_err(), "not of this message");
        assert!(change(11, 0x27).is_err(), "too short");
        assert!(change(11, 0x29).is_err(), "past the end");
        assert!(change(11, 3).is_err(), "shorter than its header");
        assert!(change(7, 0).is_err(), "bytes nobody counted");
        assert!(change(7, 2).is_err(), "one more than there is");
        assert!(change(5, 77).is_err(), "unknown message");
        let mut twice = ack[4..].to_vec();
        twice.extend_from_slice(&ack[8..]);
        twice[3] = 2;
        assert!(control(&twice).is_err(), "repeated");
        // No attribute where one is needed, and one where none is allowed.
        assert!(control(&[0, 2, 0, 0]).is_err());
        assert!(control(&[0, 3, 0, 0]).is_err());
        assert!(control(&message(ECHO_REQUEST, Some((STATUS_INFO, &[0; 8])))[4..]).is_err());
        assert!(control(&message(ABORT, Some((STATUS_INFO, &[0; 7])))[4..]).is_err());
        assert!(control(&message(ABORT, Some((STATUS_INFO, &[0; 73])))[4..]).is_err());
        for length in 0..4 {
            assert!(control(&vec![0; length]).is_err());
        }
    }

    #[test]
    fn damaged_messages_never_panic_and_never_overrun() {
        let messages = [
            connect_ack(3, &[7; 32]),
            abort(CRYPTO_BINDING, VALUE_NOT_SUPPORTED),
            disconnect(),
            echo_request(),
            message(CONNECT_NAK, Some((STATUS_INFO, &[1; 20]))),
            data(&[0x21; 60]).unwrap(),
        ];
        let mut seed = 0x2545_f491;
        for round in 0..60_000 {
            let mut bytes = messages[round % messages.len()].clone();
            for _ in 0..crate::noise(&mut seed) % 4 {
                let at = crate::noise(&mut seed) as usize % bytes.len();
                bytes[at] = crate::noise(&mut seed) as u8;
            }
            bytes.truncate(crate::noise(&mut seed) as usize % (bytes.len() * 2) + 1);
            if let Ok(Some((_, length))) = parse(&bytes) {
                assert!((4..=bytes.len()).contains(&length));
            }
            let _ = control(&bytes);
        }
    }
}

//! PPTP control messages (RFC 2637 section 2) on TCP port 1723, and the
//! reassembly of the byte stream into messages.

const MAGIC: u32 = 0x1a2b_3c4d;
const CONTROL_MESSAGE: u16 = 1;
const VERSION: u16 = 0x0100;
/// No message is longer than Call-Disconnect-Notify.
const MAX_MESSAGE: usize = 220;
/// Framing and bearer capabilities: synchronous and asynchronous, digital and analog.
const CAPABILITIES: u32 = 3;
/// The receive window offered in Outgoing-Call-Request.
pub const WINDOW: u16 = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    StartRequest,
    StartReply {
        result: u8,
    },
    StopRequest {
        reason: u8,
    },
    StopReply,
    EchoRequest {
        id: u32,
    },
    EchoReply {
        id: u32,
    },
    OutgoingRequest {
        call: u16,
        serial: u16,
    },
    OutgoingReply {
        call: u16,
        peer: u16,
        result: u8,
    },
    ClearRequest {
        call: u16,
    },
    DisconnectNotify {
        call: u16,
        result: u8,
    },
    /// WAN-Error-Notify, Set-Link-Info and the incoming-call messages, which
    /// a client ignores.
    Ignored(u16),
}

fn header(kind: u16, length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out.extend_from_slice(&CONTROL_MESSAGE.to_be_bytes());
    out.extend_from_slice(&MAGIC.to_be_bytes());
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

fn name(out: &mut Vec<u8>, text: &[u8]) {
    let mut field = [0u8; 64];
    field[..text.len().min(63)].copy_from_slice(&text[..text.len().min(63)]);
    out.extend_from_slice(&field);
}

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        match *self {
            Message::StartRequest | Message::StartReply { .. } => {
                let reply = matches!(self, Message::StartReply { .. });
                let mut out = header(if reply { 2 } else { 1 }, 156);
                out.extend_from_slice(&VERSION.to_be_bytes());
                match self {
                    Message::StartReply { result } => out.extend_from_slice(&[*result, 0]),
                    _ => out.extend_from_slice(&[0, 0]),
                }
                out.extend_from_slice(&CAPABILITIES.to_be_bytes());
                out.extend_from_slice(&CAPABILITIES.to_be_bytes());
                out.extend_from_slice(&0u16.to_be_bytes()); // maximum channels
                out.extend_from_slice(&1u16.to_be_bytes()); // firmware revision
                name(&mut out, b"mastervpn");
                name(&mut out, b"MasterVPN");
                out
            }
            Message::StopRequest { reason } => {
                let mut out = header(3, 16);
                out.extend_from_slice(&[reason, 0, 0, 0]);
                out
            }
            Message::StopReply => {
                let mut out = header(4, 16);
                out.extend_from_slice(&[1, 0, 0, 0]);
                out
            }
            Message::EchoRequest { id } => {
                let mut out = header(5, 16);
                out.extend_from_slice(&id.to_be_bytes());
                out
            }
            Message::EchoReply { id } => {
                let mut out = header(6, 20);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&[1, 0, 0, 0]);
                out
            }
            Message::OutgoingRequest { call, serial } => {
                let mut out = header(7, 168);
                out.extend_from_slice(&call.to_be_bytes());
                out.extend_from_slice(&serial.to_be_bytes());
                out.extend_from_slice(&300u32.to_be_bytes()); // minimum BPS
                out.extend_from_slice(&100_000_000u32.to_be_bytes()); // maximum BPS
                out.extend_from_slice(&CAPABILITIES.to_be_bytes()); // bearer
                out.extend_from_slice(&CAPABILITIES.to_be_bytes()); // framing
                out.extend_from_slice(&WINDOW.to_be_bytes());
                out.extend_from_slice(&0u16.to_be_bytes()); // processing delay
                out.extend_from_slice(&0u16.to_be_bytes()); // phone number length
                out.extend_from_slice(&0u16.to_be_bytes());
                name(&mut out, b"");
                name(&mut out, b"");
                out
            }
            Message::OutgoingReply { call, peer, result } => {
                let mut out = header(8, 32);
                out.extend_from_slice(&call.to_be_bytes());
                out.extend_from_slice(&peer.to_be_bytes());
                out.extend_from_slice(&[result, 0, 0, 0]);
                out.extend_from_slice(&100_000_000u32.to_be_bytes());
                out.extend_from_slice(&WINDOW.to_be_bytes());
                out.extend_from_slice(&0u16.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out
            }
            Message::ClearRequest { call } => {
                let mut out = header(12, 16);
                out.extend_from_slice(&call.to_be_bytes());
                out.extend_from_slice(&[0, 0]);
                out
            }
            Message::DisconnectNotify { call, result } => {
                let mut out = header(13, 148);
                out.extend_from_slice(&call.to_be_bytes());
                out.extend_from_slice(&[result, 0, 0, 0, 0, 0]);
                out.extend_from_slice(&[0; 128]);
                out
            }
            Message::Ignored(kind) => header(kind, 12),
        }
    }

    /// One complete message. `None` when it is malformed.
    pub fn parse(message: &[u8]) -> Option<Self> {
        let field16 = |at: usize| -> Option<u16> {
            Some(u16::from_be_bytes([
                *message.get(at)?,
                *message.get(at + 1)?,
            ]))
        };
        let field32 = |at: usize| -> Option<u32> {
            Some(u32::from_be_bytes(
                message.get(at..at + 4)?.try_into().ok()?,
            ))
        };
        if usize::from(field16(0)?) != message.len()
            || field16(2)? != CONTROL_MESSAGE
            || field32(4)? != MAGIC
        {
            return None;
        }
        let kind = field16(8)?;
        let (expected, parsed) = match kind {
            1 => (156, Message::StartRequest),
            2 => (
                156,
                Message::StartReply {
                    result: *message.get(14)?,
                },
            ),
            3 => (
                16,
                Message::StopRequest {
                    reason: *message.get(12)?,
                },
            ),
            4 => (16, Message::StopReply),
            5 => (16, Message::EchoRequest { id: field32(12)? }),
            6 => (20, Message::EchoReply { id: field32(12)? }),
            7 => (
                168,
                Message::OutgoingRequest {
                    call: field16(12)?,
                    serial: field16(14)?,
                },
            ),
            8 => (
                32,
                Message::OutgoingReply {
                    call: field16(12)?,
                    peer: field16(14)?,
                    result: *message.get(16)?,
                },
            ),
            12 => (16, Message::ClearRequest { call: field16(12)? }),
            13 => (
                148,
                Message::DisconnectNotify {
                    call: field16(12)?,
                    result: *message.get(14)?,
                },
            ),
            9 => (220, Message::Ignored(kind)),
            10 => (32, Message::Ignored(kind)),
            11 => (28, Message::Ignored(kind)),
            14 => (40, Message::Ignored(kind)),
            15 => (24, Message::Ignored(kind)),
            _ => return None,
        };
        (message.len() == expected).then_some(parsed)
    }
}

/// Splits the TCP byte stream into messages.
#[derive(Default)]
pub struct Reader {
    buffer: Vec<u8>,
}

impl Reader {
    /// Appends received bytes and returns the complete messages; `None` when
    /// the stream is not PPTP.
    pub fn push(&mut self, bytes: &[u8]) -> Option<Vec<Message>> {
        self.buffer.extend_from_slice(bytes);
        let mut messages = Vec::new();
        loop {
            if self.buffer.len() < 2 {
                return Some(messages);
            }
            let length = usize::from(u16::from_be_bytes([self.buffer[0], self.buffer[1]]));
            if !(12..=MAX_MESSAGE).contains(&length) {
                return None;
            }
            if self.buffer.len() < length {
                return Some(messages);
            }
            let message: Vec<u8> = self.buffer.drain(..length).collect();
            messages.push(Message::parse(&message)?);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_message_round_trips_at_its_rfc_length() {
        for (message, length) in [
            (Message::StartRequest, 156),
            (Message::StartReply { result: 1 }, 156),
            (Message::StopRequest { reason: 1 }, 16),
            (Message::StopReply, 16),
            (Message::EchoRequest { id: 9 }, 16),
            (Message::EchoReply { id: 9 }, 20),
            (Message::OutgoingRequest { call: 7, serial: 3 }, 168),
            (
                Message::OutgoingReply {
                    call: 5,
                    peer: 7,
                    result: 1,
                },
                32,
            ),
            (Message::ClearRequest { call: 7 }, 16),
            (Message::DisconnectNotify { call: 5, result: 3 }, 148),
        ] {
            let wire = message.encode();
            assert_eq!(wire.len(), length, "{message:?}");
            assert_eq!(Message::parse(&wire), Some(message));
        }
    }

    #[test]
    fn the_stream_is_reassembled_and_garbage_refused() {
        let mut wire = Message::StartReply { result: 1 }.encode();
        wire.extend(Message::EchoRequest { id: 4 }.encode());
        let mut reader = Reader::default();
        let mut got = Vec::new();
        for chunk in wire.chunks(7) {
            got.extend(reader.push(chunk).unwrap());
        }
        assert_eq!(
            got,
            vec![
                Message::StartReply { result: 1 },
                Message::EchoRequest { id: 4 }
            ]
        );
        assert!(Reader::default().push(&[0xff, 0xff]).is_none());
        let mut bad = Message::StopReply.encode();
        bad[4] ^= 1; // magic cookie
        assert!(Reader::default().push(&bad).is_none());
        let mut wrong = Message::StopReply.encode();
        wrong[9] = 6; // 16 bytes labelled Echo-Reply, which has 20
        assert!(Reader::default().push(&wrong).is_none());
    }
}

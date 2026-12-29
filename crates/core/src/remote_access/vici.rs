//! strongSwan's VICI wire format: framing and messages only, no I/O.
//!
//! A packet is a 4-byte big-endian length, a 1-byte type, a name for the
//! named types, then a message: a sequence of sections, key/value pairs and
//! lists. Values are bytes; secrets stay in zeroizing buffers.
use zeroize::Zeroizing;

/// The largest packet accepted from charon. Its own limit is 512 KiB.
pub const MAX_PACKET: usize = 512 * 1024;
const MAX_DEPTH: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketType {
    CommandRequest = 0,
    CommandResponse = 1,
    CommandUnknown = 2,
    EventRegister = 3,
    EventUnregister = 4,
    EventConfirm = 5,
    EventUnknown = 6,
    Event = 7,
}

impl PacketType {
    fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::CommandRequest,
            1 => Self::CommandResponse,
            2 => Self::CommandUnknown,
            3 => Self::EventRegister,
            4 => Self::EventUnregister,
            5 => Self::EventConfirm,
            6 => Self::EventUnknown,
            7 => Self::Event,
            _ => return None,
        })
    }
    fn named(self) -> bool {
        matches!(
            self,
            Self::CommandRequest | Self::EventRegister | Self::EventUnregister | Self::Event
        )
    }
}

const SECTION_START: u8 = 1;
const SECTION_END: u8 = 2;
const KEY_VALUE: u8 = 3;
const LIST_START: u8 = 4;
const LIST_ITEM: u8 = 5;
const LIST_END: u8 = 6;

/// One value. Never Debug: values can be keys and passwords.
#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    Bytes(Zeroizing<Vec<u8>>),
    List(Vec<Zeroizing<Vec<u8>>>),
    Section(Message),
}

/// An ordered message. Keys may repeat in charon's answers (for example one
/// section per SA), so lookups return the first match.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Message {
    pub entries: Vec<(String, Value)>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ViciError {
    #[error("A VICI name or value is too long.")]
    TooLong,
    #[error("A VICI packet is malformed.")]
    Malformed,
}

impl Message {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn text(mut self, key: &str, value: impl AsRef<str>) -> Self {
        self.entries.push((
            key.into(),
            Value::Bytes(Zeroizing::new(value.as_ref().as_bytes().to_vec())),
        ));
        self
    }
    pub fn bytes(mut self, key: &str, value: &[u8]) -> Self {
        self.entries
            .push((key.into(), Value::Bytes(Zeroizing::new(value.to_vec()))));
        self
    }
    pub fn list<I, S>(mut self, key: &str, items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        self.entries.push((
            key.into(),
            Value::List(
                items
                    .into_iter()
                    .map(|item| Zeroizing::new(item.as_ref().to_vec()))
                    .collect(),
            ),
        ));
        self
    }
    pub fn section(mut self, key: &str, section: Message) -> Self {
        self.entries.push((key.into(), Value::Section(section)));
        self
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }
    /// A key's value as UTF-8 text.
    pub fn str(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            Value::Bytes(bytes) => std::str::from_utf8(bytes).ok(),
            _ => None,
        }
    }
    pub fn section_of(&self, key: &str) -> Option<&Message> {
        match self.get(key)? {
            Value::Section(section) => Some(section),
            _ => None,
        }
    }
    pub fn list_of(&self, key: &str) -> Vec<&str> {
        match self.get(key) {
            Some(Value::List(items)) => items
                .iter()
                .filter_map(|item| std::str::from_utf8(item).ok())
                .collect(),
            _ => Vec::new(),
        }
    }
    /// `success = yes` in a command reply.
    pub fn succeeded(&self) -> bool {
        self.str("success") == Some("yes")
    }

    /// How many bytes [`Self::encode_into`] writes.
    fn encoded_len(&self) -> usize {
        self.entries
            .iter()
            .map(|(key, value)| {
                let value = match value {
                    Value::Bytes(bytes) => 2 + bytes.len(),
                    Value::List(items) => {
                        1 + items.iter().map(|item| 3 + item.len()).sum::<usize>()
                    }
                    Value::Section(section) => 1 + section.encoded_len(),
                };
                2 + key.len() + value
            })
            .sum()
    }

    fn encode_into(&self, output: &mut Vec<u8>) -> Result<(), ViciError> {
        for (key, value) in &self.entries {
            match value {
                Value::Bytes(bytes) => {
                    output.push(KEY_VALUE);
                    name(output, key)?;
                    data(output, bytes)?;
                }
                Value::List(items) => {
                    output.push(LIST_START);
                    name(output, key)?;
                    for item in items {
                        output.push(LIST_ITEM);
                        data(output, item)?;
                    }
                    output.push(LIST_END);
                }
                Value::Section(section) => {
                    output.push(SECTION_START);
                    name(output, key)?;
                    section.encode_into(output)?;
                    output.push(SECTION_END);
                }
            }
        }
        Ok(())
    }
}

fn name(output: &mut Vec<u8>, name: &str) -> Result<(), ViciError> {
    let length = u8::try_from(name.len()).map_err(|_| ViciError::TooLong)?;
    if length == 0 {
        return Err(ViciError::Malformed);
    }
    output.push(length);
    output.extend_from_slice(name.as_bytes());
    Ok(())
}

fn data(output: &mut Vec<u8>, value: &[u8]) -> Result<(), ViciError> {
    let length = u16::try_from(value.len()).map_err(|_| ViciError::TooLong)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}

/// A whole packet, length prefix included. Holds secrets: zeroized on drop.
pub fn encode(
    kind: PacketType,
    packet_name: Option<&str>,
    message: &Message,
) -> Result<Zeroizing<Vec<u8>>, ViciError> {
    let length = 2 + packet_name.map_or(0, str::len) + message.encoded_len();
    // Never grown, which would leave a copy of a secret behind.
    let mut body = Zeroizing::new(Vec::with_capacity(length));
    body.push(kind as u8);
    match (kind.named(), packet_name) {
        (true, Some(packet_name)) => name(&mut body, packet_name)?,
        (false, None) => {}
        _ => return Err(ViciError::Malformed),
    }
    message.encode_into(&mut body)?;
    if body.len() > MAX_PACKET {
        return Err(ViciError::TooLong);
    }
    let mut packet = Zeroizing::new(Vec::with_capacity(body.len() + 4));
    packet.extend_from_slice(&(body.len() as u32).to_be_bytes());
    packet.extend_from_slice(&body);
    Ok(packet)
}

/// A decoded packet body (without its length prefix).
pub struct Packet {
    pub kind: PacketType,
    pub name: Option<String>,
    pub message: Message,
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, count: usize) -> Result<&[u8], ViciError> {
        let end = self.at.checked_add(count).ok_or(ViciError::Malformed)?;
        let slice = self.bytes.get(self.at..end).ok_or(ViciError::Malformed)?;
        self.at = end;
        Ok(slice)
    }
    fn byte(&mut self) -> Result<u8, ViciError> {
        Ok(self.take(1)?[0])
    }
    fn name(&mut self) -> Result<String, ViciError> {
        let length = self.byte()? as usize;
        String::from_utf8(self.take(length)?.to_vec()).map_err(|_| ViciError::Malformed)
    }
    fn data(&mut self) -> Result<Zeroizing<Vec<u8>>, ViciError> {
        let length = u16::from_be_bytes([self.byte()?, self.byte()?]) as usize;
        Ok(Zeroizing::new(self.take(length)?.to_vec()))
    }
    fn message(&mut self, depth: usize) -> Result<Message, ViciError> {
        if depth > MAX_DEPTH {
            return Err(ViciError::Malformed);
        }
        let mut message = Message::new();
        while self.at < self.bytes.len() {
            match self.byte()? {
                KEY_VALUE => {
                    let key = self.name()?;
                    let value = self.data()?;
                    message.entries.push((key, Value::Bytes(value)));
                }
                LIST_START => {
                    let key = self.name()?;
                    let mut items = Vec::new();
                    loop {
                        match self.byte()? {
                            LIST_ITEM => items.push(self.data()?),
                            LIST_END => break,
                            _ => return Err(ViciError::Malformed),
                        }
                    }
                    message.entries.push((key, Value::List(items)));
                }
                SECTION_START => {
                    let key = self.name()?;
                    let section = self.message(depth + 1)?;
                    message.entries.push((key, Value::Section(section)));
                }
                SECTION_END if depth > 0 => return Ok(message),
                _ => return Err(ViciError::Malformed),
            }
        }
        if depth > 0 {
            return Err(ViciError::Malformed);
        }
        Ok(message)
    }
}

/// Decode one packet body, as read after its length prefix.
pub fn decode(body: &[u8]) -> Result<Packet, ViciError> {
    if body.is_empty() || body.len() > MAX_PACKET {
        return Err(ViciError::Malformed);
    }
    let mut reader = Reader { bytes: body, at: 0 };
    let kind = PacketType::from_byte(reader.byte()?).ok_or(ViciError::Malformed)?;
    let name = if kind.named() {
        Some(reader.name()?)
    } else {
        None
    };
    let message = reader.message(0)?;
    Ok(Packet {
        kind,
        name,
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Message {
        Message::new()
            .text("version", "2")
            .list("remote_addrs", ["192.0.2.1"])
            .section(
                "local-1",
                Message::new()
                    .text("auth", "eap-mschapv2")
                    .bytes("secret", &[0, 255, 7]),
            )
            .list("empty", Vec::<&[u8]>::new())
    }

    #[test]
    fn round_trips_nested_messages() {
        let packet = encode(PacketType::CommandRequest, Some("load-conn"), &sample()).unwrap();
        // The type, the name with its length, and the message.
        assert_eq!(packet.len() - 4, 11 + sample().encoded_len());
        let length = u32::from_be_bytes(packet[..4].try_into().unwrap()) as usize;
        assert_eq!(length, packet.len() - 4);
        let decoded = decode(&packet[4..]).unwrap();
        assert_eq!(decoded.kind, PacketType::CommandRequest);
        assert_eq!(decoded.name.as_deref(), Some("load-conn"));
        assert!(decoded.message == sample());
        assert_eq!(decoded.message.str("version"), Some("2"));
        assert_eq!(decoded.message.list_of("remote_addrs"), ["192.0.2.1"]);
        assert_eq!(
            decoded.message.section_of("local-1").unwrap().str("auth"),
            Some("eap-mschapv2")
        );
    }

    #[test]
    fn matches_the_documented_byte_layout() {
        // Type, then KEY_VALUE, name length, name, value length, value.
        let packet = encode(
            PacketType::CommandResponse,
            None,
            &Message::new().text("key1", "val1"),
        )
        .unwrap();
        assert_eq!(
            packet.as_slice(),
            [
                0, 0, 0, 13, 1, 3, 4, b'k', b'e', b'y', b'1', 0, 4, b'v', b'a', b'l', b'1'
            ]
        );
    }

    #[test]
    fn names_belong_only_to_named_packet_types() {
        assert!(encode(PacketType::CommandRequest, None, &Message::new()).is_err());
        assert!(encode(PacketType::CommandResponse, Some("x"), &Message::new()).is_err());
        assert!(encode(PacketType::EventRegister, Some(""), &Message::new()).is_err());
        let long = "k".repeat(256);
        assert_eq!(
            encode(
                PacketType::CommandResponse,
                None,
                &Message::new().text(&long, "v")
            )
            .err(),
            Some(ViciError::TooLong)
        );
        assert_eq!(
            encode(
                PacketType::CommandResponse,
                None,
                &Message::new().bytes("k", &vec![0; 65536])
            )
            .err(),
            Some(ViciError::TooLong)
        );
    }

    #[test]
    fn refuses_truncated_or_unbalanced_input() {
        let packet = encode(PacketType::Event, Some("ike-updown"), &sample()).unwrap();
        let body = &packet[4..];
        for cut in 1..body.len() {
            // Every strict prefix either decodes to less or is refused; none panics.
            let _ = decode(&body[..cut]);
        }
        assert!(decode(&[]).is_err());
        assert!(decode(&[9]).is_err());
        // A section left open.
        assert!(decode(&[1, SECTION_START, 1, b's']).is_err());
        // A section end at the top level.
        assert!(decode(&[1, SECTION_END]).is_err());
        // A list without its end.
        assert!(decode(&[1, LIST_START, 1, b'l', LIST_ITEM, 0, 0]).is_err());
        // Nesting beyond the limit.
        let mut deep = vec![1];
        for _ in 0..=MAX_DEPTH + 1 {
            deep.extend([SECTION_START, 1, b's']);
        }
        assert!(decode(&deep).is_err());
    }

    #[test]
    fn success_and_lookups() {
        let reply = Message::new().text("success", "yes").text("success", "no");
        assert!(reply.succeeded());
        assert!(!Message::new().text("success", "no").succeeded());
        assert!(reply.section_of("success").is_none());
        assert!(reply.list_of("missing").is_empty());
    }
}

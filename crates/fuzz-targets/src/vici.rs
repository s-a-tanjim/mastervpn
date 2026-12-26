use mastervpn_core::remote_access::vici::{Message, Value, decode, encode};

fn named(message: &Message) -> bool {
    message.entries.iter().all(|(name, value)| {
        !name.is_empty()
            && match value {
                Value::Section(section) => named(section),
                Value::Bytes(_) | Value::List(_) => true,
            }
    })
}

/// Input: one packet body from charon's VICI socket, after its length.
pub fn vici_packet(data: &[u8]) -> bool {
    let Ok(packet) = decode(data) else {
        return false;
    };
    // Every accepted packet has one encoding. Only empty names are read but
    // never written.
    if packet.name.as_deref() != Some("") && named(&packet.message) {
        let encoded = encode(packet.kind, packet.name.as_deref(), &packet.message).unwrap();
        assert!(encoded[4..] == *data);
    }
    true
}

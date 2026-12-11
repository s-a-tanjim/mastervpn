use super::EngineError;
use mastervpn_core::connection::{CounterSample, HandshakeSample};
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DeviceStats {
    pub received_bytes: u64,
    pub sent_bytes: u64,
    pub handshaken_peers: u32,
    pub peer_count: u32,
    pub latest_handshake: Option<u64>,
}

impl DeviceStats {
    pub fn sample(&self) -> CounterSample {
        CounterSample {
            received_bytes: self.received_bytes,
            sent_bytes: self.sent_bytes,
            handshake: Some(HandshakeSample {
                handshaken_peers: self.handshaken_peers,
                peer_count: self.peer_count,
                latest_unix_seconds: self.latest_handshake,
            }),
            latency: None,
        }
    }

    pub fn established(&self) -> bool {
        self.peer_count > 0 && self.handshaken_peers == self.peer_count
    }
}

pub(super) fn parse_stats(
    handshakes: &[u8],
    transfers: &[u8],
    peers: &[String],
) -> Result<DeviceStats, EngineError> {
    let mut times = HashMap::new();
    let mut counters = HashMap::new();
    for line in std::str::from_utf8(handshakes)
        .map_err(|_| EngineError::InvalidStatistics)?
        .lines()
    {
        let values: Vec<_> = line.split_whitespace().collect();
        if values.len() != 2 || times.insert(values[0], number(values[1])?).is_some() {
            return Err(EngineError::InvalidStatistics);
        }
    }
    for line in std::str::from_utf8(transfers)
        .map_err(|_| EngineError::InvalidStatistics)?
        .lines()
    {
        let values: Vec<_> = line.split_whitespace().collect();
        if values.len() != 3
            || counters
                .insert(values[0], (number(values[1])?, number(values[2])?))
                .is_some()
        {
            return Err(EngineError::InvalidStatistics);
        }
    }
    if peers.is_empty() || times.len() != peers.len() || counters.len() != peers.len() {
        return Err(EngineError::InvalidStatistics);
    }
    let mut result = DeviceStats {
        received_bytes: 0,
        sent_bytes: 0,
        handshaken_peers: 0,
        peer_count: peers.len() as u32,
        latest_handshake: None,
    };
    for peer in peers {
        let timestamp = *times
            .get(peer.as_str())
            .ok_or(EngineError::InvalidStatistics)?;
        let (received, sent) = counters
            .get(peer.as_str())
            .ok_or(EngineError::InvalidStatistics)?;
        result.received_bytes = result
            .received_bytes
            .checked_add(*received)
            .ok_or(EngineError::InvalidStatistics)?;
        result.sent_bytes = result
            .sent_bytes
            .checked_add(*sent)
            .ok_or(EngineError::InvalidStatistics)?;
        if timestamp != 0 {
            result.handshaken_peers += 1;
            result.latest_handshake =
                Some(result.latest_handshake.unwrap_or_default().max(timestamp));
        }
    }
    Ok(result)
}

fn number(text: &str) -> Result<u64, EngineError> {
    if text.is_empty() || !text.bytes().all(|value| value.is_ascii_digit()) {
        return Err(EngineError::InvalidStatistics);
    }
    text.parse().map_err(|_| EngineError::InvalidStatistics)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_matching_peers_without_treating_zero_as_a_handshake() {
        let stats = parse_stats(
            b"a\t0\nb\t1234\n",
            b"b\t10\t20\na\t30\t40\n",
            &["a".into(), "b".into()],
        )
        .unwrap();
        assert_eq!(
            stats,
            DeviceStats {
                received_bytes: 40,
                sent_bytes: 60,
                peer_count: 2,
                handshaken_peers: 1,
                latest_handshake: Some(1234)
            }
        );
        let json = serde_json::to_string(&stats).unwrap();
        assert!(!json.contains("private"));
        assert!(!stats.established());
        assert!(
            parse_stats(b"a 1\nb 2", b"a 1 1\nb 1 1", &["a".into(), "b".into()])
                .unwrap()
                .established()
        );
    }

    #[test]
    fn rejects_changed_peers_duplicates_malformed_and_overflowing_counters() {
        for (handshakes, transfers, peers) in [
            ("a 0", "a 1 2", vec!["b".into()]),
            ("a 0\na 1", "a 1 2", vec!["a".into()]),
            ("a 0", "a 1 2\na 1 2", vec!["a".into()]),
            ("a 0", "a -1 2", vec!["a".into()]),
            ("a 0", "a 1 2 secret", vec!["a".into()]),
            (
                "a 1\nb 1",
                "a 18446744073709551615 1\nb 1 1",
                vec!["a".into(), "b".into()],
            ),
        ] {
            assert_eq!(
                parse_stats(handshakes.as_bytes(), transfers.as_bytes(), &peers),
                Err(EngineError::InvalidStatistics)
            );
        }
    }
}

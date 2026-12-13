use super::EngineError;
use mastervpn_core::connection::{CounterSample, HandshakeSample};
use serde::Serialize;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

/// WireGuard refuses to send with keys older than 180 s (REJECT_AFTER_TIME); a
/// peer that answers renews them before then whenever there is traffic. The
/// extra 30 s covers handshake retries (REKEY_TIMEOUT, 5 s each) and jitter.
const HANDSHAKE_EXPIRY: Duration = Duration::from_secs(210);
/// A live peer answers any data packet within 10 s (passive keepalive,
/// KEEPALIVE_TIMEOUT), so this long without a single received byte, while the
/// tunnel's own probes go unanswered, means nothing is coming back.
const SILENCE: Duration = Duration::from_secs(45);
/// Sending with expired keys this long: WireGuard retries a handshake every
/// 5 s (REKEY_TIMEOUT) while it has data, so a live peer answers well before.
const REKEY_GRACE: Duration = Duration::from_secs(20);

/// Notices a peer that stopped answering after the first handshake. Checked on
/// full inspections only; time is measured with the monotonic clock, never by
/// comparing the kernel's wall-clock handshake time with ours.
#[derive(Debug, Default)]
pub(super) struct Liveness {
    /// The newest handshake time seen, and when it was first seen.
    handshake: Option<(Option<u64>, Instant)>,
    sent: Option<u64>,
    /// Since when the tunnel has been sending with expired keys.
    expired: Option<Instant>,
    /// Since when nothing was received while every probe went unanswered.
    quiet: Option<(Instant, u64)>,
}

impl Liveness {
    /// `probe_failing`: the latest probe through the tunnel got no reply.
    pub fn unreachable(&mut self, now: Instant, stats: &DeviceStats, probe_failing: bool) -> bool {
        let sending = self.sent.is_some_and(|sent| stats.sent_bytes > sent);
        self.sent = Some(stats.sent_bytes);
        if self
            .handshake
            .is_none_or(|(value, _)| value != stats.latest_handshake)
        {
            self.handshake = Some((stats.latest_handshake, now));
        }
        // Sending (data or handshake attempts) with expired keys: nothing gets
        // through. Idle tunnels let keys expire too, but they are not sending,
        // and their first packet starts a handshake that takes one round trip.
        let stale = sending
            && self
                .handshake
                .is_some_and(|(_, since)| now.duration_since(since) >= HANDSHAKE_EXPIRY);
        self.expired = if stale {
            Some(self.expired.unwrap_or(now))
        } else {
            None
        };
        if self
            .expired
            .is_some_and(|since| now.duration_since(since) >= REKEY_GRACE)
        {
            return true;
        }
        match self.quiet {
            Some((since, received)) if probe_failing && received == stats.received_bytes => {
                now.duration_since(since) >= SILENCE
            }
            _ => {
                self.quiet = probe_failing.then_some((now, stats.received_bytes));
                false
            }
        }
    }
}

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
            direct: None,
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

    fn device(received: u64, sent: u64, handshake: u64) -> DeviceStats {
        DeviceStats {
            received_bytes: received,
            sent_bytes: sent,
            handshaken_peers: 1,
            peer_count: 1,
            latest_handshake: Some(handshake),
        }
    }

    #[test]
    fn expired_keys_while_sending_mean_the_peer_is_gone() {
        let start = Instant::now();
        let mut liveness = Liveness::default();
        assert!(!liveness.unreachable(start, &device(10, 10, 100), false));
        // Idle: keys expire, nothing is sent, nothing to judge.
        let idle = start + Duration::from_secs(600);
        assert!(!liveness.unreachable(idle, &device(10, 10, 100), false));
        // Sending again: WireGuard renews the keys at once with a live peer,
        // so one check that sees the first packet before the handshake is not enough.
        let later = idle + Duration::from_secs(5);
        assert!(!liveness.unreachable(later, &device(10, 500, 100), false));
        let renewed_in_time = idle + Duration::from_secs(10);
        let mut quick = Liveness::default();
        assert!(!quick.unreachable(start, &device(10, 10, 100), false));
        assert!(!quick.unreachable(later, &device(10, 500, 100), false));
        assert!(!quick.unreachable(renewed_in_time, &device(80, 600, 700), false));
        assert!(!quick.unreachable(idle + Duration::from_secs(40), &device(90, 700, 700), false));
        assert!(!liveness.unreachable(
            later + Duration::from_secs(15),
            &device(10, 900, 100),
            false
        ));
        assert!(liveness.unreachable(
            later + Duration::from_secs(20),
            &device(10, 990, 100),
            false
        ));
        let mut renewed = Liveness::default();
        assert!(!renewed.unreachable(start, &device(10, 10, 100), false));
        let busy = start + Duration::from_secs(200);
        assert!(!renewed.unreachable(busy, &device(900, 900, 290), false));
        assert!(!renewed.unreachable(busy + Duration::from_secs(5), &device(950, 990, 290), false));
    }

    #[test]
    fn unanswered_probes_with_nothing_received_for_45_s_mean_the_peer_is_gone() {
        let start = Instant::now();
        let mut liveness = Liveness::default();
        assert!(!liveness.unreachable(start, &device(10, 10, 100), true));
        let at = |seconds| start + Duration::from_secs(seconds);
        assert!(!liveness.unreachable(at(40), &device(10, 400, 100), true));
        assert!(liveness.unreachable(at(45), &device(10, 410, 100), true));
        // Any received byte (a passive keepalive) restarts the window, and so
        // does an answered probe.
        let mut alive = Liveness::default();
        assert!(!alive.unreachable(start, &device(10, 10, 100), true));
        assert!(!alive.unreachable(at(30), &device(42, 300, 100), true));
        assert!(!alive.unreachable(at(60), &device(42, 310, 100), true));
        assert!(!alive.unreachable(at(80), &device(42, 320, 100), false));
        assert!(!alive.unreachable(at(130), &device(42, 330, 100), true));
    }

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

//! Notices a WireGuard peer that stopped answering after the first handshake.
use std::time::{Duration, Instant};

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

/// What one full inspection read from the tunnel.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Counters {
    pub received_bytes: u64,
    pub sent_bytes: u64,
    pub latest_handshake: Option<u64>,
}

/// Notices a peer that stopped answering after the first handshake. Checked on
/// full inspections only; time is measured with the monotonic clock, never by
/// comparing the kernel's wall-clock handshake time with ours.
#[derive(Debug, Default)]
pub(crate) struct Liveness {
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
    pub fn unreachable(&mut self, now: Instant, counters: Counters, probe_failing: bool) -> bool {
        let sending = self.sent.is_some_and(|sent| counters.sent_bytes > sent);
        self.sent = Some(counters.sent_bytes);
        if self
            .handshake
            .is_none_or(|(value, _)| value != counters.latest_handshake)
        {
            self.handshake = Some((counters.latest_handshake, now));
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
            Some((since, received)) if probe_failing && received == counters.received_bytes => {
                now.duration_since(since) >= SILENCE
            }
            _ => {
                self.quiet = probe_failing.then_some((now, counters.received_bytes));
                false
            }
        }
    }
}

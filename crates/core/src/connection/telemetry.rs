//! Session accounting from trusted adapter counters and a monotonic clock.
use super::model::{
    DirectTrafficStatistics, HandshakeStatistics, LatencyStatistics, TrafficStatistics,
};
use std::time::{Duration, Instant};

const RATE_WINDOW: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeSample {
    pub handshaken_peers: u32,
    pub peer_count: u32,
    pub latest_unix_seconds: Option<u64>,
}

/// The latest tunnel probe; `round_trip` is absent when it got no reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatencySample {
    pub round_trip: Option<Duration>,
}

/// This computer's traffic outside the tunnel, the VPN's transport excluded,
/// as the session's guard counted it since it was installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectSample {
    pub received_bytes: u64,
    pub sent_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterSample {
    pub received_bytes: u64,
    pub sent_bytes: u64,
    pub handshake: Option<HandshakeSample>,
    pub latency: Option<LatencySample>,
    /// Absent when the platform has no such counters or could not read them.
    pub direct: Option<DirectSample>,
}

#[derive(Default)]
pub(super) struct Meter {
    origin: Option<Instant>,
    connected_since: Option<Instant>,
    connected: Duration,
    last: Option<(CounterSample, Instant)>,
    received: u64,
    sent: u64,
    sequence: u64,
    incomplete: bool,
    direct: DirectMeter,
    snapshot: Option<TrafficStatistics>,
}

/// Totals of the traffic outside the tunnel. Its counters start with the
/// guard the attempt installs, as the tunnel's start with its device.
#[derive(Default)]
struct DirectMeter {
    /// The latest reading this attempt; a sample without one keeps it, so
    /// the next reading still counts everything in between.
    last: Option<DirectSample>,
    received: u64,
    sent: u64,
    incomplete: bool,
    seen: bool,
}

impl Meter {
    pub fn start(&mut self, now: Instant) {
        self.origin.get_or_insert(now);
        self.connected_since = Some(now);
        self.last = None; // A retry creates a new owned device with new counters.
        self.direct.last = None; // And installs its guard again.
    }

    pub fn observe(&mut self, sample: CounterSample, now: Instant) {
        if self.connected_since.is_none() || self.last.is_some_and(|(_, time)| now <= time) {
            return;
        }
        let mut complete = !self.incomplete;
        let mut rates = None;
        // The window both rates cover, when it is short and unbroken.
        let mut window = None;
        let (received, sent) = if let Some((previous, time)) = self.last {
            let reset = sample.received_bytes < previous.received_bytes
                || sample.sent_bytes < previous.sent_bytes;
            let received = delta(sample.received_bytes, previous.received_bytes);
            let sent = delta(sample.sent_bytes, previous.sent_bytes);
            let elapsed = now.duration_since(time);
            complete &= !reset;
            if !reset && elapsed <= RATE_WINDOW && self.snapshot.as_ref().is_some_and(|s| s.current)
            {
                rates = Some((rate(received, elapsed), rate(sent, elapsed)));
                window = Some((previous.direct, elapsed));
            }
            (received, sent)
        } else {
            (sample.received_bytes, sample.sent_bytes)
        };
        self.received = accumulate(self.received, received, &mut complete);
        self.sent = accumulate(self.sent, sent, &mut complete);
        self.incomplete = !complete;
        self.last = Some((sample, now));
        let direct = self.direct.observe(sample.direct, window);
        self.snapshot = Some(TrafficStatistics {
            sequence: String::new(),
            elapsed_millis: String::new(),
            connected_millis: String::new(),
            received_bytes: self.received.to_string(),
            sent_bytes: self.sent.to_string(),
            download_bytes_per_second: rates
                .and_then(|(download, _)| download)
                .map(|n| n.to_string()),
            upload_bytes_per_second: rates.and_then(|(_, upload)| upload).map(|n| n.to_string()),
            totals_complete: complete,
            current: true,
            handshake: sample.handshake.map(|h| HandshakeStatistics {
                handshaken_peers: h.handshaken_peers,
                peer_count: h.peer_count,
                latest_unix_seconds: h.latest_unix_seconds.map(|n| n.to_string()),
            }),
            latency: sample.latency.map(|latency| LatencyStatistics {
                round_trip_micros: latency
                    .round_trip
                    .map(|time| u32::try_from(time.as_micros()).unwrap_or(u32::MAX)),
            }),
            direct,
        });
        self.stamp(now);
    }

    pub fn unavailable(&mut self, now: Instant) {
        if let Some(stats) = &mut self.snapshot {
            stats.current = false;
            stats.download_bytes_per_second = None;
            stats.upload_bytes_per_second = None;
            stats.latency = None;
            if let Some(direct) = &mut stats.direct {
                direct.download_bytes_per_second = None;
                direct.upload_bytes_per_second = None;
            }
        }
        self.stamp(now);
    }

    pub fn pause(&mut self, now: Instant) {
        // Tests and delayed reports may supply an older time; duration never regresses.
        let now = self.last.map_or(now, |(_, time)| now.max(time));
        if let Some(since) = self.connected_since.take() {
            self.incomplete = true;
            self.direct.incomplete = true;
            self.connected = self
                .connected
                .saturating_add(now.saturating_duration_since(since));
            if let Some(stats) = &mut self.snapshot {
                // The tail between the last sample and teardown is unobserved.
                stats.totals_complete = false;
                if let Some(direct) = &mut stats.direct {
                    direct.totals_complete = false;
                }
            }
        }
        self.unavailable(now);
    }

    pub fn snapshot(&self) -> Option<TrafficStatistics> {
        self.snapshot.clone()
    }

    fn stamp(&mut self, now: Instant) {
        if let Some(stats) = &mut self.snapshot {
            self.sequence = self.sequence.saturating_add(1);
            stats.sequence = self.sequence.to_string();
            stats.elapsed_millis = now
                .saturating_duration_since(self.origin.unwrap())
                .as_millis()
                .to_string();
            stats.connected_millis = self
                .connected
                .saturating_add(
                    self.connected_since
                        .map_or(Duration::ZERO, |since| now.saturating_duration_since(since)),
                )
                .as_millis()
                .to_string();
        }
    }
}

impl DirectMeter {
    /// Adds a reading to the totals. Rates need a reading at both ends of
    /// the tunnel's `window`, so both rates describe the same interval.
    fn observe(
        &mut self,
        reading: Option<DirectSample>,
        window: Option<(Option<DirectSample>, Duration)>,
    ) -> Option<DirectTrafficStatistics> {
        let mut rates = None;
        if let Some(reading) = reading {
            let mut complete = !self.incomplete;
            let (received, sent) = match self.last {
                Some(previous) => {
                    let reset = reading.received_bytes < previous.received_bytes
                        || reading.sent_bytes < previous.sent_bytes;
                    complete &= !reset;
                    let received = delta(reading.received_bytes, previous.received_bytes);
                    let sent = delta(reading.sent_bytes, previous.sent_bytes);
                    if let Some((Some(start), elapsed)) = window
                        && start == previous
                        && !reset
                    {
                        rates = Some((rate(received, elapsed), rate(sent, elapsed)));
                    }
                    (received, sent)
                }
                None => (reading.received_bytes, reading.sent_bytes),
            };
            self.received = accumulate(self.received, received, &mut complete);
            self.sent = accumulate(self.sent, sent, &mut complete);
            self.incomplete = !complete;
            self.last = Some(reading);
            self.seen = true;
        }
        self.seen.then(|| DirectTrafficStatistics {
            received_bytes: self.received.to_string(),
            sent_bytes: self.sent.to_string(),
            download_bytes_per_second: rates
                .and_then(|(download, _)| download)
                .map(|n| n.to_string()),
            upload_bytes_per_second: rates.and_then(|(_, upload)| upload).map(|n| n.to_string()),
            totals_complete: !self.incomplete,
        })
    }
}

fn delta(current: u64, previous: u64) -> u64 {
    current.checked_sub(previous).unwrap_or(current)
}

fn accumulate(total: u64, delta: u64, complete: &mut bool) -> u64 {
    total.checked_add(delta).unwrap_or_else(|| {
        *complete = false;
        u64::MAX
    })
}

fn rate(bytes: u64, elapsed: Duration) -> Option<u64> {
    u64::try_from(u128::from(bytes) * 1_000_000_000 / elapsed.as_nanos()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(received_bytes: u64, sent_bytes: u64) -> CounterSample {
        CounterSample {
            received_bytes,
            sent_bytes,
            handshake: None,
            latency: None,
            direct: None,
        }
    }
    #[test]
    fn reports_probe_results_and_drops_them_with_the_other_live_values() {
        let now = Instant::now();
        let mut meter = Meter::default();
        meter.start(now);
        let probed = |round_trip| CounterSample {
            latency: Some(LatencySample { round_trip }),
            ..sample(0, 0)
        };
        meter.observe(sample(0, 0), now);
        assert!(meter.snapshot().unwrap().latency.is_none());
        meter.observe(
            probed(Some(Duration::from_micros(12_345))),
            now + Duration::from_secs(1),
        );
        assert_eq!(
            meter.snapshot().unwrap().latency,
            Some(LatencyStatistics {
                round_trip_micros: Some(12_345)
            })
        );
        // No reply is reported as such, not as an unmeasured session.
        meter.observe(probed(None), now + Duration::from_secs(2));
        assert_eq!(
            meter.snapshot().unwrap().latency,
            Some(LatencyStatistics {
                round_trip_micros: None
            })
        );
        meter.observe(
            probed(Some(Duration::from_secs(10_000))),
            now + Duration::from_secs(3),
        );
        assert_eq!(
            meter.snapshot().unwrap().latency.unwrap().round_trip_micros,
            Some(u32::MAX)
        );
        meter.unavailable(now + Duration::from_secs(4));
        assert!(meter.snapshot().unwrap().latency.is_none());
    }
    #[test]
    fn measures_real_zero_and_fractional_intervals_without_rounding_counters() {
        let now = Instant::now();
        let mut meter = Meter::default();
        assert!(meter.snapshot().is_none());
        meter.start(now);
        meter.observe(sample(9_007_199_254_740_993, 4), now);
        assert_eq!(meter.snapshot().unwrap().received_bytes, "9007199254740993");
        assert!(
            meter
                .snapshot()
                .unwrap()
                .download_bytes_per_second
                .is_none()
        );
        meter.observe(
            sample(9_007_199_254_741_093, 4),
            now + Duration::from_millis(250),
        );
        let stats = meter.snapshot().unwrap();
        assert_eq!(stats.download_bytes_per_second.as_deref(), Some("400"));
        assert_eq!(stats.upload_bytes_per_second.as_deref(), Some("0"));
        assert_eq!(stats.connected_millis, "250");
        assert!(stats.totals_complete);
        meter.observe(sample(0, 0), now); // Late/duplicate samples cannot reset accounting.
        assert_eq!(meter.snapshot().unwrap(), stats);
    }
    #[test]
    fn preserves_observed_totals_across_resets_and_retry_without_counting_retry_time() {
        let now = Instant::now();
        let mut meter = Meter::default();
        meter.start(now);
        meter.observe(sample(100, 50), now);
        meter.observe(sample(20, 60), now + Duration::from_secs(1));
        let stats = meter.snapshot().unwrap();
        assert_eq!(
            (stats.received_bytes.as_str(), stats.sent_bytes.as_str()),
            ("120", "60")
        );
        assert!(!stats.totals_complete);
        assert!(stats.download_bytes_per_second.is_none());
        meter.pause(now + Duration::from_secs(2));
        assert!(!meter.snapshot().unwrap().current);
        meter.start(now + Duration::from_secs(12));
        meter.observe(sample(7, 8), now + Duration::from_secs(12));
        let stats = meter.snapshot().unwrap();
        assert_eq!(
            (stats.received_bytes.as_str(), stats.sent_bytes.as_str()),
            ("127", "68")
        );
        assert_eq!(stats.connected_millis, "2000");
        assert_eq!(stats.elapsed_millis, "12000");
        assert!(stats.download_bytes_per_second.is_none());
    }
    #[test]
    fn gaps_and_unavailable_samples_clear_rates_without_discarding_totals() {
        let now = Instant::now();
        let mut meter = Meter::default();
        meter.start(now);
        meter.observe(sample(100, 0), now);
        meter.observe(sample(800, 0), now + Duration::from_secs(7));
        assert!(
            meter
                .snapshot()
                .unwrap()
                .download_bytes_per_second
                .is_none()
        );
        meter.observe(sample(900, 0), now + Duration::from_secs(8));
        assert_eq!(
            meter
                .snapshot()
                .unwrap()
                .download_bytes_per_second
                .as_deref(),
            Some("100")
        );
        meter.unavailable(now + Duration::from_secs(9));
        assert!(!meter.snapshot().unwrap().current);
        meter.observe(sample(1000, 0), now + Duration::from_secs(10));
        assert!(
            meter
                .snapshot()
                .unwrap()
                .download_bytes_per_second
                .is_none()
        );
        assert_eq!(meter.snapshot().unwrap().received_bytes, "1000");
        assert!(meter.snapshot().unwrap().totals_complete);
    }
    #[test]
    fn a_retry_before_any_measurement_still_marks_later_totals_incomplete() {
        let now = Instant::now();
        let mut meter = Meter::default();
        meter.start(now);
        meter.pause(now + Duration::from_secs(1));
        assert!(meter.snapshot().is_none());
        meter.start(now + Duration::from_secs(2));
        meter.observe(sample(10, 20), now + Duration::from_secs(2));
        assert!(!meter.snapshot().unwrap().totals_complete);
        assert_eq!(meter.snapshot().unwrap().connected_millis, "1000");
    }

    fn direct(received_bytes: u64, sent_bytes: u64, outside: Option<(u64, u64)>) -> CounterSample {
        CounterSample {
            direct: outside.map(|(received_bytes, sent_bytes)| DirectSample {
                received_bytes,
                sent_bytes,
            }),
            ..sample(received_bytes, sent_bytes)
        }
    }

    #[test]
    fn direct_rates_cover_the_tunnels_window_and_totals_survive_a_missed_read() {
        let now = Instant::now();
        let at = |millis| now + Duration::from_millis(millis);
        let mut meter = Meter::default();
        meter.start(now);
        meter.observe(sample(0, 0), now);
        // Platforms without the counters report none.
        assert!(meter.snapshot().unwrap().direct.is_none());
        meter.observe(direct(10, 0, Some((1_000, 200))), at(1_000));
        let outside = meter.snapshot().unwrap().direct.unwrap();
        // The first reading counts everything since the guard was installed.
        assert_eq!(
            (outside.received_bytes.as_str(), outside.sent_bytes.as_str()),
            ("1000", "200")
        );
        assert!(outside.download_bytes_per_second.is_none());
        assert!(outside.totals_complete);
        meter.observe(direct(510, 0, Some((1_500, 300))), at(1_500));
        let stats = meter.snapshot().unwrap();
        assert_eq!(stats.download_bytes_per_second.as_deref(), Some("1000"));
        let outside = stats.direct.unwrap();
        assert_eq!(outside.download_bytes_per_second.as_deref(), Some("1000"));
        assert_eq!(outside.upload_bytes_per_second.as_deref(), Some("200"));
        // A failed read keeps the totals and gives no rate for that sample.
        meter.observe(direct(600, 0, None), at(2_500));
        let stats = meter.snapshot().unwrap();
        assert!(stats.download_bytes_per_second.is_some());
        let outside = stats.direct.unwrap();
        assert_eq!(outside.received_bytes, "1500");
        assert!(outside.download_bytes_per_second.is_none());
        // The next reading counts what the missed one would have, but its
        // window starts at the missed sample, so it has no rate either.
        meter.observe(direct(700, 0, Some((4_500, 300))), at(3_500));
        let outside = meter.snapshot().unwrap().direct.unwrap();
        assert_eq!(outside.received_bytes, "4500");
        assert!(outside.download_bytes_per_second.is_none());
        assert!(outside.totals_complete);
        meter.observe(direct(800, 0, Some((5_500, 300))), at(4_500));
        let outside = meter.snapshot().unwrap().direct.unwrap();
        assert_eq!(outside.download_bytes_per_second.as_deref(), Some("1000"));
        meter.unavailable(at(5_000));
        let outside = meter.snapshot().unwrap().direct.unwrap();
        assert!(outside.download_bytes_per_second.is_none());
        assert_eq!(outside.received_bytes, "5500");
    }

    #[test]
    fn direct_totals_follow_the_tunnels_reset_and_retry_rules() {
        let now = Instant::now();
        let at = |seconds| now + Duration::from_secs(seconds);
        let mut meter = Meter::default();
        meter.start(now);
        meter.observe(direct(0, 0, Some((100, 10))), now);
        // A replaced guard starts its counters again: no rate, totals kept.
        meter.observe(direct(5, 5, Some((40, 5))), at(1));
        let stats = meter.snapshot().unwrap();
        assert!(stats.totals_complete);
        assert!(stats.download_bytes_per_second.is_some());
        let outside = stats.direct.unwrap();
        assert_eq!(
            (outside.received_bytes.as_str(), outside.sent_bytes.as_str()),
            ("140", "15")
        );
        assert!(outside.download_bytes_per_second.is_none());
        assert!(!outside.totals_complete);

        let mut meter = Meter::default();
        meter.start(now);
        meter.observe(direct(0, 0, Some((100, 10))), now);
        // A gap longer than the rate window gives neither path a rate.
        meter.observe(direct(0, 0, Some((200, 10))), at(7));
        assert!(
            meter
                .snapshot()
                .unwrap()
                .direct
                .unwrap()
                .download_bytes_per_second
                .is_none()
        );
        meter.pause(at(8));
        assert!(!meter.snapshot().unwrap().direct.unwrap().totals_complete);
        // A retry installs the guard again: its first reading is all new.
        meter.start(at(20));
        meter.observe(direct(1, 1, Some((30, 3))), at(20));
        let outside = meter.snapshot().unwrap().direct.unwrap();
        assert_eq!(
            (outside.received_bytes.as_str(), outside.sent_bytes.as_str()),
            ("230", "13")
        );
        assert!(!outside.totals_complete);
        meter.observe(direct(2, 2, Some((130, 3))), at(21));
        let outside = meter.snapshot().unwrap().direct.unwrap();
        assert_eq!(outside.download_bytes_per_second.as_deref(), Some("100"));
    }

    #[test]
    fn overflow_is_bounded_and_reported_without_panicking_or_wrapping() {
        let now = Instant::now();
        let mut meter = Meter::default();
        meter.start(now);
        meter.observe(sample(0, 0), now);
        meter.observe(sample(u64::MAX, 0), now + Duration::from_nanos(1));
        assert!(
            meter
                .snapshot()
                .unwrap()
                .download_bytes_per_second
                .is_none()
        );
        meter.pause(now + Duration::from_secs(1));
        meter.start(now + Duration::from_secs(2));
        meter.observe(sample(5, 0), now + Duration::from_secs(2));
        let stats = meter.snapshot().unwrap();
        assert_eq!(stats.received_bytes, u64::MAX.to_string());
        assert!(!stats.totals_complete);
    }
}

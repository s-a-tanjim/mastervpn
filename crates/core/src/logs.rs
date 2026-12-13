//! The controller's log: levelled records kept in a bounded buffer that the
//! desktop reads from a cursor.
//!
//! Records must never hold secrets: no keys, passwords, challenge responses or
//! profile text. Addresses and destinations are allowed, so reading the log
//! needs the same authorization as changing networking.
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::Duration;
use ts_rs::TS;

/// Records kept; older ones are dropped first.
pub const CAPACITY: usize = 2000;
/// At most this many records travel in one reply…
pub const BATCH: usize = 500;
/// …and at most about this many bytes of JSON.
pub const BATCH_BYTES: usize = 128 * 1024;
/// A record's JSON beside its message, generously.
const RECORD_OVERHEAD: usize = 160;
/// Longer messages are cut at a character boundary.
pub const MAX_MESSAGE_BYTES: usize = 1024;
/// The same message again within this time is counted, not recorded.
const REPEAT_WINDOW: Duration = Duration::from_secs(10);

/// Most to least severe; the order is the filter's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

impl LogLevel {
    /// The syslog priority journald reads from a `<N>` line prefix.
    pub fn syslog_priority(self) -> u8 {
        match self {
            Self::Error => 3,
            Self::Warn => 4,
            Self::Info => 6,
            Self::Debug => 7,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }
}

/// Numbers are decimal strings so the desktop never rounds them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LogRecord {
    /// Increases by one per record for the controller's lifetime.
    pub sequence: String,
    pub unix_millis: String,
    pub level: LogLevel,
    /// The part of the controller that wrote it, such as `request` or `engine`.
    pub source: String,
    pub message: String,
}

/// Records after a cursor, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LogBatch {
    pub records: Vec<LogRecord>,
    /// The cursor for the next read: the last sequence this reply covers.
    pub next: String,
    /// Records after the cursor were dropped before this read.
    pub missed: bool,
    /// More records are waiting after `next`.
    pub more: bool,
}

/// The buffer behind the log, without a clock or output of its own.
#[derive(Debug, Default)]
pub struct LogBuffer {
    records: VecDeque<Stored>,
    sequence: u64,
    /// The last record written, for collapsing repeats.
    last: Option<Repeat>,
}

#[derive(Debug)]
struct Stored {
    sequence: u64,
    unix_millis: u64,
    level: LogLevel,
    source: &'static str,
    message: String,
}

#[derive(Debug)]
struct Repeat {
    level: LogLevel,
    source: &'static str,
    message: String,
    /// Time of the last copy that was written or counted.
    at: Duration,
    suppressed: u32,
}

/// What a caller should print after [`LogBuffer::push`].
#[derive(Debug, PartialEq, Eq)]
pub enum Pushed {
    /// A record as stored, message possibly shortened.
    Written {
        level: LogLevel,
        source: &'static str,
        message: String,
    },
    /// A repeat inside the window; nothing to print.
    Repeated,
}

impl LogBuffer {
    /// Adds a record. `now` is the wall clock since the Unix epoch. A record
    /// equal to the previous one within [`REPEAT_WINDOW`] is only counted;
    /// the next different record, or the next copy after the window, first
    /// notes how many copies were dropped.
    pub fn push(
        &mut self,
        level: LogLevel,
        source: &'static str,
        message: &str,
        now: Duration,
    ) -> Vec<Pushed> {
        let message = shorten(message);
        let mut out = Vec::new();
        if let Some(last) = &mut self.last
            && last.level == level
            && last.source == source
            && last.message == message
            && now.saturating_sub(last.at) < REPEAT_WINDOW
        {
            last.at = now;
            last.suppressed += 1;
            return vec![Pushed::Repeated];
        }
        if let Some(last) = self.last.take()
            && last.suppressed > 0
        {
            let note = format!(
                "The previous message repeated {} more {}.",
                last.suppressed,
                if last.suppressed == 1 {
                    "time"
                } else {
                    "times"
                }
            );
            self.store(last.level, last.source, note.clone(), last.at);
            out.push(Pushed::Written {
                level: last.level,
                source: last.source,
                message: note,
            });
        }
        self.store(level, source, message.clone(), now);
        self.last = Some(Repeat {
            level,
            source,
            message: message.clone(),
            at: now,
            suppressed: 0,
        });
        out.push(Pushed::Written {
            level,
            source,
            message,
        });
        out
    }

    fn store(&mut self, level: LogLevel, source: &'static str, message: String, at: Duration) {
        self.sequence += 1;
        if self.records.len() == CAPACITY {
            self.records.pop_front();
        }
        self.records.push_back(Stored {
            sequence: self.sequence,
            unix_millis: u64::try_from(at.as_millis()).unwrap_or(u64::MAX),
            level,
            source,
            message,
        });
    }

    /// Records with a sequence above `after`, at most [`BATCH`] of them.
    /// `None` reads from the oldest record kept, and so does a cursor ahead
    /// of the last record: it came from before the controller restarted.
    pub fn read(&self, after: Option<u64>) -> LogBatch {
        let after = after.filter(|after| *after <= self.sequence).unwrap_or(0);
        let dropped_through = self.sequence - self.records.len() as u64;
        let missed = after < dropped_through;
        let mut bytes = 0;
        let records: Vec<_> = self
            .records
            .iter()
            .filter(|record| record.sequence > after)
            .take(BATCH)
            // A quote or backslash doubles when escaped; the first record
            // always goes, so a reader never stalls.
            .take_while(|record| {
                bytes += RECORD_OVERHEAD + 2 * record.message.len();
                bytes <= BATCH_BYTES || bytes == RECORD_OVERHEAD + 2 * record.message.len()
            })
            .map(|record| LogRecord {
                sequence: record.sequence.to_string(),
                unix_millis: record.unix_millis.to_string(),
                level: record.level,
                source: record.source.to_string(),
                message: record.message.clone(),
            })
            .collect();
        let next = records
            .last()
            .map_or(after, |record| record.sequence.parse().unwrap_or(after));
        LogBatch {
            more: next < self.sequence,
            records,
            next: next.to_string(),
            missed,
        }
    }
}

/// One line, at most [`MAX_MESSAGE_BYTES`], cut at a character boundary.
fn shorten(message: &str) -> String {
    let line: String = message
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if line.len() <= MAX_MESSAGE_BYTES {
        return line;
    }
    let mut end = MAX_MESSAGE_BYTES - '…'.len_utf8();
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &line[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64) -> Duration {
        Duration::from_secs(1_700_000_000 + seconds)
    }

    fn messages(batch: &LogBatch) -> Vec<&str> {
        batch.records.iter().map(|r| r.message.as_str()).collect()
    }

    #[test]
    fn reads_from_a_cursor_in_order() {
        let mut log = LogBuffer::default();
        assert_eq!(
            log.read(None),
            LogBatch {
                records: vec![],
                next: "0".into(),
                missed: false,
                more: false
            }
        );
        log.push(LogLevel::Info, "request", "one", at(0));
        log.push(LogLevel::Error, "engine", "two", at(1));
        let all = log.read(None);
        assert_eq!(messages(&all), ["one", "two"]);
        assert_eq!(all.next, "2");
        assert_eq!(all.records[1].level, LogLevel::Error);
        assert_eq!(all.records[1].source, "engine");
        assert_eq!(all.records[0].unix_millis, "1700000000000");
        assert!(!all.missed && !all.more);
        log.push(LogLevel::Debug, "request", "three", at(2));
        let later = log.read(Some(2));
        assert_eq!(messages(&later), ["three"]);
        assert_eq!(log.read(Some(3)).records, vec![]);
        assert_eq!(log.read(Some(3)).next, "3");
        // A cursor from before a restart reads everything again.
        assert_eq!(messages(&log.read(Some(99))), ["one", "two", "three"]);
    }

    #[test]
    fn drops_the_oldest_records_and_says_a_reader_missed_some() {
        let mut log = LogBuffer::default();
        for n in 0..CAPACITY + 10 {
            log.push(
                LogLevel::Info,
                "engine",
                &format!("record {n}"),
                at(n as u64 * 20),
            );
        }
        let first = log.read(None);
        assert!(first.missed);
        assert_eq!(first.records.len(), BATCH);
        assert_eq!(first.records[0].sequence, "11");
        assert!(first.more);
        let behind = log.read(Some(5));
        assert!(behind.missed);
        assert_eq!(behind.records[0].sequence, "11");
        let current = log.read(Some(11));
        assert!(!current.missed);
        assert_eq!(current.records[0].sequence, "12");
    }

    #[test]
    fn repeats_within_the_window_are_counted_then_noted_once() {
        let mut log = LogBuffer::default();
        let written = |level, source, message: &str| Pushed::Written {
            level,
            source,
            message: message.into(),
        };
        assert_eq!(
            log.push(LogLevel::Warn, "engine", "lost", at(0)),
            [written(LogLevel::Warn, "engine", "lost")]
        );
        for n in 1..=3 {
            assert_eq!(
                log.push(LogLevel::Warn, "engine", "lost", at(n)),
                [Pushed::Repeated]
            );
        }
        // Another source with the same text is a different record.
        // The note keeps the repeated record's level and source.
        let next = log.push(LogLevel::Info, "dns", "lost", at(4));
        assert_eq!(
            next,
            [
                written(
                    LogLevel::Warn,
                    "engine",
                    "The previous message repeated 3 more times."
                ),
                written(LogLevel::Info, "dns", "lost"),
            ]
        );
        let batch = log.read(None);
        assert_eq!(batch.records.len(), 3);
        assert_eq!(batch.records[1].source, "engine");
        assert_eq!(batch.records[1].unix_millis, "1700000003000");
        // A copy after the window is written again.
        assert_eq!(log.push(LogLevel::Info, "dns", "lost", at(30)).len(), 1);
    }

    #[test]
    fn a_batch_of_the_longest_quoted_messages_fits_its_byte_bound() {
        let mut log = LogBuffer::default();
        let long = "\"".repeat(MAX_MESSAGE_BYTES);
        for n in 0..BATCH {
            log.push(
                LogLevel::Debug,
                "request",
                &format!("{n}{long}"),
                at(n as u64 * 20),
            );
        }
        let batch = log.read(None);
        assert!(batch.more && batch.records.len() < BATCH);
        assert!(serde_json::to_vec(&batch).unwrap().len() <= BATCH_BYTES);
        let next = log.read(batch.next.parse().ok());
        assert_eq!(
            next.records[0].sequence.parse::<usize>().unwrap(),
            batch.records.len() + 1
        );
    }

    #[test]
    fn messages_are_one_bounded_line() {
        let mut log = LogBuffer::default();
        log.push(LogLevel::Info, "request", "a\nb\tc", at(0));
        let long = "é".repeat(MAX_MESSAGE_BYTES);
        log.push(LogLevel::Info, "request", &long, at(1));
        let batch = log.read(None);
        assert_eq!(batch.records[0].message, "a b c");
        let cut = &batch.records[1].message;
        assert!(cut.len() <= MAX_MESSAGE_BYTES && cut.ends_with('…'));
    }

    #[test]
    fn levels_order_from_most_severe() {
        assert!(LogLevel::Error < LogLevel::Warn && LogLevel::Info < LogLevel::Debug);
        assert_eq!(LogLevel::Warn.syslog_priority(), 4);
        assert_eq!(serde_json::to_string(&LogLevel::Warn).unwrap(), "\"warn\"");
    }
}

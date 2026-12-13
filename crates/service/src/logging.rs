//! The controller's log. Every record goes to stderr, which systemd sends to
//! the journal with the record's priority, and into a bounded buffer that
//! authorized users read over IPC (`Command::Logs`).
//!
//! Never log secrets: keys, passwords, challenge responses, profile text or
//! the OpenVPN engine's display text.
use mastervpn_core::logs::{LogBatch, LogBuffer, LogLevel, Pushed};
use std::{
    sync::{Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

fn buffer() -> &'static Mutex<LogBuffer> {
    static BUFFER: OnceLock<Mutex<LogBuffer>> = OnceLock::new();
    BUFFER.get_or_init(Default::default)
}

/// Under systemd, stderr is a journal stream and a `<N>` prefix sets each
/// line's priority; elsewhere lines carry a readable level instead.
fn journal() -> bool {
    static JOURNAL: OnceLock<bool> = OnceLock::new();
    *JOURNAL.get_or_init(|| std::env::var_os("JOURNAL_STREAM").is_some())
}

/// Records one message. Use the `log_*!` macros rather than calling this.
pub fn record(level: LogLevel, source: &'static str, message: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let written = match buffer().lock() {
        Ok(mut buffer) => buffer.push(level, source, message, now),
        Err(_) => return,
    };
    for pushed in written {
        if let Pushed::Written {
            level,
            source,
            message,
        } = pushed
        {
            if journal() {
                eprintln!("<{}>{source}: {message}", level.syslog_priority());
            } else {
                eprintln!("{} {source}: {message}", level.label());
            }
        }
    }
}

/// Records after `after`; see [`LogBuffer::read`].
pub fn read(after: Option<u64>) -> LogBatch {
    buffer()
        .lock()
        .map(|buffer| buffer.read(after))
        .unwrap_or_else(|_| LogBuffer::default().read(None))
}

/// `log_error!("source", "format", args…)`; likewise `log_warn!`,
/// `log_info!` and `log_debug!`.
#[macro_export]
macro_rules! log_error {
    ($source:literal, $($message:tt)+) => {
        $crate::logging::record(
            mastervpn_core::logs::LogLevel::Error, $source, &format!($($message)+))
    };
}

#[macro_export]
macro_rules! log_warn {
    ($source:literal, $($message:tt)+) => {
        $crate::logging::record(
            mastervpn_core::logs::LogLevel::Warn, $source, &format!($($message)+))
    };
}

#[macro_export]
macro_rules! log_info {
    ($source:literal, $($message:tt)+) => {
        $crate::logging::record(
            mastervpn_core::logs::LogLevel::Info, $source, &format!($($message)+))
    };
}

#[macro_export]
macro_rules! log_debug {
    ($source:literal, $($message:tt)+) => {
        $crate::logging::record(
            mastervpn_core::logs::LogLevel::Debug, $source, &format!($($message)+))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_reach_the_shared_buffer_in_order() {
        let before: u64 = read(None).next.parse().unwrap();
        crate::log_warn!("test", "first {}", 1);
        crate::log_debug!("test", "second");
        let batch = read(Some(before));
        let ours: Vec<_> = batch
            .records
            .iter()
            .filter(|record| record.source == "test")
            .map(|record| (record.level, record.message.as_str()))
            .collect();
        assert_eq!(
            ours,
            [(LogLevel::Warn, "first 1"), (LogLevel::Debug, "second")]
        );
    }
}

//! What a log record becomes in the Windows Event Log: its event ID and text.
//! The records themselves are those of [`crate::logging`]; `windows::event_log`
//! writes them.
//!
//! Any signed-in user can read the Application log, unlike the service's own
//! log file, so IP addresses are left out here.
use mastervpn_core::logs::LogLevel;
use std::net::{IpAddr, SocketAddr};

/// Stable event IDs by the part of the service that wrote the record, listed
/// in docs/windows.md. `EventCreate.exe`, whose message table shows our
/// events, only knows IDs from 1 to 1000.
pub(crate) fn event_id(source: &str) -> u32 {
    match source {
        "service" => 100,
        "session" => 200,
        "engine" | "tunnel" => 300,
        "lockdown" => 400,
        "request" => 500,
        _ => 900,
    }
}

/// Whether records of this level go to the Event Log; debug ones stay in the
/// log file.
pub(crate) fn is_reported(level: LogLevel) -> bool {
    level != LogLevel::Debug
}

/// The event's only insertion string. `message` comes from the log buffer:
/// one line of bounded length without control characters.
pub(crate) fn event_text(source: &str, message: &str) -> String {
    inert(&without_addresses(&format!("{source}: {message}")))
}

/// Event viewers expand `%1` and `%%1` inside insertion strings too. A space
/// after each percent sign leaves nothing to expand.
fn inert(text: &str) -> String {
    text.replace('%', "% ")
}

fn without_addresses(text: &str) -> String {
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-');
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(part) {
        let (before, from) = rest.split_at(start);
        out.push_str(before);
        let end = from.find(|c| !part(c)).unwrap_or(from.len());
        let (word, after) = from.split_at(end);
        match address_length(word) {
            Some(length) => {
                out.push_str("<address>");
                out.push_str(&word[length..]);
            }
            None => out.push_str(word),
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// The length of the address (with its port) `word` consists of, apart from
/// punctuation after it.
fn address_length(word: &str) -> Option<usize> {
    [
        word,
        word.trim_end_matches('.'),
        word.trim_end_matches([':', '.']),
    ]
    .into_iter()
    .find(|word| word.parse::<IpAddr>().is_ok() || word.parse::<SocketAddr>().is_ok())
    .map(str::len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_source_has_an_id_the_message_table_knows() {
        for (source, id) in [
            ("service", 100),
            ("session", 200),
            ("engine", 300),
            ("tunnel", 300),
            ("lockdown", 400),
            ("request", 500),
            ("anything else", 900),
        ] {
            assert_eq!(event_id(source), id);
            assert!((1..=1000).contains(&id));
        }
    }

    #[test]
    fn debug_records_stay_in_the_log_file() {
        assert!(is_reported(LogLevel::Error));
        assert!(is_reported(LogLevel::Warn));
        assert!(is_reported(LogLevel::Info));
        assert!(!is_reported(LogLevel::Debug));
    }

    #[test]
    fn no_percent_sequence_survives_to_be_expanded() {
        assert_eq!(
            event_text("engine", "%1 %%2 %n 50%"),
            "engine: % 1 % % 2 % n 50% "
        );
    }

    #[test]
    fn addresses_are_left_out_and_other_text_is_kept() {
        for (message, expected) in [
            ("to 192.0.2.7.", "to <address>."),
            ("to 192.0.2.7:51820, again", "to <address>, again"),
            ("to [2001:db8::7]:443", "to [<address>]:443"),
            ("to 2001:db8::7: refused", "to <address>: refused"),
            ("net 2001:db8::/32", "net <address>/32"),
            ("on fe80::1%12", "on <address>% 12"),
            ("::1", "<address>"),
            ("Version 0.2.1 at 12:30:45.", "Version 0.2.1 at 12:30:45."),
            ("std::io::Error in café", "std::io::Error in café"),
        ] {
            assert_eq!(event_text("t", message), format!("t: {expected}"));
        }
    }
}

use crate::input::Input;
use mastervpn_core::{
    connection::model::FailureCode,
    remote_access::openconnect::{
        MAX_REPORT, Report,
        channel::{Malformed, Message, Reader, Status},
        tunnel_message,
    },
};

/// The longest message of the helper: a header and a report.
const LONGEST: usize = 8 + MAX_REPORT;

/// What the controller makes of a helper's whole stream.
#[derive(Debug, PartialEq)]
struct Heard {
    messages: Vec<Message>,
    end: Result<(), Malformed>,
    /// How much of the stream was taken, and how much of that was messages.
    taken: usize,
    read: usize,
}

/// Reads `stream` in pieces of `sizes`, over and over; 0 is all that is left.
fn hear(browser: bool, stream: &[u8], sizes: &[u8]) -> Heard {
    let mut reader = Reader::new(browser);
    let mut messages = Vec::new();
    // Where the next message starts.
    let mut start = 0;
    let mut given = 0;
    for size in sizes.iter().cycle() {
        let left = &stream[given..];
        if left.is_empty() {
            break;
        }
        let mut piece = match usize::from(*size) {
            0 => left,
            size => &left[..size.min(left.len())],
        };
        given += piece.len();
        loop {
            let result = reader.next(&mut piece);
            let taken = given - piece.len();
            // All the reader can hold is what it took since the last message.
            assert!(taken - start <= LONGEST);
            match result {
                Ok(Some(message)) => {
                    check_message(&message, &stream[start..taken]);
                    messages.push(message);
                    start = taken;
                }
                Ok(None) => {
                    assert!(piece.is_empty());
                    // A header is refused before its body is waited for.
                    if let [_, kind, _, _, length @ ..] = &stream[start..taken]
                        && let Some(length) = length.first_chunk()
                    {
                        let length = u32::from_be_bytes(*length) as usize;
                        assert!(matches!((kind, length), (17, 1..=MAX_REPORT) | (18, 2)));
                    }
                    break;
                }
                Err(error) => {
                    // Whatever comes next, the helper's rest or a good message.
                    for next in [&stream[taken..], &[], &[0, 16, 0, 0, 0, 0, 0, 0]] {
                        let mut input = next;
                        assert_eq!(reader.next(&mut input), Err(error));
                        assert_eq!(input, next);
                    }
                    assert_eq!(reader.finish(), Err(error));
                    return Heard {
                        messages,
                        end: Err(error),
                        taken,
                        read: start,
                    };
                }
            }
        }
        // A read of nothing changes nothing.
        assert_eq!(reader.next(&mut &[][..]), Ok(None));
    }
    Heard {
        messages,
        end: reader.finish(),
        taken: given,
        read: start,
    }
}

/// The message is the one `bytes` hold, and all of them.
fn check_message(message: &Message, bytes: &[u8]) {
    let (header, body) = bytes.split_at(8);
    let kind = match message {
        Message::Reached => 16,
        Message::SignIn(page) => {
            assert_eq!(Report::parse(body), Ok(Report::SignIn(page.clone())));
            17
        }
        Message::Tunnel(tunnel) => {
            assert_eq!(Report::parse(body), Ok(Report::Tunnel(tunnel.clone())));
            17
        }
        Message::Reconnecting => 19,
        Message::Reconnected => 20,
        Message::Ended { status, .. } => {
            assert_eq!(body, (*status as u16).to_be_bytes());
            18
        }
    };
    assert_eq!(header[..4], [0, kind, 0, 0]);
    assert_eq!(header[4..], (body.len() as u32).to_be_bytes());
}

/// REACHED, a page if the browser was chosen, the tunnel, any number of lost
/// and new connections, and the end, which may come at any time.
fn check_order(browser: bool, messages: &[Message]) {
    let ended = matches!(messages.last(), Some(Message::Ended { .. }));
    let (before, end) = messages.split_at(messages.len() - usize::from(ended));
    let mut rest = before;
    let mut carried = false;
    if let [Message::Reached, more @ ..] = rest {
        rest = more;
        if let [Message::SignIn(_), more @ ..] = rest {
            assert!(browser);
            rest = more;
        }
        if let [Message::Tunnel(_), more @ ..] = rest {
            carried = true;
            let reconnects = |message: &&Message| {
                matches!(message, Message::Reconnecting | Message::Reconnected)
            };
            rest = &more[more.iter().take_while(reconnects).count()..];
        }
    }
    assert!(rest.is_empty(), "out of turn: {rest:?}");
    // The end of a tunnel is a lost connection, whatever the helper says.
    if carried && let [Message::Ended { status, failure }] = end {
        let expected = match status {
            Status::CompressionForced => FailureCode::UnsupportedConfiguration,
            _ => FailureCode::Transport,
        };
        assert_eq!(*failure, expected);
    }
}

/// Input: whether the browser sign-in was chosen, the sizes of four pieces,
/// then the stream of a helper that a VPN server has taken over.
pub fn openconnect_channel(data: &[u8]) -> bool {
    let mut input = Input::new(data);
    let browser = input.u8() & 1 == 1;
    let sizes: [u8; 4] = input.array();
    let stream = input.take(data.len());
    let whole = hear(browser, stream, &[0]);
    assert_eq!(hear(browser, stream, &sizes), whole);
    check_order(browser, &whole.messages);
    let ended = matches!(whole.messages.last(), Some(Message::Ended { .. }));
    match whole.end {
        Ok(()) => assert!(ended && whole.read == stream.len()),
        Err(Malformed::CutShort) => assert!(!ended && whole.taken == stream.len()),
        // Not one byte is taken after the end.
        Err(error) if ended => assert!(error == Malformed::Turn && whole.taken == whole.read),
        Err(_) => {}
    }
    whole.end.is_ok()
}

/// Input: what the process standing between the VPN server and the
/// controller reports about the tunnel, or the page to sign in at. Every
/// value in it is the server's.
pub fn openconnect_report(data: &[u8]) -> bool {
    // The program that writes reports reads the same values raw.
    let raw = String::from_utf8_lossy(data).into_owned();
    if let Some(message) = tunnel_message(|_| Some(raw.clone())) {
        let _ = Report::parse(message.as_bytes());
    }
    match Report::parse(data) {
        Ok(Report::Tunnel(report)) => {
            let families = [true, false].map(|ipv4| {
                report
                    .addresses
                    .iter()
                    .filter(|address| address.addr().is_ipv4() == ipv4)
                    .count()
            });
            assert!(families.iter().all(|count| *count <= 1));
            assert!(families != [0, 0]);
            for (count, ipv4) in families.into_iter().zip([true, false]) {
                assert!(count == 1 || !report.carries(ipv4));
            }
            assert!((576..=1500).contains(&report.mtu));
            for address in report.addresses.iter().map(|net| net.addr()) {
                assert!(!address.is_loopback() && !address.is_unspecified());
            }
            for server in &report.dns {
                assert!(!server.is_loopback() && !server.is_multicast());
            }
            assert!(report.dns.len() <= 8 && report.domains.len() <= 64);
            true
        }
        Ok(Report::SignIn(Ok(page))) => {
            assert!(page.url().starts_with(&format!("https://{}/", page.host())));
            true
        }
        Ok(Report::SignIn(Err(_))) | Err(_) => false,
    }
}

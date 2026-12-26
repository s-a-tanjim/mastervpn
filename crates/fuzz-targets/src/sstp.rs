use crate::{
    input::Input,
    ppp::{bring_up, check_link, identity},
};
use mastervpn_pptp::link::Encryption;
use mastervpn_sstp::{
    Config, Failure, Output, Session,
    http::{self, MAX_REPLY},
    packet::{self, Control, MAX_PACKET, Packet},
};
use std::time::Duration;

/// Input: the server's answer to the HTTPS request, and what follows it.
pub fn sstp_reply(data: &[u8]) -> bool {
    match http::reply(data) {
        Ok(Some(length)) => {
            assert!(length <= MAX_REPLY);
            assert!(data.starts_with(b"HTTP/1.1 200") && data[..length].ends_with(b"\r\n\r\n"));
            // Incomplete until its last byte, and then the same reply.
            assert_eq!(http::reply(&data[..length - 1]), Ok(None));
            assert_eq!(http::reply(&data[..length]), Ok(Some(length)));
            true
        }
        Ok(None) => {
            assert!(data.len() < MAX_REPLY);
            false
        }
        Err(Failure::HttpStatus(status)) => {
            assert!(status < 1000 && status != 200);
            false
        }
        Err(failure) => {
            assert_eq!(failure, Failure::Protocol);
            false
        }
    }
}

/// `body` as a packet of its own: data, or a control message.
fn framed(control: bool, body: &[u8]) -> Vec<u8> {
    let body = &body[..body.len().min(MAX_PACKET - 4)];
    let length = (4 + body.len()) as u16;
    [&[0x10, u8::from(control)][..], &length.to_be_bytes(), body].concat()
}

/// Input: SSTP packets as they follow each other on the stream. The whole of
/// it is a control message's body too.
pub fn sstp_packet(data: &[u8]) -> bool {
    if data.len() <= MAX_PACKET - 4 {
        let message = framed(true, data);
        match packet::control(data) {
            Ok(control) => assert_eq!(
                packet::parse(&message),
                Ok(Some((Packet::Control(control), message.len())))
            ),
            Err(malformed) => assert_eq!(packet::parse(&message), Err(malformed)),
        }
    }
    let mut rest = data;
    while !rest.is_empty() {
        let Ok(Some((packet, length))) = packet::parse(rest) else {
            return false;
        };
        assert!((4..=MAX_PACKET).contains(&length));
        assert_eq!(packet::parse(&rest[..length - 1]), Ok(None));
        if let Packet::Data(frame) = packet {
            let again = packet::data(frame).unwrap();
            assert_eq!(packet::parse(&again), Ok(Some((packet, length))));
        }
        rest = &rest[length..];
    }
    !data.is_empty()
}

const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n";

/// Call Connect Acknowledge: one crypto binding request, for either hash.
fn connect_ack() -> Vec<u8> {
    let mut body = vec![
        0,
        2,
        0,
        1,
        0,
        packet::CRYPTO_BINDING_REQUEST,
        0,
        40,
        0,
        0,
        0,
        3,
    ];
    body.extend_from_slice(&[7; 32]);
    framed(true, &body)
}

/// A session and whether it has sent the crypto binding.
struct Client {
    session: Session,
    bound: bool,
}

impl Client {
    /// 0: nothing answered; 1: the HTTPS request; 2: the call, so PPP starts;
    /// 3: LCP; 4: signed in; 5: the link is up.
    fn at_phase(phase: u8) -> Self {
        let config = Config {
            identity: identity(),
            host: "vpn.example.com".into(),
            certificate: [3; 32],
            correlation: [4; 16],
        };
        let mut client = Self {
            session: Session::client(config, Duration::ZERO).unwrap(),
            bound: false,
        };
        assert!(matches!(client.session.poll(), Some(Output::Stream(_))));
        if phase >= 1 {
            client.session.received(REPLY, Duration::ZERO).unwrap();
            client.outputs();
        }
        if phase >= 2 {
            let ack = connect_ack();
            client.session.received(&ack, Duration::ZERO).unwrap();
            bring_up(phase - 2, Encryption::Transport, |frame| {
                if let Some(frame) = frame {
                    let packet = framed(false, &frame);
                    client.session.received(&packet, Duration::ZERO).unwrap();
                }
                client.outputs().iter().filter_map(frame_in).collect()
            });
        }
        assert_eq!(client.bound, phase >= 4);
        assert_eq!(client.session.link().is_some(), phase == 5);
        client
    }

    fn outputs(&mut self) -> Vec<Output> {
        let outputs: Vec<_> = std::iter::from_fn(|| self.session.poll()).collect();
        for output in &outputs {
            match output {
                Output::Stream(bytes) => {
                    // One whole packet. Call Connected is the longest of the
                    // two messages only a client sends.
                    let (packet, length) = packet::parse(bytes).unwrap().unwrap();
                    assert_eq!(length, bytes.len());
                    self.bound |= packet == Packet::Control(Control::ClientOnly) && length == 112;
                }
                Output::Ip(packet) => assert!(self.bound && packet[0] >> 4 == 4),
            }
        }
        assert!(self.bound || self.session.link().is_none());
        check_link(self.session.link());
        outputs
    }

    fn received(&mut self, pieces: &[&[u8]], now: Duration) -> (Result<(), Failure>, Vec<Output>) {
        let result = pieces
            .iter()
            .try_for_each(|piece| self.session.received(piece, now));
        (result, self.outputs())
    }
}

fn frame_in(output: &Output) -> Option<Vec<u8>> {
    let Output::Stream(bytes) = output else {
        return None;
    };
    match packet::parse(bytes) {
        Ok(Some((Packet::Data(frame), _))) => Some(frame.to_vec()),
        _ => None,
    }
}

/// Input: a phase, then steps of a hostile server (and the clock) from there.
pub fn sstp_session(data: &[u8]) -> bool {
    let mut input = Input::new(data);
    let phase = input.u8() % 6;
    let mut client = Client::at_phase(phase);
    // TLS may hand over the stream in any pieces.
    let mut split = Client::at_phase(phase);
    let mut now = Duration::ZERO;
    while !input.is_empty() {
        let step = input.u8();
        let length = usize::from(input.u16()) % 8192;
        let result = match step % 5 {
            kind @ 0..=2 => {
                let bytes = match kind {
                    0 => input.take(length).to_vec(),
                    kind => framed(kind == 1, input.take(length)),
                };
                let whole = client.received(&[&bytes], now);
                let pieces: Vec<_> = bytes.chunks(7).collect();
                assert_eq!(split.received(&pieces, now), whole);
                whole.0
            }
            3 => {
                now += Duration::from_millis(100 * length as u64);
                let result = client.session.tick(now);
                assert_eq!(split.session.tick(now), result);
                result
            }
            _ => {
                let packet = input.take(length);
                let sent = client.session.send_ip(packet, now);
                assert_eq!(split.session.send_ip(packet, now), sent);
                Ok(())
            }
        };
        assert_eq!(client.outputs(), split.outputs());
        if result.is_err() || client.session.closed() {
            client.session.close(now);
            client.outputs();
            return false;
        }
    }
    client.session.close(now);
    client.outputs();
    client.session.tick(now + Duration::from_secs(1)).unwrap();
    assert!(client.session.closed());
    true
}

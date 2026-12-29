use super::*;
use crate::peer::{Peer, PeerConfig, PeerOutput};
use mastervpn_pptp::link::ServerConfig;
use std::net::Ipv4Addr;

const STEP: Duration = Duration::from_millis(50);
const CERTIFICATE: [u8; 32] = [0xce; 32];
const REPLY_200: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
const PACKET: &[u8] = b"\x45an IPv4 packet";

fn identity(password: &str, magic: u32, challenge: u8) -> Identity {
    Identity {
        username: "alice".into(),
        password: password.to_owned().into(),
        magic,
        challenge: [challenge; 16],
    }
}

fn client(password: &str) -> Session {
    let config = Config {
        identity: identity(password, 0xaaaa_0001, 0x21),
        host: "vpn.example.com".into(),
        certificate: CERTIFICATE,
        correlation: [9; 16],
    };
    Session::client(config, Duration::ZERO).unwrap()
}

fn peer(certificate: [u8; 32], hashes: u8) -> Peer {
    Peer::new(PeerConfig {
        identity: identity("secret", 0xbbbb_0002, 0x5b),
        assign: ServerConfig {
            local: Ipv4Addr::new(198, 51, 100, 1),
            address: Ipv4Addr::new(198, 51, 100, 10),
            dns: [Ipv4Addr::new(192, 0, 2, 53); 2],
        },
        certificate,
        hashes,
        nonce: [0x4e; 32],
    })
}

/// Runs both sides for up to `steps` rounds, `chunk` bytes at a time.
/// Returns the client's failure and the packets it received.
fn pump(
    client: &mut Session,
    peer: &mut Peer,
    now: &mut Duration,
    steps: usize,
    chunk: usize,
) -> (Option<Failure>, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut delivered, mut arrived) = (Vec::new(), Vec::new());
    for _ in 0..steps {
        while let Some(output) = client.poll() {
            match output {
                Output::Stream(bytes) => peer.received(&bytes, *now),
                Output::Ip(packet) => delivered.push(packet),
            }
        }
        let mut stream = Vec::new();
        while let Some(output) = peer.poll() {
            match output {
                PeerOutput::Stream(bytes) => stream.extend(bytes),
                PeerOutput::Ip(packet) => arrived.push(packet),
            }
        }
        for bytes in stream.chunks(chunk) {
            if let Err(failure) = client.received(bytes, *now) {
                return (Some(failure), delivered, arrived);
            }
        }
        *now += STEP;
        peer.tick(*now);
        // Nothing is due before the time the client names.
        let early = client.next_tick().is_none_or(|next| *now < next);
        let queued = client.out.len();
        let result = client.tick(*now);
        assert!(!early || (result.is_ok() && client.out.len() == queued));
        if let Err(failure) = result {
            return (Some(failure), delivered, arrived);
        }
    }
    (None, delivered, arrived)
}

/// What the client has queued for the stream.
fn said(client: &mut Session) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| client.poll())
        .filter_map(|output| match output {
            Output::Stream(bytes) => Some(bytes),
            Output::Ip(_) => None,
        })
        .collect()
}

#[test]
fn a_call_comes_up_carries_traffic_and_ends_politely() {
    for chunk in [1, 7, 4096] {
        let (mut client, mut peer) = (client("secret"), peer(CERTIFICATE, 3));
        let mut now = Duration::ZERO;
        assert!(
            !client.send_ip(PACKET, now),
            "nothing before the link is up"
        );
        let (failure, ..) = pump(&mut client, &mut peer, &mut now, 40, chunk);
        assert_eq!(failure, None);
        assert!(peer.connected());
        assert_eq!(
            client.link(),
            Some(&Link {
                address: Ipv4Addr::new(198, 51, 100, 10),
                peer: Some(Ipv4Addr::new(198, 51, 100, 1)),
                dns: vec![Ipv4Addr::new(192, 0, 2, 53)],
                mtu: 1400,
            })
        );
        let largest = vec![0x45; 1400];
        assert!(client.send_ip(&largest, now));
        assert!(!client.send_ip(&[0x45; 1401], now));
        peer.send_ip(PACKET);
        // Only IPv4 leaves the tunnel.
        peer.send_ip(b"\x60an IPv6 packet");
        let (failure, delivered, arrived) = pump(&mut client, &mut peer, &mut now, 3, chunk);
        assert_eq!(failure, None);
        assert_eq!(delivered, [PACKET]);
        assert_eq!(arrived, [largest]);

        // An idle link stays up.
        let (failure, ..) = pump(&mut client, &mut peer, &mut now, 2000, chunk);
        assert_eq!(failure, None);
        let next = client.next_tick().unwrap();
        assert!(next > now && next <= now + Duration::from_secs(10));
        client.close(now);
        assert!(!client.closed());
        pump(&mut client, &mut peer, &mut now, 2, chunk);
        assert!(client.closed());
        assert_eq!(client.next_tick(), None);
        assert!(client.link().is_none());
        assert!(!client.send_ip(PACKET, now));
    }
}

#[test]
fn a_relay_is_refused_by_the_server_and_the_link_never_comes_up() {
    // The server's certificate is not the one the client's TLS saw.
    let (mut client, mut peer) = (client("secret"), peer([0xaa; 32], 2));
    let (failure, ..) = pump(&mut client, &mut peer, &mut Duration::default(), 40, 4096);
    assert_eq!(failure, Some(Failure::BindingRefused));
    assert!(client.link().is_none() && !peer.connected());
}

#[test]
fn a_server_that_binds_with_sha_1_only_gets_no_sign_in() {
    let (mut client, mut peer) = (client("secret"), peer(CERTIFICATE, 1));
    let (failure, ..) = pump(&mut client, &mut peer, &mut Duration::default(), 40, 4096);
    assert_eq!(failure, Some(Failure::BindingHash));
    // The refusal is all that follows: no PPP, so no response to a challenge.
    assert_eq!(
        said(&mut client),
        [packet::abort(
            packet::CRYPTO_BINDING_REQUEST,
            packet::VALUE_NOT_SUPPORTED
        )]
    );
}

#[test]
fn a_wrong_password_sends_no_binding() {
    let (mut client, mut peer) = (client("wrong"), peer(CERTIFICATE, 2));
    let (failure, ..) = pump(&mut client, &mut peer, &mut Duration::default(), 40, 4096);
    assert_eq!(
        failure,
        Some(Failure::Ppp(
            mastervpn_pptp::Failure::AuthenticationRejected
        ))
    );
    assert!(
        said(&mut client)
            .iter()
            .all(|bytes| bytes.len() != binding::CALL_CONNECTED)
    );
}

/// A client that has read `messages` after the HTTP reply.
fn after(messages: &[&[u8]]) -> (Session, Result<(), Failure>) {
    let mut client = client("secret");
    let mut stream = REPLY_200.to_vec();
    stream.extend(messages.concat());
    let result = client.received(&stream, Duration::ZERO);
    (client, result)
}

#[test]
fn messages_out_of_order_end_the_call() {
    let ack = packet::connect_ack(2, &[1; 32]);
    let frame = packet::data(&[0xff, 3, 0xc0, 0x21, 9, 1, 0, 4]).unwrap();
    let echo = packet::echo_request();
    let binding = binding::call_connected(&[1; 32], &[1; 32], &CERTIFICATE);
    let request = packet::connect_request();
    let sequences: [&[&[u8]]; 7] = [
        &[&frame],
        &[&echo],
        &[&packet::disconnect_ack()],
        &[&ack, &ack],
        &[&ack, &echo],
        &[&ack, &binding],
        &[&request],
    ];
    for messages in sequences {
        let (mut client, result) = after(messages);
        assert_eq!(result, Err(Failure::Protocol), "{messages:?}");
        assert!(client.closed());
        assert_eq!(
            said(&mut client).last(),
            Some(&packet::abort(0, packet::UNACCEPTED_FRAME))
        );
    }
    // A message that breaks its own format is answered, a broken stream not.
    let (mut client, result) = after(&[&[0x10, 1, 0, 8, 0, 99, 0, 0]]);
    assert_eq!(result, Err(Failure::Protocol));
    assert_eq!(
        said(&mut client).last(),
        Some(&packet::abort(0, packet::INVALID_FRAME))
    );
    let (mut client, result) = after(&[b"garbage"]);
    assert_eq!(result, Err(Failure::Protocol));
    assert_eq!(said(&mut client).last(), Some(&packet::connect_request()));
}

#[test]
fn the_server_can_refuse_abort_or_disconnect() {
    let nak = [
        0x10, 1, 0, 20, 0, 3, 0, 1, 0, 2, 0, 12, 0, 0, 0, 1, 0, 0, 0, 4,
    ];
    assert_eq!(after(&[&nak]).1, Err(Failure::Refused));
    // Before the binding is sent, an abort about it means nothing.
    let abort = packet::abort(packet::CRYPTO_BINDING, packet::VALUE_NOT_SUPPORTED);
    let (mut client, result) = after(&[&abort]);
    assert_eq!(result, Err(Failure::PeerClosed));
    assert_eq!(said(&mut client).last(), Some(&packet::abort(0, 0)));
    let (mut client, result) = after(&[&packet::disconnect()]);
    assert_eq!(result, Err(Failure::PeerClosed));
    assert_eq!(said(&mut client).last(), Some(&packet::disconnect_ack()));
    // Nothing is read or said after the end.
    assert_eq!(client.received(b"more", Duration::ZERO), Ok(()));
    client.close(Duration::ZERO);
    assert_eq!(said(&mut client), Vec::<Vec<u8>>::new());
}

#[test]
fn ccp_is_refused_by_name() {
    let ack = packet::connect_ack(2, &[1; 32]);
    let mut client = client("secret");
    client.received(REPLY_200, Duration::ZERO).unwrap();
    client.received(&ack, Duration::ZERO).unwrap();
    let mut request = None;
    for bytes in said(&mut client) {
        if let Ok(Some((Packet::Data(frame), _))) = packet::parse(&bytes) {
            request = Some(frame.to_vec());
        }
    }
    // Open LCP: acknowledge the client's request and make the server's.
    let mut acked = request.unwrap();
    acked[4] = 2;
    let ours = [0xff, 3, 0xc0, 0x21, 1, 1, 0, 9, 3, 5, 0xc2, 0x23, 0x81];
    let ccp = [0xff, 3, 0x80, 0xfd, 1, 1, 0, 10, 18, 6, 1, 0, 0, 0x40];
    for frame in [&acked[..], &ours, &ccp] {
        let packet = packet::data(frame).unwrap();
        client.received(&packet, Duration::ZERO).unwrap();
    }
    let last = said(&mut client).pop().unwrap();
    assert_eq!(last[4..9], [0xff, 3, 0xc0, 0x21, 8], "LCP Protocol-Reject");
    assert_eq!(last[12..14], [0x80, 0xfd]);
}

#[test]
fn every_phase_has_a_deadline() {
    let ack = packet::connect_ack(2, &[1; 32]);
    let sequences: [(&[u8], &[u8], u64); 3] =
        [(b"", b"", 20), (REPLY_200, b"", 20), (REPLY_200, &ack, 30)];
    for (reply, message, seconds) in sequences {
        let mut client = client("secret");
        client.received(reply, Duration::ZERO).unwrap();
        client.received(message, Duration::ZERO).unwrap();
        let mut now = Duration::ZERO;
        let failure = loop {
            now += STEP;
            if let Err(failure) = client.tick(now) {
                break failure;
            }
        };
        assert!(
            matches!(
                failure,
                Failure::PeerUnreachable | Failure::Ppp(mastervpn_pptp::Failure::PeerUnreachable)
            ),
            "{failure:?}"
        );
        assert!(now <= Duration::from_secs(seconds), "{now:?}");
        // A disconnect the server never acknowledges ends too.
        client.close(now);
        client.tick(now + CLOSE).unwrap();
        assert!(client.closed());
    }
}

#[test]
fn a_hostile_stream_never_panics() {
    let mut seed = 0x1234_5678;
    for _ in 0..400 {
        let (mut client, mut peer) = (client("secret"), peer(CERTIFICATE, 3));
        let mut now = Duration::ZERO;
        'call: for _ in 0..30 {
            while let Some(output) = client.poll() {
                if let Output::Stream(bytes) = output {
                    peer.received(&bytes, now);
                }
            }
            while let Some(PeerOutput::Stream(mut bytes)) = peer.poll() {
                if crate::noise(&mut seed).is_multiple_of(6) {
                    let at = crate::noise(&mut seed) as usize % bytes.len();
                    bytes[at] = crate::noise(&mut seed) as u8;
                }
                if client.received(&bytes, now).is_err() {
                    client.close(now);
                    break 'call;
                }
                assert!(client.buffer.len() <= packet::MAX_PACKET.max(http::MAX_REPLY));
            }
            now += STEP;
            if client.tick(now).is_err() {
                break;
            }
        }
    }
}

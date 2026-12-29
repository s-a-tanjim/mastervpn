use super::*;

const MS: Duration = Duration::from_millis(50);
const ASSIGNED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const DNS: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 0, 2, 53), Ipv4Addr::new(192, 0, 2, 54)];

fn config(password: &str, call_id: u16, magic: u32, challenge: u8) -> Config {
    Config {
        username: "User".into(),
        password: Zeroizing::new(password.into()),
        call_id,
        magic,
        challenge: [challenge; 16],
    }
}

fn pair(client_password: &str) -> (Session, Session) {
    let client = Session::client(
        config(client_password, 0x1111, 0xaaaa_0001, 0x21),
        Duration::ZERO,
    )
    .unwrap();
    let server = Session::server(
        config("clientPass", 0x2222, 0xbbbb_0002, 0x5b),
        ServerConfig {
            local: LOCAL,
            address: ASSIGNED,
            dns: DNS,
        },
        Duration::ZERO,
    );
    (client, server)
}

#[derive(Default)]
struct Run {
    client_ip: Vec<Vec<u8>>,
    server_ip: Vec<Vec<u8>>,
    client: Option<Failure>,
    server: Option<Failure>,
}

/// Moves everything both ways for `steps` rounds of 50 ms. `to_client`
/// may change or drop (by emptying) each GRE packet the server sends.
fn pump(
    client: &mut Session,
    server: &mut Session,
    now: &mut Duration,
    steps: usize,
    mut to_client: impl FnMut(&mut Vec<u8>),
) -> Run {
    let mut run = Run::default();
    let note = |slot: &mut Option<Failure>, result: Result<(), Failure>| {
        if let Err(failure) = result {
            slot.get_or_insert(failure);
        }
    };
    for _ in 0..steps {
        while let Some(output) = client.poll() {
            match output {
                Output::Control(bytes) => {
                    note(&mut run.server, server.control_received(&bytes, *now))
                }
                Output::Gre(bytes) => note(&mut run.server, server.gre_received(&bytes, *now)),
                Output::Ip(packet) => run.client_ip.push(packet),
            }
        }
        while let Some(output) = server.poll() {
            match output {
                Output::Control(bytes) => {
                    note(&mut run.client, client.control_received(&bytes, *now))
                }
                Output::Gre(mut bytes) => {
                    to_client(&mut bytes);
                    if !bytes.is_empty() {
                        note(&mut run.client, client.gre_received(&bytes, *now));
                    }
                }
                Output::Ip(packet) => run.server_ip.push(packet),
            }
        }
        if run.client.is_some() || run.server.is_some() {
            break;
        }
        *now += MS;
        note(&mut run.client, checked_tick(client, *now));
        note(&mut run.server, checked_tick(server, *now));
    }
    run
}

/// [`Session::tick`], which must have nothing to do before the time that
/// [`Session::next_tick`] names.
fn checked_tick(session: &mut Session, now: Duration) -> Result<(), Failure> {
    let early = session.next_tick().is_none_or(|next| now < next);
    let queued = session.channel.out.len();
    let result = session.tick(now);
    assert!(
        !early || (result.is_ok() && session.channel.out.len() == queued),
        "the session had something to do before its next tick"
    );
    result
}

fn chap_code(gre_packet: &[u8]) -> Option<u8> {
    let packet = gre::Packet::parse(gre_packet)?;
    let (protocol, information) = ppp::parse_frame(&packet.payload)?;
    (protocol == ppp::CHAP).then(|| information[0])
}

#[test]
fn a_client_and_server_agree_and_carry_traffic_both_ways() {
    let (mut client, mut server) = pair("clientPass");
    let mut now = Duration::ZERO;
    let run = pump(&mut client, &mut server, &mut now, 40, |_| {});
    assert_eq!((run.client, run.server), (None, None));
    assert_eq!(
        client.link(),
        Some(&Link {
            address: ASSIGNED,
            peer: Some(LOCAL),
            dns: DNS.to_vec(),
            mtu: 1396,
        })
    );
    assert_eq!(server.link().unwrap().peer, Some(ASSIGNED));

    let outbound = vec![0x45; 1396];
    assert!(client.send_ip(&outbound));
    assert!(!client.send_ip(&vec![0x45; 1397]), "larger than the MTU");
    assert!(server.send_ip(b"\x45reply"));
    let run = pump(&mut client, &mut server, &mut now, 3, |_| {});
    assert_eq!(run.server_ip, vec![outbound]);
    assert_eq!(run.client_ip, vec![b"\x45reply".to_vec()]);

    // Keepalives keep an idle link up.
    let run = pump(&mut client, &mut server, &mut now, 2000, |_| {});
    assert_eq!((run.client, run.server), (None, None));
    assert!(client.link().is_some());

    client.close();
    let mut said = Vec::new();
    while let Some(output) = client.poll() {
        said.push(output);
    }
    assert!(said.iter().any(|output| matches!(output, Output::Gre(bytes)
        if ppp::parse_frame(&gre::Packet::parse(bytes).unwrap().payload).unwrap().1[0] == TERMINATE_REQUEST)));
    assert!(said.contains(&Output::Control(
        Message::ClearRequest { call: 0x1111 }.encode()
    )));
    assert!(said.contains(&Output::Control(
        Message::StopRequest { reason: 1 }.encode()
    )));
    assert!(client.link().is_none());
    assert!(!client.send_ip(b"\x45late"));
}

#[test]
fn an_idle_link_asks_for_a_tick_only_for_its_keepalives() {
    let (mut client, mut server) = pair("clientPass");
    let mut now = Duration::ZERO;
    pump(&mut client, &mut server, &mut now, 40, |_| {});
    let end = now + Duration::from_secs(100);
    let mut ticks = 0;
    while now < end {
        now = client.next_tick().unwrap().min(server.next_tick().unwrap());
        pump(&mut client, &mut server, &mut now, 1, |_| {});
        ticks += 1;
    }
    assert!(client.link().is_some());
    // Each side's echo every 10 s, and an acknowledgement for each.
    assert!(ticks <= 60, "{ticks} ticks");
    client.close();
    assert_eq!(client.next_tick(), None);
}

#[test]
fn a_server_that_keeps_challenging_gets_few_answers() {
    let (mut client, mut server) = pair("clientPass");
    let mut now = Duration::ZERO;
    pump(&mut client, &mut server, &mut now, 40, |_| {});
    now += Duration::from_secs(10);
    let mut answers = 0;
    for number in 0..200u8 {
        let mut data = vec![16];
        data.extend_from_slice(&[number; 16]);
        let challenge = ppp::Packet {
            code: crate::link::CHAP_CHALLENGE,
            id: number,
            data,
        };
        let packet = gre::Packet {
            call: 0x1111,
            sequence: Some(1_000_000 + u32::from(number)),
            ack: None,
            payload: ppp::frame(ppp::CHAP, &challenge.encode()),
        };
        client.gre_received(&packet.encode(), now).unwrap();
        now += Duration::from_millis(100);
        while let Some(output) = client.poll() {
            answers += usize::from(matches!(&output, Output::Gre(bytes)
                if chap_code(bytes).is_some()));
        }
    }
    assert_eq!(answers, 2, "one at once and one after 10 s");
    assert!(client.link().is_some());
}

#[test]
fn a_wrong_password_is_reported_as_rejected() {
    let (mut client, mut server) = pair("wrongPass");
    let run = pump(
        &mut client,
        &mut server,
        &mut Duration::default(),
        40,
        |_| {},
    );
    assert_eq!(run.client, Some(Failure::AuthenticationRejected));
    assert!(client.link().is_none());
}

#[test]
fn a_server_that_cannot_prove_the_password_is_refused() {
    let (mut client, mut server) = pair("clientPass");
    let run = pump(
        &mut client,
        &mut server,
        &mut Duration::default(),
        40,
        |bytes| {
            if chap_code(bytes) == Some(CHAP_SUCCESS) {
                // The first digit after the PPP (4) and CHAP (4) headers and `S=`.
                let payload = gre::Packet::parse(bytes).unwrap().payload.len();
                let digit = bytes.len() - payload + 10;
                bytes[digit] = if bytes[digit] == b'0' { b'1' } else { b'0' };
            }
        },
    );
    assert_eq!(run.client, Some(Failure::ServerNotProven));
    assert!(client.link().is_none());
}

#[test]
fn lost_packets_are_retransmitted() {
    let (mut client, mut server) = pair("clientPass");
    let mut dropped = 0;
    let run = pump(
        &mut client,
        &mut server,
        &mut Duration::default(),
        400,
        |bytes| {
            // Drop the first of every kind of server packet once.
            if dropped < 3 && gre::Packet::parse(bytes).is_some_and(|p| !p.payload.is_empty()) {
                dropped += 1;
                bytes.clear();
            }
        },
    );
    assert_eq!((run.client, run.server), (None, None));
    assert!(client.link().is_some());
}

#[test]
fn a_refused_control_connection_or_call_is_reported() {
    let (mut client, _) = pair("clientPass");
    assert_eq!(
        client.control_received(&Message::StartReply { result: 2 }.encode(), Duration::ZERO),
        Err(Failure::ControlRefused(2))
    );
    let (mut client, _) = pair("clientPass");
    client
        .control_received(&Message::StartReply { result: 1 }.encode(), Duration::ZERO)
        .unwrap();
    let refused = Message::OutgoingReply {
        call: 9,
        peer: 0x1111,
        result: 3,
    };
    assert_eq!(
        client.control_received(&refused.encode(), Duration::ZERO),
        Err(Failure::CallRefused(3))
    );
    let (mut client, _) = pair("clientPass");
    assert_eq!(
        client.control_received(&[0, 0x0c, 0, 1], Duration::ZERO),
        Ok(()),
        "a partial message waits"
    );
    assert_eq!(
        client.control_received(&[0x1a, 0x2b, 0x3c, 0x4e, 0, 1, 0, 0], Duration::ZERO),
        Err(Failure::Protocol)
    );
}

#[test]
fn silence_ends_the_attempt_and_a_dead_link_is_noticed() {
    let (mut client, _) = pair("clientPass");
    let mut now = Duration::ZERO;
    let failure = loop {
        now += MS;
        if let Err(failure) = client.tick(now) {
            break failure;
        }
    };
    assert_eq!(failure, Failure::PeerUnreachable);
    assert_eq!(now, ESTABLISH);

    let (mut client, mut server) = pair("clientPass");
    let mut now = Duration::ZERO;
    pump(&mut client, &mut server, &mut now, 40, |_| {});
    assert!(client.link().is_some());
    let failure = loop {
        now += MS;
        while client.poll().is_some() {}
        if let Err(failure) = client.tick(now) {
            break failure;
        }
    };
    assert_eq!(failure, Failure::PeerUnreachable);
    assert!(now < Duration::from_secs(50));
}

#[test]
fn other_calls_replays_and_clear_data_are_dropped() {
    let (mut client, mut server) = pair("clientPass");
    let mut now = Duration::ZERO;
    let mut seen = Vec::new();
    pump(&mut client, &mut server, &mut now, 40, |bytes| {
        seen.push(bytes.clone())
    });
    assert!(client.link().is_some());

    // A replayed control packet changes nothing.
    for bytes in &seen {
        client.gre_received(bytes, now).unwrap();
    }
    // Unencrypted IP and another call's packets are not delivered.
    let clear = gre::Packet {
        call: 0x1111,
        sequence: Some(1_000_000),
        ack: None,
        payload: ppp::frame(ppp::IPV4, b"\x45clear"),
    };
    client.gre_received(&clear.encode(), now).unwrap();
    server.send_ip(b"\x45other");
    let Some(Output::Gre(bytes)) = server.poll() else {
        panic!("expected GRE");
    };
    let mut other = gre::Packet::parse(&bytes).unwrap();
    other.call = 0x1112;
    other.sequence = Some(2_000_000);
    client.gre_received(&other.encode(), now).unwrap();
    assert!(!std::iter::from_fn(|| client.poll()).any(|output| matches!(output, Output::Ip(_))));
}

#[test]
fn unknown_protocols_get_a_protocol_reject() {
    let (mut client, mut server) = pair("clientPass");
    let mut now = Duration::ZERO;
    pump(&mut client, &mut server, &mut now, 40, |_| {});
    let ipv6cp = gre::Packet {
        call: 0x1111,
        sequence: Some(1_000_000),
        ack: None,
        payload: ppp::frame(0x8057, &[1, 1, 0, 4]),
    };
    client.gre_received(&ipv6cp.encode(), now).unwrap();
    let Some(Output::Gre(bytes)) = client.poll() else {
        panic!("expected a reply");
    };
    let packet = gre::Packet::parse(&bytes).unwrap();
    let (protocol, information) = ppp::parse_frame(&packet.payload).unwrap();
    assert_eq!(protocol, ppp::LCP);
    assert_eq!(information[0], PROTOCOL_REJECT);
    assert_eq!(&information[4..6], &[0x80, 0x57]);
}

#[test]
fn credentials_that_cannot_be_sent_are_refused() {
    for (username, password) in [
        ("", "p"),
        (&*"u".repeat(256), "p"),
        ("u", &*"p".repeat(257)),
    ] {
        let mut config = config(password, 1, 1, 1);
        config.username = username.into();
        assert_eq!(
            Session::client(config, Duration::ZERO).err(),
            Some(Failure::Credentials)
        );
    }
}

use crate::input::Input;
use mastervpn_pptp::{
    Config, Output, Session,
    control::{Message, Reader},
    gre,
    mppe::Mppe,
    mschapv2,
    ppp::{self, Opt, Packet, encode_options, parse_options},
};
use std::time::Duration;

const USERNAME: &str = "user";
const PASSWORD: &str = "synthetic";
const CLIENT_CALL: u16 = 1;
const SERVER_CALL: u16 = 2;
const CLIENT_CHALLENGE: [u8; 16] = [1; 16];
const SERVER_CHALLENGE: [u8; 16] = [2; 16];

/// Input: what a server writes on the control connection.
pub fn pptp_control(data: &[u8]) -> bool {
    let whole = Reader::default().push(data);
    // TCP may split the stream anywhere.
    let mut reader = Reader::default();
    let pieces: Option<Vec<_>> = data.chunks(7).map(|chunk| reader.push(chunk)).collect();
    assert_eq!(whole, pieces.map(|messages| messages.concat()));
    let Some(messages) = whole else {
        return false;
    };
    for message in &messages {
        if !matches!(message, Message::Ignored(_)) {
            assert_eq!(Message::parse(&message.encode()).as_ref(), Some(message));
        }
    }
    !messages.is_empty()
}

/// Both ends' keys after the MS-CHAPv2 exchange the constants above give.
fn encryption() -> (Mppe, Mppe) {
    let answer = mschapv2::answer(USERNAME, PASSWORD, &SERVER_CHALLENGE, &CLIENT_CHALLENGE);
    let hash_hash = mschapv2::password_hash_hash(&answer.hash);
    let keys = |server| Mppe::new(&hash_hash, &answer.nt_response, server);
    (keys(false), keys(true))
}

/// Input: an IPv4 datagram from the raw GRE socket, or a GRE packet.
pub fn pptp_packet(data: &[u8]) -> bool {
    let packet = gre::from_ipv4(data, [192, 0, 2, 1]).unwrap_or(data);
    let Some(packet) = gre::Packet::parse(packet) else {
        return false;
    };
    assert!(packet.payload.len() <= gre::MAX_PAYLOAD);
    assert_eq!(gre::Packet::parse(&packet.encode()).as_ref(), Some(&packet));
    let Some((protocol, information)) = ppp::parse_frame(&packet.payload) else {
        return false;
    };
    if let Some(control) = Packet::parse(information) {
        assert_eq!(Packet::parse(&control.encode()).as_ref(), Some(&control));
        if let Some(options) = parse_options(&control.data) {
            assert_eq!(encode_options(&options), control.data);
        }
        if mschapv2::success_proves(&control.data, &[7; 20]) {
            assert!(control.data.starts_with(b"S=0707"));
        }
    }
    if protocol == ppp::MPPE {
        let (mut client, mut server) = encryption();
        let accept = |inner| inner == ppp::IPV4;
        if client.decrypt(information, accept).is_err() {
            // A forged packet leaves the key alone.
            let genuine = server.encrypt(ppp::IPV4, b"genuine");
            assert_eq!(
                client.decrypt(&genuine, accept),
                Ok((ppp::IPV4, b"genuine".to_vec()))
            );
        }
    }
    true
}

/// A server that does what the client asks, to bring a session to a phase.
struct Server {
    session: Session,
    keys: Mppe,
    sequence: u32,
}

impl Server {
    fn frame(&mut self, payload: Vec<u8>) -> Vec<u8> {
        self.sequence += 1;
        gre::Packet {
            call: CLIENT_CALL,
            sequence: Some(self.sequence),
            ack: None,
            payload,
        }
        .encode()
    }

    fn send(&mut self, protocol: u16, code: u8, id: u8, data: Vec<u8>) {
        let packet = Packet { code, id, data };
        let packet = self.frame(ppp::frame(protocol, &packet.encode()));
        self.session.gre_received(&packet, Duration::ZERO).unwrap();
    }

    /// Answers the client's Configure-Requests for `protocol`: `suggest`
    /// once, then agreement.
    fn configure(&mut self, protocol: u16, mut suggest: Option<Vec<Opt>>) {
        while let Some(output) = self.session.poll() {
            let Output::Gre(packet) = output else {
                continue;
            };
            let packet = gre::Packet::parse(&packet).unwrap();
            let (sent, information) = ppp::parse_frame(&packet.payload).unwrap();
            let packet = Packet::parse(information).unwrap();
            if sent == protocol && packet.code == 1 {
                match suggest.take() {
                    Some(options) => self.send(protocol, 3, packet.id, encode_options(&options)),
                    None => self.send(protocol, 2, packet.id, packet.data),
                }
            }
        }
    }

    /// 0: nothing answered; 1: the call is up; 2: LCP; 3: signed in; 4: the
    /// link is up.
    fn at_phase(phase: u8) -> Self {
        let config = Config {
            username: USERNAME.into(),
            password: PASSWORD.to_owned().into(),
            call_id: CLIENT_CALL,
            magic: 1,
            challenge: CLIENT_CHALLENGE,
        };
        let mut server = Self {
            session: Session::client(config, Duration::ZERO).unwrap(),
            keys: encryption().1,
            sequence: 0,
        };
        if phase >= 1 {
            for message in [
                Message::StartReply { result: 1 },
                Message::OutgoingReply {
                    call: SERVER_CALL,
                    peer: CLIENT_CALL,
                    result: 1,
                },
            ] {
                server
                    .session
                    .control_received(&message.encode(), Duration::ZERO)
                    .unwrap();
            }
        }
        if phase >= 2 {
            let sign_in = Opt::new(3, &[0xc2, 0x23, 0x81]);
            server.send(ppp::LCP, 1, 1, encode_options(&[sign_in]));
            server.configure(ppp::LCP, None);
        }
        if phase >= 3 {
            let challenge = [&[16][..], &SERVER_CHALLENGE].concat();
            server.send(ppp::CHAP, 1, 1, challenge);
            let answer = mschapv2::answer(USERNAME, PASSWORD, &SERVER_CHALLENGE, &CLIENT_CHALLENGE);
            let proof = mschapv2::success_message(&answer.expected);
            server.send(ppp::CHAP, 3, 1, proof);
        }
        if phase >= 4 {
            let requests: Vec<_> = std::iter::from_fn(|| server.session.poll()).collect();
            let mppe = Opt::new(18, &mastervpn_pptp::mppe::SUPPORTED.to_be_bytes());
            server.send(ppp::CCP, 1, 1, encode_options(&[mppe]));
            server.send(
                ppp::IPCP,
                1,
                1,
                encode_options(&[Opt::new(3, &[192, 0, 2, 1])]),
            );
            // The client's first requests, identifier 1 in each protocol.
            for output in requests {
                if let Output::Gre(packet) = output {
                    server.answer_network(&packet);
                }
            }
            server.configure(ppp::IPCP, None);
            assert!(server.session.link().is_some());
        }
        server
    }

    fn answer_network(&mut self, packet: &[u8]) {
        let packet = gre::Packet::parse(packet).unwrap();
        let (protocol, information) = ppp::parse_frame(&packet.payload).unwrap();
        let packet = Packet::parse(information).unwrap();
        match (protocol, packet.code) {
            (ppp::CCP, 1) => self.send(ppp::CCP, 2, packet.id, packet.data),
            (ppp::IPCP, 1) => {
                let address = Opt::new(3, &[198, 51, 100, 2]);
                self.send(ppp::IPCP, 3, packet.id, encode_options(&[address]));
            }
            _ => {}
        }
    }

    fn check_outputs(&mut self) {
        while let Some(output) = self.session.poll() {
            match output {
                Output::Control(bytes) => assert!(Message::parse(&bytes).is_some()),
                Output::Gre(bytes) => assert!(gre::Packet::parse(&bytes).is_some()),
                Output::Ip(_) => assert!(self.session.link().is_some()),
            }
        }
        if let Some(link) = self.session.link() {
            assert!(!link.address.is_unspecified());
            assert!((500..=1500).contains(&link.mtu));
        }
    }
}

/// Input: a phase, then steps of a hostile server (and the clock) from there.
pub fn pptp_session(data: &[u8]) -> bool {
    let mut input = Input::new(data);
    let mut server = Server::at_phase(input.u8() % 5);
    let mut now = Duration::ZERO;
    while !input.is_empty() {
        let step = input.u8();
        let length = usize::from(input.u16()) % 2048;
        let result = match step % 6 {
            0 => server.session.control_received(input.take(length), now),
            1 => server.session.gre_received(input.take(length), now),
            2 => {
                let frame = server.frame(input.take(length).to_vec());
                server.session.gre_received(&frame, now)
            }
            3 => {
                let encrypted = server.keys.encrypt(ppp::IPV4, input.take(length));
                let frame = server.frame(ppp::frame(ppp::MPPE, &encrypted));
                server.session.gre_received(&frame, now)
            }
            4 => {
                now += Duration::from_millis(100 * length as u64);
                server.session.tick(now)
            }
            _ => {
                server.session.send_ip(input.take(length));
                Ok(())
            }
        };
        server.check_outputs();
        if result.is_err() {
            server.session.close();
            server.check_outputs();
            assert!(server.session.link().is_none());
            return false;
        }
    }
    true
}

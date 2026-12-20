//! One PPTP call, from Start-Control-Connection to IP traffic.
use crate::{
    Failure,
    control::{Message, Reader},
    fsm::{CONFIGURE_REJECT, CONFIGURE_REQUEST, Fsm, TERMINATE_ACK, TERMINATE_REQUEST},
    gre,
    mppe::Mppe,
    mschapv2,
    options::{Ccp, Ipcp, Lcp},
    ppp::{self, Packet},
};
use std::{collections::VecDeque, net::Ipv4Addr, time::Duration};
use zeroize::Zeroizing;

/// Each phase before the link is up must finish within this.
const ESTABLISH: Duration = Duration::from_secs(30);
const ECHO_INTERVAL: Duration = Duration::from_secs(10);
/// Unanswered LCP echoes before the server counts as gone.
const ECHO_MISSES: u32 = 3;
/// How long a received GRE sequence number waits for outgoing data to carry
/// its acknowledgement.
const ACK_DELAY: Duration = Duration::from_millis(100);
/// MPPE's two header bytes and the inner protocol.
const MPPE_OVERHEAD: u16 = 4;

const CODE_REJECT: u8 = 7;
const PROTOCOL_REJECT: u8 = 8;
const ECHO_REQUEST: u8 = 9;
const ECHO_REPLY: u8 = 10;
const DISCARD_REQUEST: u8 = 11;

const CHAP_CHALLENGE: u8 = 1;
const CHAP_RESPONSE: u8 = 2;
const CHAP_SUCCESS: u8 = 3;
const CHAP_FAILURE: u8 = 4;
/// Peer challenge, eight reserved bytes, NT-Response, flags.
const RESPONSE_VALUE: usize = 49;

pub struct Config {
    pub username: String,
    pub password: Zeroizing<String>,
    /// Random values from the caller: this side's call ID, LCP magic number
    /// and MS-CHAPv2 challenge (the peer challenge for a client).
    pub call_id: u16,
    pub magic: u32,
    pub challenge: [u8; 16],
}

/// What the server assigns, for the test peer.
#[cfg(any(test, feature = "test-peer"))]
pub struct ServerConfig {
    pub local: Ipv4Addr,
    pub address: Ipv4Addr,
    pub dns: [Ipv4Addr; 2],
}

/// Something to send, or a packet from the tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// Bytes for the TCP control connection.
    Control(Vec<u8>),
    /// A GRE packet without its IP header.
    Gre(Vec<u8>),
    /// An IPv4 packet that arrived through the tunnel.
    Ip(Vec<u8>),
}

/// The agreed link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub address: Ipv4Addr,
    pub peer: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    /// The largest IPv4 packet either direction carries.
    pub mtu: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Starting,
    Calling,
    Establishing,
    Authenticating,
    Network,
    Up,
    Closed,
}

/// The GRE side of one call: sequence numbers and acknowledgements.
struct Channel {
    own_call: u16,
    peer_call: Option<u16>,
    sequence: u32,
    received: Option<u32>,
    ack_due: Option<Duration>,
    out: VecDeque<Output>,
}

impl Channel {
    fn control(&mut self, message: Message) {
        self.out.push_back(Output::Control(message.encode()));
    }

    fn ppp(&mut self, protocol: u16, packet: &Packet) {
        self.gre(ppp::frame(protocol, &packet.encode()));
    }

    fn gre(&mut self, payload: Vec<u8>) {
        let Some(call) = self.peer_call else {
            return;
        };
        let sequence = self.sequence;
        self.sequence = self.sequence.wrapping_add(1);
        self.ack_due = None;
        let packet = gre::Packet {
            call,
            sequence: Some(sequence),
            ack: self.received,
            payload,
        };
        self.out.push_back(Output::Gre(packet.encode()));
    }

    /// The PPP frame of a new GRE packet for this call.
    fn receive(&mut self, bytes: &[u8], now: Duration) -> Option<Vec<u8>> {
        let packet = gre::Packet::parse(bytes)?;
        if packet.call != self.own_call || self.peer_call.is_none() {
            return None;
        }
        // Acknowledgement-only packets carry nothing; late ones are dropped.
        let sequence = packet.sequence?;
        if !gre::newer(sequence, self.received) {
            return None;
        }
        self.received = Some(sequence);
        self.ack_due.get_or_insert(now);
        Some(packet.payload)
    }

    fn tick(&mut self, now: Duration) {
        let (Some(due), Some(call)) = (self.ack_due, self.peer_call) else {
            return;
        };
        if now < due + ACK_DELAY {
            return;
        }
        self.ack_due = None;
        let packet = gre::Packet {
            call,
            sequence: None,
            ack: self.received,
            payload: Vec::new(),
        };
        self.out.push_back(Output::Gre(packet.encode()));
    }
}

/// The MS-CHAPv2 exchange in progress: the client's last response, or the
/// server's challenge.
struct Chap {
    id: u8,
    sent: Packet,
    challenge: [u8; 16],
    expected: [u8; 20],
}

pub struct Session {
    config: Config,
    #[cfg(any(test, feature = "test-peer"))]
    server: bool,
    phase: Phase,
    since: Duration,
    reader: Reader,
    channel: Channel,
    lcp: Fsm<Lcp>,
    ccp: Fsm<Ccp>,
    ipcp: Fsm<Ipcp>,
    chap: Option<Chap>,
    mppe: Option<Mppe>,
    echo_next: Duration,
    echo_id: u8,
    echo_unanswered: u32,
    lcp_id: u8,
    link: Option<Link>,
}

impl Session {
    /// A client call; the Start-Control-Connection-Request is queued.
    pub fn client(config: Config, now: Duration) -> Result<Self, Failure> {
        if config.username.is_empty()
            || config.username.len() > 255
            || config.password.chars().count() > mschapv2::MAX_CREDENTIAL
        {
            return Err(Failure::Credentials);
        }
        let lcp = Lcp::new(config.magic, false);
        let mut session = Self::new(config, lcp, Ipcp::client(), now);
        session.channel.control(Message::StartRequest);
        Ok(session)
    }

    /// The server side of one call, for tests and the CI peer.
    #[cfg(any(test, feature = "test-peer"))]
    pub fn server(config: Config, assign: ServerConfig, now: Duration) -> Self {
        let magic = config.magic;
        let ipcp = Ipcp::server(
            assign.local,
            crate::options::Assign {
                address: assign.address,
                dns: assign.dns,
            },
        );
        let mut session = Self::new(config, Lcp::new(magic, true), ipcp, now);
        session.server = true;
        session
    }

    fn new(config: Config, lcp: Lcp, ipcp: Ipcp, now: Duration) -> Self {
        let own_call = config.call_id;
        Self {
            config,
            #[cfg(any(test, feature = "test-peer"))]
            server: false,
            phase: Phase::Starting,
            since: now,
            reader: Reader::default(),
            channel: Channel {
                own_call,
                peer_call: None,
                sequence: 0,
                received: None,
                ack_due: None,
                out: VecDeque::new(),
            },
            lcp: Fsm::new(lcp),
            ccp: Fsm::new(Ccp),
            ipcp: Fsm::new(ipcp),
            chap: None,
            mppe: None,
            echo_next: Duration::MAX,
            echo_id: 0,
            echo_unanswered: 0,
            lcp_id: 0,
            link: None,
        }
    }

    fn is_server(&self) -> bool {
        #[cfg(any(test, feature = "test-peer"))]
        {
            self.server
        }
        #[cfg(not(any(test, feature = "test-peer")))]
        {
            false
        }
    }

    pub fn link(&self) -> Option<&Link> {
        self.link.as_ref()
    }

    /// The next thing to send or deliver.
    pub fn poll(&mut self) -> Option<Output> {
        self.channel.out.pop_front()
    }

    fn enter(&mut self, phase: Phase, now: Duration) {
        self.phase = phase;
        self.since = now;
    }

    /// Bytes from the TCP control connection.
    pub fn control_received(&mut self, bytes: &[u8], now: Duration) -> Result<(), Failure> {
        let messages = self.reader.push(bytes).ok_or(Failure::Protocol)?;
        for message in messages {
            self.control_message(message, now)?;
        }
        Ok(())
    }

    fn control_message(&mut self, message: Message, now: Duration) -> Result<(), Failure> {
        let server = self.is_server();
        match message {
            Message::EchoRequest { id } => self.channel.control(Message::EchoReply { id }),
            Message::StopRequest { .. } => {
                self.channel.control(Message::StopReply);
                return Err(Failure::PeerClosed);
            }
            Message::DisconnectNotify { call, .. } if Some(call) == self.channel.peer_call => {
                return Err(Failure::PeerClosed);
            }
            Message::ClearRequest { .. } if server => return Err(Failure::PeerClosed),
            Message::StartReply { result } if !server && self.phase == Phase::Starting => {
                if result != 1 {
                    return Err(Failure::ControlRefused(result));
                }
                self.enter(Phase::Calling, now);
                self.channel.control(Message::OutgoingRequest {
                    call: self.config.call_id,
                    serial: 1,
                });
            }
            Message::OutgoingReply { call, peer, result }
                if !server && self.phase == Phase::Calling && peer == self.config.call_id =>
            {
                if result != 1 {
                    return Err(Failure::CallRefused(result));
                }
                self.channel.peer_call = Some(call);
                self.enter(Phase::Establishing, now);
                let request = self.lcp.start(now);
                self.channel.ppp(ppp::LCP, &request);
            }
            Message::StartRequest if server && self.phase == Phase::Starting => {
                self.channel.control(Message::StartReply { result: 1 });
                self.enter(Phase::Calling, now);
            }
            Message::OutgoingRequest { call, .. } if server && self.phase == Phase::Calling => {
                self.channel.peer_call = Some(call);
                self.channel.control(Message::OutgoingReply {
                    call: self.config.call_id,
                    peer: call,
                    result: 1,
                });
                self.enter(Phase::Establishing, now);
                let request = self.lcp.start(now);
                self.channel.ppp(ppp::LCP, &request);
            }
            Message::StartRequest
            | Message::StartReply { .. }
            | Message::OutgoingRequest { .. }
            | Message::OutgoingReply { .. } => return Err(Failure::Protocol),
            _ => {}
        }
        Ok(())
    }

    /// One GRE packet from the server, its IP header removed.
    pub fn gre_received(&mut self, bytes: &[u8], now: Duration) -> Result<(), Failure> {
        if self.phase == Phase::Closed {
            return Ok(());
        }
        let Some(frame) = self.channel.receive(bytes, now) else {
            return Ok(());
        };
        let Some((protocol, information)) = ppp::parse_frame(&frame) else {
            return Ok(());
        };
        match protocol {
            ppp::LCP => self.lcp_packet(information, now)?,
            ppp::CHAP if self.lcp.opened() => self.chap_packet(information, now)?,
            ppp::CCP | ppp::IPCP if self.phase >= Phase::Network => {
                let Some(packet) = Packet::parse(information) else {
                    return Ok(());
                };
                let replies = if protocol == ppp::CCP {
                    self.ccp.receive(&packet, now)?
                } else {
                    self.ipcp.receive(&packet, now)?
                };
                for reply in replies {
                    self.channel.ppp(protocol, &reply);
                }
                self.check_up(now)?;
            }
            ppp::MPPE if self.phase == Phase::Up => {
                let mppe = self.mppe.as_mut().expect("keys exist once up");
                if let Ok((_, packet)) = mppe.decrypt(information, |inner| inner == ppp::IPV4) {
                    self.channel.out.push_back(Output::Ip(packet));
                }
            }
            // Unencrypted IP, and control protocols before their phase.
            ppp::IPV4 | ppp::CHAP | ppp::CCP | ppp::IPCP | ppp::MPPE => {}
            other if self.lcp.opened() => {
                // IPv6CP and anything else this client does not speak.
                let mut data = other.to_be_bytes().to_vec();
                let room = usize::from(self.lcp.policy.peer_mru).saturating_sub(6);
                data.extend_from_slice(&information[..information.len().min(room)]);
                self.lcp_send(PROTOCOL_REJECT, data);
            }
            _ => {}
        }
        Ok(())
    }

    fn lcp_send(&mut self, code: u8, data: Vec<u8>) {
        self.lcp_id = self.lcp_id.wrapping_add(1);
        let packet = Packet {
            code,
            id: self.lcp_id,
            data,
        };
        self.channel.ppp(ppp::LCP, &packet);
    }

    fn magic(&self) -> [u8; 4] {
        self.lcp.policy.magic.unwrap_or(0).to_be_bytes()
    }

    fn lcp_packet(&mut self, information: &[u8], now: Duration) -> Result<(), Failure> {
        let Some(packet) = Packet::parse(information) else {
            return Ok(());
        };
        match packet.code {
            CONFIGURE_REQUEST..=CONFIGURE_REJECT => {
                if self.phase < Phase::Establishing {
                    return Ok(());
                }
                for reply in self.lcp.receive(&packet, now)? {
                    self.channel.ppp(ppp::LCP, &reply);
                }
                if self.phase == Phase::Establishing && self.lcp.opened() {
                    self.lcp_opened(now)?;
                }
            }
            TERMINATE_REQUEST => {
                let ack = Packet {
                    code: TERMINATE_ACK,
                    id: packet.id,
                    data: Vec::new(),
                };
                self.channel.ppp(ppp::LCP, &ack);
                return Err(Failure::PeerClosed);
            }
            PROTOCOL_REJECT if packet.data.len() >= 2 => {
                match u16::from_be_bytes([packet.data[0], packet.data[1]]) {
                    ppp::CCP | ppp::MPPE => return Err(Failure::Encryption),
                    ppp::IPCP | ppp::IPV4 | ppp::CHAP => return Err(Failure::Negotiation),
                    _ => {}
                }
            }
            ECHO_REQUEST if self.lcp.opened() => {
                let mut data = self.magic().to_vec();
                data.extend_from_slice(packet.data.get(4..).unwrap_or_default());
                let reply = Packet {
                    code: ECHO_REPLY,
                    id: packet.id,
                    data,
                };
                self.channel.ppp(ppp::LCP, &reply);
            }
            ECHO_REPLY if packet.id == self.echo_id => self.echo_unanswered = 0,
            TERMINATE_ACK | CODE_REJECT | PROTOCOL_REJECT | ECHO_REQUEST | ECHO_REPLY
            | DISCARD_REQUEST => {}
            _ => {
                let mut data = packet.encode();
                data.truncate(usize::from(self.lcp.policy.peer_mru).saturating_sub(4));
                self.lcp_send(CODE_REJECT, data);
            }
        }
        Ok(())
    }

    fn lcp_opened(&mut self, now: Duration) -> Result<(), Failure> {
        self.echo_next = now + ECHO_INTERVAL;
        self.enter(Phase::Authenticating, now);
        if !self.is_server() {
            return if self.lcp.policy.authenticated {
                Ok(())
            } else {
                Err(Failure::AuthenticationMethod)
            };
        }
        let challenge = self.config.challenge;
        let mut data = vec![16];
        data.extend_from_slice(&challenge);
        data.extend_from_slice(b"mastervpn-test-peer");
        let sent = Packet {
            code: CHAP_CHALLENGE,
            id: 1,
            data,
        };
        self.channel.ppp(ppp::CHAP, &sent);
        self.chap = Some(Chap {
            id: 1,
            sent,
            challenge,
            expected: [0; 20],
        });
        Ok(())
    }

    fn chap_packet(&mut self, information: &[u8], now: Duration) -> Result<(), Failure> {
        let Some(packet) = Packet::parse(information) else {
            return Ok(());
        };
        if self.is_server() {
            return self.chap_as_server(packet, now);
        }
        match packet.code {
            CHAP_CHALLENGE => {
                let Some((&16, rest)) = packet.data.split_first() else {
                    return Err(Failure::Protocol);
                };
                let Some(challenge) = rest.get(..16) else {
                    return Err(Failure::Protocol);
                };
                let challenge: [u8; 16] = challenge.try_into().expect("16 bytes");
                if let Some(chap) = &self.chap
                    && chap.id == packet.id
                    && chap.challenge == challenge
                {
                    // Our response was lost.
                    let sent = chap.sent.clone();
                    self.channel.ppp(ppp::CHAP, &sent);
                    return Ok(());
                }
                // A rechallenge once up is answered too; the MPPE keys stay
                // those of the first exchange.
                let chap = self.respond(packet.id, &challenge);
                self.channel.ppp(ppp::CHAP, &chap.sent);
                self.chap = Some(chap);
            }
            CHAP_SUCCESS => {
                let Some(chap) = &self.chap else {
                    return Ok(());
                };
                if chap.id != packet.id {
                    return Ok(());
                }
                if !mschapv2::success_proves(&packet.data, &chap.expected) {
                    return Err(Failure::ServerNotProven);
                }
                if self.phase == Phase::Authenticating {
                    let answer = mschapv2::answer(
                        &self.config.username,
                        &self.config.password,
                        &chap.challenge,
                        &self.config.challenge,
                    );
                    let hash_hash = mschapv2::password_hash_hash(&answer.hash);
                    self.mppe = Some(Mppe::new(&hash_hash, &answer.nt_response, false));
                    self.enter_network(now);
                }
            }
            CHAP_FAILURE if self.chap.as_ref().is_some_and(|chap| chap.id == packet.id) => {
                return Err(Failure::AuthenticationRejected);
            }
            _ => {}
        }
        Ok(())
    }

    /// The client's response to one challenge.
    fn respond(&self, id: u8, challenge: &[u8; 16]) -> Chap {
        let answer = mschapv2::answer(
            &self.config.username,
            &self.config.password,
            challenge,
            &self.config.challenge,
        );
        let mut data = vec![RESPONSE_VALUE as u8];
        data.extend_from_slice(&self.config.challenge);
        data.extend_from_slice(&[0; 8]);
        data.extend_from_slice(&answer.nt_response);
        data.push(0);
        data.extend_from_slice(self.config.username.as_bytes());
        let sent = Packet {
            code: CHAP_RESPONSE,
            id,
            data,
        };
        Chap {
            id,
            sent,
            challenge: *challenge,
            expected: answer.expected,
        }
    }

    fn chap_as_server(&mut self, packet: Packet, now: Duration) -> Result<(), Failure> {
        let Some(chap) = &self.chap else {
            return Ok(());
        };
        if packet.code != CHAP_RESPONSE
            || packet.id != chap.id
            || self.phase != Phase::Authenticating
        {
            return Ok(());
        }
        let data = &packet.data;
        if data.len() < 1 + RESPONSE_VALUE || usize::from(data[0]) != RESPONSE_VALUE {
            return Err(Failure::Protocol);
        }
        let peer: [u8; 16] = data[1..17].try_into().expect("16 bytes");
        let nt_response = &data[25..49];
        let name = &data[1 + RESPONSE_VALUE..];
        let answer = mschapv2::answer(
            &self.config.username,
            &self.config.password,
            &chap.challenge,
            &peer,
        );
        if name != self.config.username.as_bytes() || nt_response != answer.nt_response {
            let failure = Packet {
                code: CHAP_FAILURE,
                id: packet.id,
                data: b"E=691 R=0 V=3 M=Authentication failed".to_vec(),
            };
            self.channel.ppp(ppp::CHAP, &failure);
            return Err(Failure::AuthenticationRejected);
        }
        let mut message = mschapv2::success_message(&answer.expected);
        message.extend_from_slice(b" M=Access granted");
        let success = Packet {
            code: CHAP_SUCCESS,
            id: packet.id,
            data: message,
        };
        self.channel.ppp(ppp::CHAP, &success);
        let hash_hash = mschapv2::password_hash_hash(&answer.hash);
        self.mppe = Some(Mppe::new(&hash_hash, &answer.nt_response, true));
        self.enter_network(now);
        Ok(())
    }

    fn enter_network(&mut self, now: Duration) {
        self.enter(Phase::Network, now);
        let ccp = self.ccp.start(now);
        self.channel.ppp(ppp::CCP, &ccp);
        let ipcp = self.ipcp.start(now);
        self.channel.ppp(ppp::IPCP, &ipcp);
    }

    fn check_up(&mut self, now: Duration) -> Result<(), Failure> {
        if self.phase != Phase::Network || !self.ccp.opened() || !self.ipcp.opened() {
            return Ok(());
        }
        let ipcp = &self.ipcp.policy;
        if ipcp.address.is_unspecified() {
            return Err(Failure::Negotiation);
        }
        let largest = self.lcp.policy.peer_mru.min(self.lcp.policy.mru());
        self.link = Some(Link {
            address: ipcp.address,
            peer: ipcp.peer,
            dns: ipcp.resolvers(),
            mtu: largest - MPPE_OVERHEAD,
        });
        self.enter(Phase::Up, now);
        Ok(())
    }

    /// Encrypts and sends one IPv4 packet; `false` when it was dropped
    /// because the link is not up or the packet is too large.
    pub fn send_ip(&mut self, packet: &[u8]) -> bool {
        let Some(link) = &self.link else {
            return false;
        };
        if self.phase != Phase::Up || packet.len() > usize::from(link.mtu) {
            return false;
        }
        let mppe = self.mppe.as_mut().expect("keys exist once up");
        let encrypted = mppe.encrypt(ppp::IPV4, packet);
        let mut frame = Vec::with_capacity(encrypted.len() + 4);
        frame.extend_from_slice(&[0xff, 0x03]);
        frame.extend_from_slice(&ppp::MPPE.to_be_bytes());
        frame.extend_from_slice(&encrypted);
        self.channel.gre(frame);
        true
    }

    /// Timers: retransmissions, deadlines, keepalives and delayed
    /// acknowledgements. Call at least every 100 ms.
    pub fn tick(&mut self, now: Duration) -> Result<(), Failure> {
        if self.phase == Phase::Closed {
            return Ok(());
        }
        if self.phase < Phase::Up && now >= self.since + ESTABLISH {
            return Err(Failure::PeerUnreachable);
        }
        if let Some(request) = self.lcp.tick(now)? {
            self.channel.ppp(ppp::LCP, &request);
        }
        if self.phase >= Phase::Network {
            if let Some(request) = self.ccp.tick(now)? {
                self.channel.ppp(ppp::CCP, &request);
            }
            if let Some(request) = self.ipcp.tick(now)? {
                self.channel.ppp(ppp::IPCP, &request);
            }
        }
        if self.lcp.opened() && now >= self.echo_next {
            if self.echo_unanswered >= ECHO_MISSES {
                return Err(Failure::PeerUnreachable);
            }
            self.echo_unanswered += 1;
            self.echo_next = now + ECHO_INTERVAL;
            self.echo_id = self.echo_id.wrapping_add(1);
            let request = Packet {
                code: ECHO_REQUEST,
                id: self.echo_id,
                data: self.magic().to_vec(),
            };
            self.channel.ppp(ppp::LCP, &request);
        }
        self.channel.tick(now);
        Ok(())
    }

    /// Ends the call politely; send what [`Session::poll`] returns, then
    /// close the sockets.
    pub fn close(&mut self) {
        if self.phase == Phase::Closed {
            return;
        }
        if self.lcp.opened() {
            self.lcp_send(TERMINATE_REQUEST, Vec::new());
        }
        if self.channel.peer_call.is_some() && !self.is_server() {
            self.channel.control(Message::ClearRequest {
                call: self.config.call_id,
            });
        }
        if self.phase > Phase::Starting {
            self.channel.control(Message::StopRequest { reason: 1 });
        }
        self.phase = Phase::Closed;
        self.link = None;
    }
}

#[cfg(test)]
mod tests;

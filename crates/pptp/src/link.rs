//! PPP above any transport: LCP, MS-CHAPv2 and IPCP, with MPPE-128 inside PPP
//! or with a transport that encrypts by itself. [`crate::Session`] runs it over
//! GRE for PPTP; SSTP runs it over TLS.
use crate::{
    Failure,
    fsm::{CONFIGURE_REJECT, CONFIGURE_REQUEST, Fsm, TERMINATE_ACK, TERMINATE_REQUEST},
    mppe::{self, Mppe},
    mschapv2,
    options::{Ccp, Ipcp, Lcp},
    ppp::{self, Packet},
};
use std::{collections::VecDeque, net::Ipv4Addr, time::Duration};
use zeroize::Zeroizing;

/// Each phase before the link is up must finish within this.
pub(crate) const ESTABLISH: Duration = Duration::from_secs(30);
const ECHO_INTERVAL: Duration = Duration::from_secs(10);
/// Unanswered LCP echoes before the server counts as gone.
const ECHO_MISSES: u32 = 3;
/// The least time between two answered challenges after the sign-in. A server
/// repeats one it got no answer to.
const RECHALLENGE: Duration = Duration::from_secs(10);
/// MPPE's two header bytes and the inner protocol.
const MPPE_OVERHEAD: u16 = 4;

const CODE_REJECT: u8 = 7;
pub(crate) const PROTOCOL_REJECT: u8 = 8;
const ECHO_REQUEST: u8 = 9;
const ECHO_REPLY: u8 = 10;
const DISCARD_REQUEST: u8 = 11;

pub(crate) const CHAP_CHALLENGE: u8 = 1;
const CHAP_RESPONSE: u8 = 2;
pub(crate) const CHAP_SUCCESS: u8 = 3;
const CHAP_FAILURE: u8 = 4;
/// Peer challenge, eight reserved bytes, NT-Response, flags.
const RESPONSE_VALUE: usize = 49;

/// Who signs in, with random values from the caller: the LCP magic number and
/// the MS-CHAPv2 challenge (the peer challenge for a client).
pub struct Identity {
    pub username: String,
    pub password: Zeroizing<String>,
    pub magic: u32,
    pub challenge: [u8; 16],
}

/// What encrypts the packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encryption {
    /// Stateless 128-bit MPPE inside PPP, required.
    Mppe,
    /// The transport. CCP and MPPE are refused, and [`Ppp::binding_key`]
    /// ties the sign-in to it.
    Transport,
}

/// What the server assigns, for the test peer.
#[cfg(any(test, feature = "test-peer"))]
pub struct ServerConfig {
    pub local: Ipv4Addr,
    pub address: Ipv4Addr,
    pub dns: [Ipv4Addr; 2],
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

/// Something for the transport, or a packet from the tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// One PPP frame for the peer.
    Frame(Vec<u8>),
    /// An IPv4 packet that arrived through the tunnel.
    Ip(Vec<u8>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Idle,
    Establishing,
    Authenticating,
    Network,
    Up,
    Closed,
}

/// The MS-CHAPv2 exchange in progress: the client's last response, or the
/// server's challenge.
struct Chap {
    id: u8,
    sent: Packet,
    challenge: [u8; 16],
    expected: [u8; 20],
    answered: Duration,
}

pub struct Ppp {
    identity: Identity,
    encryption: Encryption,
    #[cfg(any(test, feature = "test-peer"))]
    server: bool,
    phase: Phase,
    since: Duration,
    lcp: Fsm<Lcp>,
    ccp: Fsm<Ccp>,
    ipcp: Fsm<Ipcp>,
    chap: Option<Chap>,
    mppe: Option<Mppe>,
    binding_key: Option<Zeroizing<[u8; 32]>>,
    echo_next: Duration,
    echo_id: u8,
    echo_unanswered: u32,
    lcp_id: u8,
    link: Option<Link>,
    out: VecDeque<Event>,
}

impl Ppp {
    /// The client side. Nothing is sent before [`Ppp::open`].
    pub fn client(identity: Identity, encryption: Encryption) -> Result<Self, Failure> {
        if identity.username.is_empty()
            || identity.username.len() > 255
            || identity.password.chars().count() > mschapv2::MAX_CREDENTIAL
        {
            return Err(Failure::Credentials);
        }
        let lcp = Lcp::new(identity.magic, false);
        Ok(Self::new(identity, encryption, lcp, Ipcp::client()))
    }

    /// The server side, for tests and the CI peers.
    #[cfg(any(test, feature = "test-peer"))]
    pub fn server(identity: Identity, encryption: Encryption, assign: ServerConfig) -> Self {
        let lcp = Lcp::new(identity.magic, true);
        let ipcp = Ipcp::server(
            assign.local,
            crate::options::Assign {
                address: assign.address,
                dns: assign.dns,
            },
        );
        let mut ppp = Self::new(identity, encryption, lcp, ipcp);
        ppp.server = true;
        ppp
    }

    fn new(identity: Identity, encryption: Encryption, lcp: Lcp, ipcp: Ipcp) -> Self {
        Self {
            identity,
            encryption,
            #[cfg(any(test, feature = "test-peer"))]
            server: false,
            phase: Phase::Idle,
            since: Duration::ZERO,
            lcp: Fsm::new(lcp),
            ccp: Fsm::new(Ccp),
            ipcp: Fsm::new(ipcp),
            chap: None,
            mppe: None,
            binding_key: None,
            echo_next: Duration::MAX,
            echo_id: 0,
            echo_unanswered: 0,
            lcp_id: 0,
            link: None,
            out: VecDeque::new(),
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

    /// The transport is ready: starts LCP.
    pub fn open(&mut self, now: Duration) {
        self.enter(Phase::Establishing, now);
        let request = self.lcp.start(now);
        self.ppp(ppp::LCP, &request);
    }

    pub fn link(&self) -> Option<&Link> {
        self.link.as_ref()
    }

    /// Once the sign-in succeeded over a [`Encryption::Transport`] link: the
    /// client's MPPE master send key, then its receive key (RFC 3079 section
    /// 3), which only the two sides that know the password can compute.
    pub fn binding_key(&self) -> Option<&Zeroizing<[u8; 32]>> {
        self.binding_key.as_ref()
    }

    /// The next frame to send or packet to deliver.
    pub fn poll(&mut self) -> Option<Event> {
        self.out.pop_front()
    }

    fn enter(&mut self, phase: Phase, now: Duration) {
        self.phase = phase;
        self.since = now;
    }

    fn ppp(&mut self, protocol: u16, packet: &Packet) {
        self.out
            .push_back(Event::Frame(ppp::frame(protocol, &packet.encode())));
    }

    /// One PPP frame from the peer.
    pub fn receive(&mut self, frame: &[u8], now: Duration) -> Result<(), Failure> {
        if matches!(self.phase, Phase::Idle | Phase::Closed) {
            return Ok(());
        }
        let Some((protocol, information)) = ppp::parse_frame(frame) else {
            return Ok(());
        };
        let mppe = self.encryption == Encryption::Mppe;
        match protocol {
            ppp::LCP => self.lcp_packet(information, now)?,
            ppp::CHAP if self.lcp.opened() => self.chap_packet(information, now)?,
            ppp::CCP if mppe && self.phase >= Phase::Network => {
                let Some(packet) = Packet::parse(information) else {
                    return Ok(());
                };
                for reply in self.ccp.receive(&packet, now)? {
                    self.ppp(protocol, &reply);
                }
                self.check_up(now)?;
            }
            ppp::IPCP if self.phase >= Phase::Network => {
                let Some(packet) = Packet::parse(information) else {
                    return Ok(());
                };
                for reply in self.ipcp.receive(&packet, now)? {
                    self.ppp(protocol, &reply);
                }
                self.check_up(now)?;
            }
            ppp::MPPE if mppe && self.phase == Phase::Up => {
                let mppe = self.mppe.as_mut().expect("keys exist once up");
                if let Ok((_, packet)) = mppe.decrypt(information, |inner| inner == ppp::IPV4) {
                    self.out.push_back(Event::Ip(packet));
                }
            }
            // IPv4 alone: another version here would enter the computer as
            // traffic the tunnel is not there to carry.
            ppp::IPV4
                if !mppe
                    && self.phase == Phase::Up
                    && information.first().is_some_and(|byte| byte >> 4 == 4) =>
            {
                self.out.push_back(Event::Ip(information.to_vec()));
            }
            // Unencrypted IP, and control protocols before their phase.
            ppp::IPV4 | ppp::CHAP | ppp::IPCP => {}
            ppp::CCP | ppp::MPPE if mppe => {}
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
        self.ppp(ppp::LCP, &packet);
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
                for reply in self.lcp.receive(&packet, now)? {
                    self.ppp(ppp::LCP, &reply);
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
                self.ppp(ppp::LCP, &ack);
                return Err(Failure::PeerClosed);
            }
            PROTOCOL_REJECT if packet.data.len() >= 2 => {
                match u16::from_be_bytes([packet.data[0], packet.data[1]]) {
                    ppp::CCP | ppp::MPPE if self.encryption == Encryption::Mppe => {
                        return Err(Failure::Encryption);
                    }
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
                self.ppp(ppp::LCP, &reply);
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
        let challenge = self.identity.challenge;
        let mut data = vec![16];
        data.extend_from_slice(&challenge);
        data.extend_from_slice(b"mastervpn-test-peer");
        let sent = Packet {
            code: CHAP_CHALLENGE,
            id: 1,
            data,
        };
        self.ppp(ppp::CHAP, &sent);
        self.chap = Some(Chap {
            id: 1,
            sent,
            challenge,
            expected: [0; 20],
            answered: now,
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
                    self.ppp(ppp::CHAP, &sent);
                    return Ok(());
                }
                // Each answer is one more for an offline search, and work.
                if self.phase > Phase::Authenticating
                    && let Some(chap) = &self.chap
                    && now < chap.answered + RECHALLENGE
                {
                    return Ok(());
                }
                // A rechallenge once up is answered too; the MPPE keys stay
                // those of the first exchange.
                let chap = self.respond(packet.id, &challenge, now);
                self.ppp(ppp::CHAP, &chap.sent);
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
                        &self.identity.username,
                        &self.identity.password,
                        &chap.challenge,
                        &self.identity.challenge,
                    );
                    self.signed_in(&answer, now);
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
    fn respond(&self, id: u8, challenge: &[u8; 16], now: Duration) -> Chap {
        let answer = mschapv2::answer(
            &self.identity.username,
            &self.identity.password,
            challenge,
            &self.identity.challenge,
        );
        let mut data = vec![RESPONSE_VALUE as u8];
        data.extend_from_slice(&self.identity.challenge);
        data.extend_from_slice(&[0; 8]);
        data.extend_from_slice(&answer.nt_response);
        data.push(0);
        data.extend_from_slice(self.identity.username.as_bytes());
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
            answered: now,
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
            &self.identity.username,
            &self.identity.password,
            &chap.challenge,
            &peer,
        );
        if name != self.identity.username.as_bytes() || nt_response != answer.nt_response {
            let failure = Packet {
                code: CHAP_FAILURE,
                id: packet.id,
                data: b"E=691 R=0 V=3 M=Authentication failed".to_vec(),
            };
            self.ppp(ppp::CHAP, &failure);
            return Err(Failure::AuthenticationRejected);
        }
        let mut message = mschapv2::success_message(&answer.expected);
        message.extend_from_slice(b" M=Access granted");
        let success = Packet {
            code: CHAP_SUCCESS,
            id: packet.id,
            data: message,
        };
        self.ppp(ppp::CHAP, &success);
        self.signed_in(&answer, now);
        Ok(())
    }

    /// Derives the session's keys and starts the network protocols.
    fn signed_in(&mut self, answer: &mschapv2::Answer, now: Duration) {
        let hash_hash = mschapv2::password_hash_hash(&answer.hash);
        self.enter(Phase::Network, now);
        match self.encryption {
            Encryption::Mppe => {
                let server = self.is_server();
                self.mppe = Some(Mppe::new(&hash_hash, &answer.nt_response, server));
                let ccp = self.ccp.start(now);
                self.ppp(ppp::CCP, &ccp);
            }
            Encryption::Transport => {
                let master = mppe::master_key(&hash_hash, &answer.nt_response);
                let mut key = Zeroizing::new([0; 32]);
                key[..16].copy_from_slice(mppe::start_key(&master, true, false).as_slice());
                key[16..].copy_from_slice(mppe::start_key(&master, false, false).as_slice());
                self.binding_key = Some(key);
            }
        }
        let ipcp = self.ipcp.start(now);
        self.ppp(ppp::IPCP, &ipcp);
    }

    fn check_up(&mut self, now: Duration) -> Result<(), Failure> {
        let encrypted = self.encryption == Encryption::Transport || self.ccp.opened();
        if self.phase != Phase::Network || !encrypted || !self.ipcp.opened() {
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
            mtu: match self.encryption {
                Encryption::Mppe => largest - MPPE_OVERHEAD,
                Encryption::Transport => largest,
            },
        });
        self.enter(Phase::Up, now);
        Ok(())
    }

    /// Queues one IPv4 packet for the peer; `false` when it was dropped
    /// because the link is not up or the packet is too large.
    pub fn send_ip(&mut self, packet: &[u8]) -> bool {
        let Some(link) = &self.link else {
            return false;
        };
        if self.phase != Phase::Up || packet.len() > usize::from(link.mtu) {
            return false;
        }
        let frame = match self.encryption {
            Encryption::Mppe => {
                let mppe = self.mppe.as_mut().expect("keys exist once up");
                ppp::frame(ppp::MPPE, &mppe.encrypt(ppp::IPV4, packet))
            }
            Encryption::Transport => ppp::frame(ppp::IPV4, packet),
        };
        self.out.push_back(Event::Frame(frame));
        true
    }

    /// Timers: retransmissions, deadlines and keepalives. Call at
    /// [`Ppp::next_tick`].
    pub fn tick(&mut self, now: Duration) -> Result<(), Failure> {
        if matches!(self.phase, Phase::Idle | Phase::Closed) {
            return Ok(());
        }
        if self.phase < Phase::Up && now >= self.since + ESTABLISH {
            return Err(Failure::PeerUnreachable);
        }
        if let Some(request) = self.lcp.tick(now)? {
            self.ppp(ppp::LCP, &request);
        }
        if self.phase >= Phase::Network {
            if let Some(request) = self.ccp.tick(now)? {
                self.ppp(ppp::CCP, &request);
            }
            if let Some(request) = self.ipcp.tick(now)? {
                self.ppp(ppp::IPCP, &request);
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
            self.ppp(ppp::LCP, &request);
        }
        Ok(())
    }

    /// When [`Ppp::tick`] next has something to do, on the clock given to it.
    pub fn next_tick(&self) -> Option<Duration> {
        if matches!(self.phase, Phase::Idle | Phase::Closed) {
            return None;
        }
        let network = self.phase >= Phase::Network;
        [
            (self.phase < Phase::Up).then(|| self.since + ESTABLISH),
            self.lcp.next_tick(),
            self.ccp.next_tick().filter(|_| network),
            self.ipcp.next_tick().filter(|_| network),
            self.lcp.opened().then_some(self.echo_next),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Ends the link, telling the peer when it was open.
    pub fn close(&mut self) {
        if self.phase == Phase::Closed {
            return;
        }
        if self.lcp.opened() {
            self.lcp_send(TERMINATE_REQUEST, Vec::new());
        }
        self.phase = Phase::Closed;
        self.link = None;
    }
}

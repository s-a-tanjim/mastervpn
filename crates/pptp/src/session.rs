//! One PPTP call, from Start-Control-Connection to IP traffic.
#[cfg(any(test, feature = "test-peer"))]
use crate::link::ServerConfig;
use crate::{
    Failure,
    control::{Message, Reader},
    gre,
    link::{ESTABLISH, Encryption, Event, Identity, Link, Ppp},
};
use std::{collections::VecDeque, time::Duration};
use zeroize::Zeroizing;

/// How long a received GRE sequence number waits for outgoing data to carry
/// its acknowledgement.
const ACK_DELAY: Duration = Duration::from_millis(100);

pub struct Config {
    pub username: String,
    pub password: Zeroizing<String>,
    /// Random values from the caller: this side's call ID, LCP magic number
    /// and MS-CHAPv2 challenge (the peer challenge for a client).
    pub call_id: u16,
    pub magic: u32,
    pub challenge: [u8; 16],
}

impl Config {
    fn identity(self) -> Identity {
        Identity {
            username: self.username,
            password: self.password,
            magic: self.magic,
            challenge: self.challenge,
        }
    }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Starting,
    Calling,
    /// The call is up; PPP decides from here.
    Linked,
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

pub struct Session {
    call_id: u16,
    phase: Phase,
    since: Duration,
    #[cfg(any(test, feature = "test-peer"))]
    server: bool,
    reader: Reader,
    channel: Channel,
    ppp: Ppp,
}

impl Session {
    /// A client call; the Start-Control-Connection-Request is queued.
    pub fn client(config: Config, now: Duration) -> Result<Self, Failure> {
        let call_id = config.call_id;
        let ppp = Ppp::client(config.identity(), Encryption::Mppe)?;
        let mut session = Self::new(call_id, ppp, now);
        session.channel.control(Message::StartRequest);
        Ok(session)
    }

    /// The server side of one call, for tests and the CI peer.
    #[cfg(any(test, feature = "test-peer"))]
    pub fn server(config: Config, assign: ServerConfig, now: Duration) -> Self {
        let call_id = config.call_id;
        let ppp = Ppp::server(config.identity(), Encryption::Mppe, assign);
        let mut session = Self::new(call_id, ppp, now);
        session.server = true;
        session
    }

    fn new(call_id: u16, ppp: Ppp, now: Duration) -> Self {
        Self {
            call_id,
            phase: Phase::Starting,
            since: now,
            #[cfg(any(test, feature = "test-peer"))]
            server: false,
            reader: Reader::default(),
            channel: Channel {
                own_call: call_id,
                peer_call: None,
                sequence: 0,
                received: None,
                ack_due: None,
                out: VecDeque::new(),
            },
            ppp,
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
        self.ppp.link()
    }

    /// The next thing to send or deliver.
    pub fn poll(&mut self) -> Option<Output> {
        self.channel.out.pop_front()
    }

    fn enter(&mut self, phase: Phase, now: Duration) {
        self.phase = phase;
        self.since = now;
    }

    /// Starts PPP on the call that just came up.
    fn linked(&mut self, now: Duration) {
        self.enter(Phase::Linked, now);
        self.ppp.open(now);
        self.forward();
    }

    /// Hands on what PPP queued.
    fn forward(&mut self) {
        while let Some(event) = self.ppp.poll() {
            match event {
                Event::Frame(frame) => self.channel.gre(frame),
                Event::Ip(packet) => self.channel.out.push_back(Output::Ip(packet)),
            }
        }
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
                    call: self.call_id,
                    serial: 1,
                });
            }
            Message::OutgoingReply { call, peer, result }
                if !server && self.phase == Phase::Calling && peer == self.call_id =>
            {
                if result != 1 {
                    return Err(Failure::CallRefused(result));
                }
                self.channel.peer_call = Some(call);
                self.linked(now);
            }
            Message::StartRequest if server && self.phase == Phase::Starting => {
                self.channel.control(Message::StartReply { result: 1 });
                self.enter(Phase::Calling, now);
            }
            Message::OutgoingRequest { call, .. } if server && self.phase == Phase::Calling => {
                self.channel.peer_call = Some(call);
                self.channel.control(Message::OutgoingReply {
                    call: self.call_id,
                    peer: call,
                    result: 1,
                });
                self.linked(now);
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
        // What PPP queued goes out even when it fails: a server's CHAP Failure
        // tells the client why.
        let result = self.ppp.receive(&frame, now);
        self.forward();
        result
    }

    /// Encrypts and sends one IPv4 packet; `false` when it was dropped
    /// because the link is not up or the packet is too large.
    pub fn send_ip(&mut self, packet: &[u8]) -> bool {
        let sent = self.ppp.send_ip(packet);
        self.forward();
        sent
    }

    /// Timers: retransmissions, deadlines, keepalives and delayed
    /// acknowledgements. Call at [`Session::next_tick`].
    pub fn tick(&mut self, now: Duration) -> Result<(), Failure> {
        if self.phase == Phase::Closed {
            return Ok(());
        }
        if self.phase < Phase::Linked && now >= self.since + ESTABLISH {
            return Err(Failure::PeerUnreachable);
        }
        let result = self.ppp.tick(now);
        self.forward();
        result?;
        self.channel.tick(now);
        Ok(())
    }

    /// When [`Session::tick`] next has something to do, on the clock given to
    /// it. Input and sent packets may move it.
    pub fn next_tick(&self) -> Option<Duration> {
        if self.phase == Phase::Closed {
            return None;
        }
        [
            (self.phase < Phase::Linked).then(|| self.since + ESTABLISH),
            self.ppp.next_tick(),
            self.channel.ack_due.map(|due| due + ACK_DELAY),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Ends the call politely; send what [`Session::poll`] returns, then
    /// close the sockets.
    pub fn close(&mut self) {
        if self.phase == Phase::Closed {
            return;
        }
        self.ppp.close();
        self.forward();
        if self.channel.peer_call.is_some() && !self.is_server() {
            self.channel
                .control(Message::ClearRequest { call: self.call_id });
        }
        if self.phase > Phase::Starting {
            self.channel.control(Message::StopRequest { reason: 1 });
        }
        self.phase = Phase::Closed;
    }
}

#[cfg(test)]
use crate::{
    fsm::TERMINATE_REQUEST,
    link::{CHAP_SUCCESS, PROTOCOL_REJECT},
    ppp,
};
#[cfg(test)]
use std::net::Ipv4Addr;

#[cfg(test)]
mod tests;

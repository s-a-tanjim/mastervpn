//! One SSTP call, from the HTTPS request to IP traffic: the client's state
//! machine of [MS-SSTP] 3.2.1.1.
use crate::{
    Failure, binding, http,
    packet::{self, Control, Malformed, Packet},
};
use mastervpn_pptp::link::{Encryption, Event, Identity, Link, Ppp};
use std::{collections::VecDeque, time::Duration};

/// How long the server may take to answer the HTTPS request, and again the
/// Call Connect Request.
const REPLY: Duration = Duration::from_secs(20);
/// How long a disconnect waits for the server's acknowledgment.
const CLOSE: Duration = Duration::from_secs(1);

pub struct Config {
    pub identity: Identity,
    /// The server as its certificate names it, with a port other than 443.
    pub host: String,
    /// SHA-256 of the certificate the TLS handshake verified.
    pub certificate: [u8; 32],
    /// Fresh random bytes for the correlation ID.
    pub correlation: [u8; 16],
}

/// Bytes for the TLS stream, or a packet from the tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    Stream(Vec<u8>),
    Ip(Vec<u8>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Waiting for the HTTP reply.
    Requested,
    /// Waiting for the Call Connect Acknowledge.
    Calling,
    /// PPP runs; the sign-in has not finished.
    Negotiating {
        nonce: [u8; 32],
    },
    /// The crypto binding is sent.
    Connected,
    /// Waiting for the acknowledgment of this side's disconnect.
    Closing,
    Closed,
}

pub struct Session {
    certificate: [u8; 32],
    state: State,
    since: Duration,
    buffer: Vec<u8>,
    ppp: Ppp,
    out: VecDeque<Output>,
}

impl Session {
    /// A call on a finished TLS handshake; the HTTPS request is queued.
    pub fn client(config: Config, now: Duration) -> Result<Self, Failure> {
        let mut session = Self {
            certificate: config.certificate,
            state: State::Requested,
            since: now,
            buffer: Vec::new(),
            ppp: Ppp::client(config.identity, Encryption::Transport)?,
            out: VecDeque::new(),
        };
        session.send(http::request(&config.host, config.correlation));
        Ok(session)
    }

    /// The agreed link. It exists only after the crypto binding was sent.
    pub fn link(&self) -> Option<&Link> {
        self.ppp.link()
    }

    /// The next thing to send or deliver.
    pub fn poll(&mut self) -> Option<Output> {
        self.out.pop_front()
    }

    /// Whether the call is over: send what [`Session::poll`] returns and
    /// close the connection.
    pub fn closed(&self) -> bool {
        self.state == State::Closed
    }

    fn send(&mut self, bytes: Vec<u8>) {
        self.out.push_back(Output::Stream(bytes));
    }

    fn enter(&mut self, state: State, now: Duration) {
        self.state = state;
        self.since = now;
    }

    /// Ends the call with an abort message about `attribute`.
    fn abort(&mut self, attribute: u8, status: u32, failure: Failure) -> Failure {
        self.send(packet::abort(attribute, status));
        self.state = State::Closed;
        failure
    }

    /// Bytes from the TLS stream. What is queued goes out even on failure.
    pub fn received(&mut self, bytes: &[u8], now: Duration) -> Result<(), Failure> {
        let mut buffer = std::mem::take(&mut self.buffer);
        buffer.extend_from_slice(bytes);
        let mut at = 0;
        if self.state == State::Requested {
            match http::reply(&buffer) {
                Ok(None) => {
                    self.buffer = buffer;
                    return Ok(());
                }
                Ok(Some(length)) => {
                    at = length;
                    self.send(packet::connect_request());
                    self.enter(State::Calling, now);
                }
                Err(failure) => {
                    self.state = State::Closed;
                    return Err(failure);
                }
            }
        }
        while self.state != State::Closed {
            match packet::parse(&buffer[at..]) {
                Ok(Some((packet, length))) => {
                    self.packet(packet, now)?;
                    at += length;
                }
                Ok(None) => break,
                Err(Malformed::Stream) => {
                    self.state = State::Closed;
                    return Err(Failure::Protocol);
                }
                Err(Malformed::Message) => {
                    return Err(self.abort(0, packet::INVALID_FRAME, Failure::Protocol));
                }
            }
        }
        // Less than one packet, which is at most 4095 bytes.
        buffer.drain(..at);
        self.buffer = buffer;
        Ok(())
    }

    fn packet(&mut self, packet: Packet<'_>, now: Duration) -> Result<(), Failure> {
        match (packet, self.state) {
            (_, State::Closed) => {}
            (Packet::Control(Control::DisconnectAck | Control::Abort(_)), State::Closing) => {
                self.state = State::Closed;
            }
            (Packet::Control(Control::Disconnect), State::Closing) => {
                self.send(packet::disconnect_ack());
                self.state = State::Closed;
            }
            (_, State::Closing) => {}
            (Packet::Control(Control::Abort(status)), state) => {
                let binding = state == State::Connected
                    && status.is_some_and(|status| status.attribute == packet::CRYPTO_BINDING);
                let failure = if binding {
                    Failure::BindingRefused
                } else {
                    Failure::PeerClosed
                };
                return Err(self.abort(0, 0, failure));
            }
            (Packet::Control(Control::Disconnect), _) => {
                self.send(packet::disconnect_ack());
                self.state = State::Closed;
                return Err(Failure::PeerClosed);
            }
            (Packet::Control(Control::ConnectAck { sha256, nonce }), State::Calling) => {
                if !sha256 {
                    return Err(self.abort(
                        packet::CRYPTO_BINDING_REQUEST,
                        packet::VALUE_NOT_SUPPORTED,
                        Failure::BindingHash,
                    ));
                }
                self.enter(State::Negotiating { nonce }, now);
                self.ppp.open(now);
                self.forward(now);
            }
            // The request has no other form to try.
            (Packet::Control(Control::ConnectNak), State::Calling) => {
                return Err(self.abort(0, 0, Failure::Refused));
            }
            (Packet::Data(frame), State::Negotiating { .. } | State::Connected) => {
                let result = self.ppp.receive(frame, now);
                self.forward(now);
                result?;
            }
            // This side never asks: PPP's echo, every 10 seconds, notices a
            // dead server before the 60 seconds of SSTP's own.
            (Packet::Control(Control::EchoRequest), State::Connected) => {
                self.send(packet::echo_response());
            }
            (Packet::Control(Control::EchoResponse), State::Connected) => {}
            _ => return Err(self.abort(0, packet::UNACCEPTED_FRAME, Failure::Protocol)),
        }
        Ok(())
    }

    /// Hands on what PPP queued. The binding goes first once the sign-in has
    /// succeeded: the server takes no IP packet, and answers no relay, before
    /// it has checked it.
    fn forward(&mut self, now: Duration) {
        if let State::Negotiating { nonce } = self.state
            && let Some(key) = self.ppp.binding_key()
        {
            let message = binding::call_connected(key, &nonce, &self.certificate);
            self.send(message.to_vec());
            self.enter(State::Connected, now);
        }
        while let Some(event) = self.ppp.poll() {
            match event {
                Event::Frame(frame) => {
                    if let Some(packet) = packet::data(&frame) {
                        self.send(packet);
                    }
                }
                Event::Ip(packet) => self.out.push_back(Output::Ip(packet)),
            }
        }
    }

    /// Queues one IPv4 packet; `false` when it was dropped because the link
    /// is not up or the packet is too large.
    pub fn send_ip(&mut self, packet: &[u8], now: Duration) -> bool {
        let sent = self.ppp.send_ip(packet);
        self.forward(now);
        sent
    }

    /// Timers: every phase has a deadline. Call at [`Session::next_tick`].
    pub fn tick(&mut self, now: Duration) -> Result<(), Failure> {
        match self.state {
            State::Requested if now >= self.since + REPLY => {
                self.state = State::Closed;
                Err(Failure::PeerUnreachable)
            }
            State::Calling if now >= self.since + REPLY => {
                Err(self.abort(0, packet::NEGOTIATION_TIMEOUT, Failure::PeerUnreachable))
            }
            State::Negotiating { .. } | State::Connected => {
                let result = self.ppp.tick(now);
                self.forward(now);
                Ok(result?)
            }
            State::Closing if now >= self.since + CLOSE => {
                self.state = State::Closed;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// When [`Session::tick`] next has something to do, on the clock given to
    /// it. Input may move it.
    pub fn next_tick(&self) -> Option<Duration> {
        match self.state {
            State::Requested | State::Calling => Some(self.since + REPLY),
            State::Negotiating { .. } | State::Connected => self.ppp.next_tick(),
            State::Closing => Some(self.since + CLOSE),
            State::Closed => None,
        }
    }

    /// Ends the call politely: go on until [`Session::closed`].
    pub fn close(&mut self, now: Duration) {
        match self.state {
            State::Requested => self.state = State::Closed,
            State::Calling | State::Negotiating { .. } | State::Connected => {
                self.ppp.close();
                self.forward(now);
                self.send(packet::disconnect());
                self.enter(State::Closing, now);
            }
            State::Closing | State::Closed => {}
        }
    }
}

#[cfg(test)]
mod tests;

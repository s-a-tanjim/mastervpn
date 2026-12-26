//! The server role, for tests: one call at a time, strict about what the
//! client sends, with the crypto binding checked before any IP packet.
use crate::{binding, packet};
use mastervpn_pptp::link::{Encryption, Event, Identity, Ppp, ServerConfig};
use std::{collections::VecDeque, time::Duration};

pub struct PeerConfig {
    pub identity: Identity,
    pub assign: ServerConfig,
    /// SHA-256 of the certificate this server presents.
    pub certificate: [u8; 32],
    /// The hash protocol bitmask: 1 SHA-1, 2 SHA-256.
    pub hashes: u8,
    pub nonce: [u8; 32],
}

/// Bytes for the client, or a packet it sent through the tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerOutput {
    Stream(Vec<u8>),
    Ip(Vec<u8>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Http,
    Request,
    Binding,
    Connected,
    Closed,
}

pub struct Peer {
    certificate: [u8; 32],
    hashes: u8,
    nonce: [u8; 32],
    state: State,
    buffer: Vec<u8>,
    ppp: Ppp,
    out: VecDeque<PeerOutput>,
}

impl Peer {
    pub fn new(config: PeerConfig) -> Self {
        Self {
            certificate: config.certificate,
            hashes: config.hashes,
            nonce: config.nonce,
            state: State::Http,
            buffer: Vec::new(),
            ppp: Ppp::server(config.identity, Encryption::Transport, config.assign),
            out: VecDeque::new(),
        }
    }

    pub fn poll(&mut self) -> Option<PeerOutput> {
        self.out.pop_front()
    }

    /// Whether the crypto binding was right.
    pub fn connected(&self) -> bool {
        self.state == State::Connected
    }

    fn send(&mut self, bytes: Vec<u8>) {
        self.out.push_back(PeerOutput::Stream(bytes));
    }

    fn forward(&mut self) {
        while let Some(event) = self.ppp.poll() {
            match event {
                Event::Frame(frame) => self.send(packet::data(&frame).expect("a short frame")),
                Event::Ip(packet) if self.state == State::Connected => {
                    self.out.push_back(PeerOutput::Ip(packet))
                }
                Event::Ip(_) => {}
            }
        }
    }

    pub fn received(&mut self, bytes: &[u8], now: Duration) {
        self.buffer.extend_from_slice(bytes);
        if self.state == State::Http {
            let Some(end) = self.buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
                return;
            };
            assert!(self.buffer.starts_with(b"SSTP_DUPLEX_POST /sra_{BA195980"));
            self.buffer.drain(..end + 4);
            self.send(b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n".into());
            self.state = State::Request;
        }
        loop {
            let (length, frame) = match packet::parse(&self.buffer) {
                Ok(Some((packet::Packet::Data(frame), length))) => (length, Some(frame.to_vec())),
                Ok(Some((_, length))) => (length, None),
                Ok(None) => return,
                Err(error) => panic!("the client sent {error:?}"),
            };
            let message: Vec<u8> = self.buffer.drain(..length).collect();
            match (frame, self.state) {
                (_, State::Closed) => {}
                (Some(frame), State::Binding | State::Connected) => {
                    let _ = self.ppp.receive(&frame, now);
                    self.forward();
                }
                (None, State::Request) if message == packet::connect_request() => {
                    self.send(packet::connect_ack(self.hashes, &self.nonce));
                    self.state = State::Binding;
                    self.ppp.open(now);
                    self.forward();
                }
                (None, State::Binding) if message.len() == binding::CALL_CONNECTED => {
                    let right = self.ppp.binding_key().is_some_and(|key| {
                        binding::verify(&message, key, &self.nonce, &self.certificate)
                    });
                    if right {
                        self.state = State::Connected;
                    } else {
                        self.send(packet::abort(
                            packet::CRYPTO_BINDING,
                            packet::VALUE_NOT_SUPPORTED,
                        ));
                        self.state = State::Closed;
                    }
                }
                (None, _) if message == packet::disconnect() => {
                    self.send(packet::disconnect_ack());
                    self.state = State::Closed;
                }
                (None, _) if message[5] == 5 => self.state = State::Closed,
                (None, State::Connected) if message == packet::echo_response() => {}
                other => panic!("the client sent {message:?} in {other:?}"),
            }
        }
    }

    /// One IPv4 packet for the client.
    pub fn send_ip(&mut self, packet: &[u8]) {
        self.ppp.send_ip(packet);
        self.forward();
    }

    pub fn tick(&mut self, now: Duration) {
        if matches!(self.state, State::Binding | State::Connected) {
            let _ = self.ppp.tick(now);
            self.forward();
        }
    }
}

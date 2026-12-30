//! The option negotiation shared by LCP, CCP and IPCP (RFC 1661 section 4),
//! reduced to what a PPTP link needs: our request until acknowledged, a reply
//! to each of the peer's, retransmission, and bounded Nak/Reject loops.
use crate::{
    Failure,
    ppp::{Opt, Packet, encode_options, parse_options},
};
use std::time::Duration;

pub const RESTART: Duration = Duration::from_secs(3);
const MAX_CONFIGURE: u32 = 10;
const MAX_FAILURE: u32 = 10;

pub const CONFIGURE_REQUEST: u8 = 1;
pub const CONFIGURE_ACK: u8 = 2;
pub const CONFIGURE_NAK: u8 = 3;
pub const CONFIGURE_REJECT: u8 = 4;
pub const TERMINATE_REQUEST: u8 = 5;
pub const TERMINATE_ACK: u8 = 6;

pub enum Verdict {
    Ack,
    Nak(Vec<Opt>),
    Reject(Vec<Opt>),
    /// The peer insists on something this side never accepts.
    Refuse(Failure),
}

/// One protocol's view of the options.
pub trait Policy {
    /// What this side asks for now.
    fn request(&self) -> Vec<Opt>;
    /// The answer to the peer's request. On `Ack` the policy keeps the
    /// values it agreed to.
    fn review(&mut self, peer: &[Opt]) -> Verdict;
    /// The peer suggested other values for this side's request.
    fn nak(&mut self, suggested: &[Opt]) -> Result<(), Failure>;
    /// The peer refused some of this side's options.
    fn reject(&mut self, rejected: &[Opt]) -> Result<(), Failure>;
}

pub struct Fsm<P> {
    pub policy: P,
    id: u8,
    /// The options of the outstanding request.
    sent: Option<Vec<u8>>,
    ours_acked: bool,
    /// The peer's request this side acknowledged, to acknowledge again when
    /// the peer repeats it after the first acknowledgement was lost.
    theirs_acked: Option<Vec<u8>>,
    opened: bool,
    last_sent: Duration,
    attempts: u32,
    failures: u32,
}

impl<P: Policy> Fsm<P> {
    pub fn new(policy: P) -> Self {
        Self {
            policy,
            id: 0,
            sent: None,
            ours_acked: false,
            theirs_acked: None,
            opened: false,
            last_sent: Duration::ZERO,
            attempts: 0,
            failures: 0,
        }
    }

    pub fn opened(&self) -> bool {
        self.opened
    }

    /// The first request.
    pub fn start(&mut self, now: Duration) -> Packet {
        self.request(now, true)
    }

    fn request(&mut self, now: Duration, fresh: bool) -> Packet {
        if fresh {
            self.id = self.id.wrapping_add(1);
        }
        let data = encode_options(&self.policy.request());
        self.sent = Some(data.clone());
        self.last_sent = now;
        Packet {
            code: CONFIGURE_REQUEST,
            id: self.id,
            data,
        }
    }

    fn failed(&mut self) -> Result<(), Failure> {
        self.failures += 1;
        if self.failures > MAX_FAILURE {
            return Err(Failure::Negotiation);
        }
        Ok(())
    }

    /// One Configure packet of this protocol. Returns the packets to send.
    pub fn receive(&mut self, packet: &Packet, now: Duration) -> Result<Vec<Packet>, Failure> {
        let mut replies = Vec::new();
        if packet.code == CONFIGURE_REQUEST && self.sent.is_none() {
            replies.push(self.request(now, true));
        }
        match packet.code {
            CONFIGURE_REQUEST => {
                if self.opened {
                    // Our acknowledgement was lost: acknowledge again. Any
                    // other request would renegotiate the open link.
                    if self.theirs_acked.as_deref() == Some(&packet.data[..]) {
                        replies.push(Packet {
                            code: CONFIGURE_ACK,
                            id: packet.id,
                            data: packet.data.clone(),
                        });
                        return Ok(replies);
                    }
                    return Err(Failure::Protocol);
                }
                let options = parse_options(&packet.data).ok_or(Failure::Protocol)?;
                let (code, data) = match self.policy.review(&options) {
                    Verdict::Ack => {
                        self.theirs_acked = Some(packet.data.clone());
                        (CONFIGURE_ACK, packet.data.clone())
                    }
                    Verdict::Nak(options) => {
                        self.theirs_acked = None;
                        self.failed()?;
                        (CONFIGURE_NAK, encode_options(&options))
                    }
                    Verdict::Reject(options) => {
                        self.theirs_acked = None;
                        self.failed()?;
                        (CONFIGURE_REJECT, encode_options(&options))
                    }
                    Verdict::Refuse(failure) => return Err(failure),
                };
                replies.push(Packet {
                    code,
                    id: packet.id,
                    data,
                });
            }
            CONFIGURE_ACK => {
                if packet.id == self.id && self.sent.as_deref() == Some(&packet.data[..]) {
                    self.ours_acked = true;
                }
            }
            CONFIGURE_NAK | CONFIGURE_REJECT => {
                if packet.id != self.id || self.ours_acked || self.sent.is_none() {
                    return Ok(replies);
                }
                let options = parse_options(&packet.data).ok_or(Failure::Protocol)?;
                if packet.code == CONFIGURE_NAK {
                    self.policy.nak(&options)?;
                } else {
                    self.policy.reject(&options)?;
                }
                self.failed()?;
                replies.push(self.request(now, true));
            }
            _ => {}
        }
        self.opened = self.ours_acked && self.theirs_acked.is_some();
        Ok(replies)
    }

    /// The request again after [`RESTART`] without an answer.
    pub fn tick(&mut self, now: Duration) -> Result<Option<Packet>, Failure> {
        if self.opened || self.sent.is_none() || now < self.last_sent + RESTART {
            return Ok(None);
        }
        self.attempts += 1;
        if self.attempts >= MAX_CONFIGURE {
            return Err(Failure::PeerUnreachable);
        }
        if self.ours_acked {
            // Waiting for the peer's request; nothing of ours to repeat.
            self.last_sent = now;
            return Ok(None);
        }
        Ok(Some(self.request(now, false)))
    }

    /// When [`Fsm::tick`] next has something to do.
    pub fn next_tick(&self) -> Option<Duration> {
        (!self.opened && self.sent.is_some()).then(|| self.last_sent + RESTART)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Accepts option 1 with value 1 only; asks for option 1 with `want`.
    struct Simple {
        want: u8,
    }

    impl Policy for Simple {
        fn request(&self) -> Vec<Opt> {
            vec![Opt::new(1, &[self.want])]
        }
        fn review(&mut self, peer: &[Opt]) -> Verdict {
            let others: Vec<Opt> = peer.iter().filter(|o| o.kind != 1).cloned().collect();
            if !others.is_empty() {
                return Verdict::Reject(others);
            }
            if peer.iter().any(|o| o.value != [1]) {
                return Verdict::Nak(vec![Opt::new(1, &[1])]);
            }
            Verdict::Ack
        }
        fn nak(&mut self, suggested: &[Opt]) -> Result<(), Failure> {
            self.want = suggested[0].value[0];
            Ok(())
        }
        fn reject(&mut self, _: &[Opt]) -> Result<(), Failure> {
            Err(Failure::Negotiation)
        }
    }

    fn shuttle(a: &mut Fsm<Simple>, b: &mut Fsm<Simple>, first: Vec<Packet>) {
        let mut to_b = first;
        for _ in 0..20 {
            let mut to_a = Vec::new();
            for packet in to_b.drain(..) {
                to_a.extend(b.receive(&packet, Duration::ZERO).unwrap());
            }
            for packet in to_a {
                to_b.extend(a.receive(&packet, Duration::ZERO).unwrap());
            }
        }
    }

    #[test]
    fn a_nak_converges_and_both_sides_open() {
        let mut a = Fsm::new(Simple { want: 9 });
        let mut b = Fsm::new(Simple { want: 1 });
        let first = vec![a.start(Duration::ZERO)];
        let b_first = b.start(Duration::ZERO);
        let replies = a.receive(&b_first, Duration::ZERO).unwrap();
        let mut to_b = first;
        to_b.extend(replies);
        shuttle(&mut a, &mut b, to_b);
        assert!(a.opened() && b.opened());
        assert_eq!(a.policy.want, 1);
        // A repeated request after opening is acknowledged again.
        let again = a.receive(&b_first, Duration::ZERO).unwrap();
        assert_eq!(again[0].code, CONFIGURE_ACK);
        let mut changed = b_first.clone();
        changed.data = encode_options(&[Opt::new(1, &[1]), Opt::new(1, &[1])]);
        assert_eq!(
            a.receive(&changed, Duration::ZERO).err(),
            Some(Failure::Protocol)
        );
    }

    #[test]
    fn a_stale_ack_is_ignored_and_silence_times_out() {
        let mut a = Fsm::new(Simple { want: 1 });
        let request = a.start(Duration::ZERO);
        let stale = Packet {
            code: CONFIGURE_ACK,
            id: request.id.wrapping_add(1),
            data: request.data.clone(),
        };
        a.receive(&stale, Duration::ZERO).unwrap();
        assert!(!a.ours_acked);
        let mut now = Duration::ZERO;
        let mut retransmits = 0;
        loop {
            now += RESTART;
            match a.tick(now) {
                Ok(Some(packet)) => {
                    assert_eq!(packet.id, request.id);
                    retransmits += 1;
                }
                Ok(None) => unreachable!(),
                Err(failure) => {
                    assert_eq!(failure, Failure::PeerUnreachable);
                    break;
                }
            }
        }
        assert_eq!(retransmits, MAX_CONFIGURE - 1);
    }

    #[test]
    fn endless_naks_end_the_negotiation() {
        let mut a = Fsm::new(Simple { want: 1 });
        let mut result = Ok(Vec::new());
        for id in 0..=255u8 {
            let nak = Packet {
                code: CONFIGURE_REQUEST,
                id,
                data: encode_options(&[Opt::new(1, &[2])]),
            };
            result = a.receive(&nak, Duration::ZERO);
            if result.is_err() {
                break;
            }
        }
        assert_eq!(result.err(), Some(Failure::Negotiation));
    }
}

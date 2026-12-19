//! The option policies of LCP, CCP and IPCP, for the client and, in tests, the
//! server.
use crate::{
    Failure,
    fsm::{Policy, Verdict},
    mppe,
    ppp::Opt,
};
use std::net::Ipv4Addr;

const MRU: u8 = 1;
const ACCM: u8 = 2;
const AUTH: u8 = 3;
const MAGIC: u8 = 5;
const PFC: u8 = 7;
const ACFC: u8 = 8;
/// CHAP with algorithm 0x81, MS-CHAPv2.
pub const MSCHAPV2: [u8; 3] = [0xc2, 0x23, 0x81];
/// What this side receives at most: GRE, IP and MPPE headers fit in 1500.
pub const OUR_MRU: u16 = 1400;
const MIN_MRU: u16 = 576;
const DEFAULT_MRU: u16 = 1500;

pub struct Lcp {
    server: bool,
    mru: Option<u16>,
    pub magic: Option<u32>,
    /// What the peer receives at most.
    pub peer_mru: u16,
    /// Client: the server agreed to authenticate this side with MS-CHAPv2.
    pub authenticated: bool,
}

impl Lcp {
    pub fn new(magic: u32, server: bool) -> Self {
        Self {
            server,
            mru: Some(OUR_MRU),
            magic: Some(magic.max(1)),
            peer_mru: DEFAULT_MRU,
            authenticated: false,
        }
    }

    pub fn mru(&self) -> u16 {
        self.mru.unwrap_or(DEFAULT_MRU)
    }
}

fn word(value: &[u8]) -> u32 {
    u32::from_be_bytes(value.try_into().expect("four bytes"))
}

impl Policy for Lcp {
    fn request(&self) -> Vec<Opt> {
        let mut options = Vec::new();
        if let Some(mru) = self.mru {
            options.push(Opt::new(MRU, &mru.to_be_bytes()));
        }
        if self.server {
            options.push(Opt::new(AUTH, &MSCHAPV2));
        }
        if let Some(magic) = self.magic {
            options.push(Opt::new(MAGIC, &magic.to_be_bytes()));
        }
        options
    }

    fn review(&mut self, peer: &[Opt]) -> Verdict {
        let (mut naks, mut rejects) = (Vec::new(), Vec::new());
        let mut peer_mru = DEFAULT_MRU;
        let mut authenticated = false;
        for option in peer {
            match (option.kind, option.value.len()) {
                (MRU, 2) => {
                    let value = u16::from_be_bytes([option.value[0], option.value[1]]);
                    if value < MIN_MRU {
                        naks.push(Opt::new(MRU, &MIN_MRU.to_be_bytes()));
                    } else {
                        peer_mru = value;
                    }
                }
                (ACCM, 4) | (PFC, 0) | (ACFC, 0) => {}
                (AUTH, _) if self.server => rejects.push(option.clone()),
                (AUTH, _) if option.value == MSCHAPV2 => authenticated = true,
                (AUTH, _) => naks.push(Opt::new(AUTH, &MSCHAPV2)),
                (MAGIC, 4) => {
                    let value = word(&option.value);
                    // The same number both ways means the link loops back.
                    if Some(value) == self.magic {
                        naks.push(Opt::new(MAGIC, &(!value).to_be_bytes()));
                    }
                }
                _ => rejects.push(option.clone()),
            }
        }
        // MPPE keys come only from MS-CHAPv2, so the server must ask for it.
        if !self.server && !authenticated && !naks.iter().any(|option| option.kind == AUTH) {
            naks.push(Opt::new(AUTH, &MSCHAPV2));
        }
        if !rejects.is_empty() {
            return Verdict::Reject(rejects);
        }
        if !naks.is_empty() {
            return Verdict::Nak(naks);
        }
        self.peer_mru = peer_mru;
        self.authenticated = authenticated;
        Verdict::Ack
    }

    fn nak(&mut self, suggested: &[Opt]) -> Result<(), Failure> {
        for option in suggested {
            match (option.kind, option.value.len()) {
                (MRU, 2) => {
                    let value = u16::from_be_bytes([option.value[0], option.value[1]]);
                    if !(MIN_MRU..=DEFAULT_MRU).contains(&value) {
                        return Err(Failure::Negotiation);
                    }
                    self.mru = Some(value);
                }
                (MAGIC, 4) => self.magic = Some(word(&option.value)),
                (AUTH, _) if self.server => return Err(Failure::AuthenticationMethod),
                // A hint for an option this side does not use.
                _ => {}
            }
        }
        Ok(())
    }

    fn reject(&mut self, rejected: &[Opt]) -> Result<(), Failure> {
        for option in rejected {
            match option.kind {
                MRU => self.mru = None,
                MAGIC => self.magic = None,
                AUTH if self.server => return Err(Failure::AuthenticationMethod),
                _ => return Err(Failure::Protocol),
            }
        }
        Ok(())
    }
}

const MPPE_OPTION: u8 = 18;

pub struct Ccp;

impl Policy for Ccp {
    fn request(&self) -> Vec<Opt> {
        vec![Opt::new(MPPE_OPTION, &mppe::SUPPORTED.to_be_bytes())]
    }

    fn review(&mut self, peer: &[Opt]) -> Verdict {
        let mut rejects = Vec::new();
        let mut bits = None;
        for option in peer {
            if option.kind == MPPE_OPTION && option.value.len() == 4 {
                bits = Some(word(&option.value));
            } else {
                rejects.push(option.clone());
            }
        }
        if !rejects.is_empty() {
            return Verdict::Reject(rejects);
        }
        let ours = vec![Opt::new(MPPE_OPTION, &mppe::SUPPORTED.to_be_bytes())];
        match bits {
            Some(mppe::SUPPORTED) => Verdict::Ack,
            // 128-bit offered among others: pick it, stateless, uncompressed.
            Some(bits) if bits & mppe::BIT_128 != 0 => Verdict::Nak(ours),
            Some(_) => Verdict::Refuse(Failure::Encryption),
            None => Verdict::Nak(ours),
        }
    }

    fn nak(&mut self, suggested: &[Opt]) -> Result<(), Failure> {
        let acceptable = suggested.iter().all(|option| {
            option.kind == MPPE_OPTION
                && option.value.len() == 4
                && word(&option.value) == mppe::SUPPORTED
        });
        if acceptable && !suggested.is_empty() {
            Ok(())
        } else {
            Err(Failure::Encryption)
        }
    }

    fn reject(&mut self, _: &[Opt]) -> Result<(), Failure> {
        Err(Failure::Encryption)
    }
}

const ADDRESS: u8 = 3;
const DNS: [u8; 2] = [129, 131];

/// Server role: what the client must take.
#[derive(Clone, Copy)]
pub struct Assign {
    pub address: Ipv4Addr,
    pub dns: [Ipv4Addr; 2],
}

pub struct Ipcp {
    pub address: Ipv4Addr,
    /// `None` once the server refused to give that server.
    pub dns: [Option<Ipv4Addr>; 2],
    pub peer: Option<Ipv4Addr>,
    assign: Option<Assign>,
}

fn address(value: &[u8]) -> Ipv4Addr {
    Ipv4Addr::from(word(value))
}

impl Ipcp {
    pub fn client() -> Self {
        Self {
            address: Ipv4Addr::UNSPECIFIED,
            dns: [Some(Ipv4Addr::UNSPECIFIED); 2],
            peer: None,
            assign: None,
        }
    }

    #[cfg(any(test, feature = "test-peer"))]
    pub fn server(local: Ipv4Addr, assign: Assign) -> Self {
        Self {
            address: local,
            dns: [None; 2],
            peer: None,
            assign: Some(assign),
        }
    }

    /// The servers given, without the ones refused or left unspecified.
    pub fn resolvers(&self) -> Vec<Ipv4Addr> {
        let mut out: Vec<Ipv4Addr> = self
            .dns
            .iter()
            .flatten()
            .copied()
            .filter(|server| !server.is_unspecified())
            .collect();
        out.dedup();
        out
    }
}

impl Policy for Ipcp {
    fn request(&self) -> Vec<Opt> {
        let mut options = vec![Opt::new(ADDRESS, &self.address.octets())];
        for (kind, server) in DNS.iter().zip(self.dns) {
            if let Some(server) = server {
                options.push(Opt::new(*kind, &server.octets()));
            }
        }
        options
    }

    fn review(&mut self, peer: &[Opt]) -> Verdict {
        let (mut naks, mut rejects) = (Vec::new(), Vec::new());
        let mut peer_address = None;
        for option in peer {
            if option.value.len() != 4 {
                rejects.push(option.clone());
                continue;
            }
            let value = address(&option.value);
            match (option.kind, self.assign) {
                (ADDRESS, Some(assign)) if value != assign.address => {
                    naks.push(Opt::new(ADDRESS, &assign.address.octets()))
                }
                (ADDRESS, _) => peer_address = Some(value).filter(|a| !a.is_unspecified()),
                (kind, Some(assign)) if DNS.contains(&kind) => {
                    let wanted = assign.dns[usize::from(kind == DNS[1])];
                    if value != wanted {
                        naks.push(Opt::new(kind, &wanted.octets()));
                    }
                }
                // Van Jacobson compression, NBNS servers and anything else.
                _ => rejects.push(option.clone()),
            }
        }
        if !rejects.is_empty() {
            return Verdict::Reject(rejects);
        }
        if !naks.is_empty() {
            return Verdict::Nak(naks);
        }
        self.peer = peer_address;
        Verdict::Ack
    }

    fn nak(&mut self, suggested: &[Opt]) -> Result<(), Failure> {
        if self.assign.is_some() {
            return Err(Failure::Negotiation);
        }
        for option in suggested {
            if option.value.len() != 4 {
                return Err(Failure::Protocol);
            }
            let value = address(&option.value);
            match option.kind {
                ADDRESS => self.address = value,
                kind if DNS.contains(&kind) => {
                    self.dns[usize::from(kind == DNS[1])] = Some(value);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn reject(&mut self, rejected: &[Opt]) -> Result<(), Failure> {
        for option in rejected {
            match option.kind {
                kind if DNS.contains(&kind) && self.assign.is_none() => {
                    self.dns[usize::from(kind == DNS[1])] = None;
                }
                _ => return Err(Failure::Negotiation),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mppe_option(bits: u32) -> Opt {
        Opt::new(MPPE_OPTION, &bits.to_be_bytes())
    }

    #[test]
    fn ccp_takes_stateless_128_bit_mppe_or_nothing() {
        let mut ccp = Ccp;
        assert!(matches!(
            ccp.review(&[mppe_option(mppe::SUPPORTED)]),
            Verdict::Ack
        ));
        // pppd offers every strength; Windows adds compression.
        for offered in [
            mppe::BIT_40 | mppe::BIT_56 | mppe::BIT_128,
            mppe::BIT_128 | mppe::BIT_MPPC | mppe::BIT_STATELESS,
        ] {
            match ccp.review(&[mppe_option(offered)]) {
                Verdict::Nak(options) => assert_eq!(options, vec![mppe_option(mppe::SUPPORTED)]),
                _ => panic!("expected a Nak for {offered:#x}"),
            }
        }
        assert!(matches!(
            ccp.review(&[mppe_option(mppe::BIT_40 | mppe::BIT_STATELESS)]),
            Verdict::Refuse(Failure::Encryption)
        ));
        assert!(matches!(
            ccp.review(&[Opt::new(26, &[0x78, 0x00])]),
            Verdict::Reject(_)
        ));
        assert!(matches!(ccp.review(&[]), Verdict::Nak(_)));
        // The server insisting on stateful or weaker MPPE ends the call.
        assert_eq!(
            ccp.nak(&[mppe_option(mppe::BIT_128)]),
            Err(Failure::Encryption)
        );
        assert_eq!(ccp.reject(&[]), Err(Failure::Encryption));
        assert_eq!(ccp.nak(&[mppe_option(mppe::SUPPORTED)]), Ok(()));
    }

    #[test]
    fn lcp_requires_the_server_to_use_ms_chap_v2() {
        let mut lcp = Lcp::new(7, false);
        let pap = Opt::new(AUTH, &[0xc0, 0x23]);
        let md5 = Opt::new(AUTH, &[0xc2, 0x23, 0x05]);
        for other in [pap, md5] {
            match lcp.review(&[other]) {
                Verdict::Nak(options) => assert_eq!(options, vec![Opt::new(AUTH, &MSCHAPV2)]),
                _ => panic!("expected a Nak"),
            }
        }
        assert!(matches!(lcp.review(&[]), Verdict::Nak(_)));
        assert!(!lcp.authenticated);
        let request = [
            Opt::new(MRU, &1450u16.to_be_bytes()),
            Opt::new(AUTH, &MSCHAPV2),
            Opt::new(MAGIC, &9u32.to_be_bytes()),
            Opt::new(PFC, &[]),
            Opt::new(ACFC, &[]),
        ];
        assert!(matches!(lcp.review(&request), Verdict::Ack));
        assert!(lcp.authenticated);
        assert_eq!(lcp.peer_mru, 1450);
        // Callback and other unknown options are rejected.
        assert!(matches!(
            lcp.review(&[Opt::new(AUTH, &MSCHAPV2), Opt::new(13, &[6])]),
            Verdict::Reject(_)
        ));
        // A looped-back link shows our own magic number.
        assert!(matches!(
            lcp.review(&[
                Opt::new(AUTH, &MSCHAPV2),
                Opt::new(MAGIC, &7u32.to_be_bytes())
            ]),
            Verdict::Nak(_)
        ));
        assert_eq!(
            lcp.nak(&[Opt::new(MRU, &9000u16.to_be_bytes())]),
            Err(Failure::Negotiation)
        );
        assert_eq!(lcp.reject(&[Opt::new(MRU, &[])]), Ok(()));
        assert_eq!(lcp.mru(), 1500);
    }

    #[test]
    fn ipcp_takes_the_given_address_and_servers() {
        let mut ipcp = Ipcp::client();
        let documentation = Ipv4Addr::new(198, 51, 100, 2);
        ipcp.nak(&[
            Opt::new(ADDRESS, &documentation.octets()),
            Opt::new(129, &[192, 0, 2, 53]),
        ])
        .unwrap();
        ipcp.reject(&[Opt::new(131, &[0; 4])]).unwrap();
        assert_eq!(ipcp.address, documentation);
        assert_eq!(ipcp.resolvers(), vec![Ipv4Addr::new(192, 0, 2, 53)]);
        assert_eq!(ipcp.request().len(), 2);
        assert_eq!(
            ipcp.reject(&[Opt::new(ADDRESS, &[0; 4])]),
            Err(Failure::Negotiation)
        );
        assert!(matches!(
            ipcp.review(&[
                Opt::new(ADDRESS, &[198, 51, 100, 1]),
                Opt::new(2, &[0, 0x2d, 15, 1])
            ]),
            Verdict::Reject(_)
        ));
        assert!(matches!(
            ipcp.review(&[Opt::new(ADDRESS, &[198, 51, 100, 1])]),
            Verdict::Ack
        ));
        assert_eq!(ipcp.peer, Some(Ipv4Addr::new(198, 51, 100, 1)));
    }
}

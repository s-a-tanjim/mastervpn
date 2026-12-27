use crate::input::Input;
use mastervpn_pptp::{
    link::{Encryption, Event, Identity, Link, Ppp},
    mppe::{self, Mppe},
    mschapv2,
    ppp::{self, Opt, Packet, encode_options, parse_options},
};
use std::{collections::VecDeque, time::Duration};

pub(crate) const USERNAME: &str = "user";
pub(crate) const PASSWORD: &str = "synthetic";
pub(crate) const CLIENT_CHALLENGE: [u8; 16] = [1; 16];
pub(crate) const SERVER_CHALLENGE: [u8; 16] = [2; 16];

/// Both ends' keys after the MS-CHAPv2 exchange the constants above give.
pub(crate) fn encryption() -> (Mppe, Mppe) {
    let answer = mschapv2::answer(USERNAME, PASSWORD, &SERVER_CHALLENGE, &CLIENT_CHALLENGE);
    let hash_hash = mschapv2::password_hash_hash(&answer.hash);
    let keys = |server| Mppe::new(&hash_hash, &answer.nt_response, server);
    (keys(false), keys(true))
}

pub(crate) fn identity() -> Identity {
    Identity {
        username: USERNAME.into(),
        password: PASSWORD.to_owned().into(),
        magic: 1,
        challenge: CLIENT_CHALLENGE,
    }
}

fn packet(protocol: u16, code: u8, id: u8, data: Vec<u8>) -> Vec<u8> {
    ppp::frame(protocol, &Packet { code, id, data }.encode())
}

/// What an agreeable server answers to a frame: it accepts every setting,
/// but assigns the address. `protocols` are those whose phase it is.
fn answer(frame: &[u8], protocols: &[u16]) -> Option<Vec<u8>> {
    let (protocol, information) = ppp::parse_frame(frame)?;
    let request = Packet::parse(information).filter(|packet| packet.code == 1)?;
    if !protocols.contains(&protocol) {
        return None;
    }
    let unassigned = Opt::new(3, &[0; 4]);
    if protocol == ppp::IPCP && parse_options(&request.data)?.contains(&unassigned) {
        let address = Opt::new(3, &[198, 51, 100, 2]);
        let options = encode_options(&[address]);
        return Some(packet(protocol, 3, request.id, options));
    }
    Some(packet(protocol, 2, request.id, request.data))
}

/// Brings a client whose PPP has just opened to a phase: 0, nothing answered;
/// 1, LCP; 2, signed in; 3, the link is up. `exchange` delivers one frame, if
/// any, and returns the frames the client sent.
pub(crate) fn bring_up(
    phase: u8,
    encryption: Encryption,
    mut exchange: impl FnMut(Option<Vec<u8>>) -> Vec<Vec<u8>>,
) {
    let proof = mschapv2::success_message(
        &mschapv2::answer(USERNAME, PASSWORD, &SERVER_CHALLENGE, &CLIENT_CHALLENGE).expected,
    );
    let sign_in = Opt::new(3, &[0xc2, 0x23, 0x81]);
    let mut network = vec![packet(
        ppp::IPCP,
        1,
        1,
        encode_options(&[Opt::new(3, &[192, 0, 2, 1])]),
    )];
    if encryption == Encryption::Mppe {
        let strongest = Opt::new(18, &mppe::SUPPORTED.to_be_bytes());
        network.push(packet(ppp::CCP, 1, 1, encode_options(&[strongest])));
    }
    let phases = [
        (
            &[ppp::LCP][..],
            vec![packet(ppp::LCP, 1, 1, encode_options(&[sign_in]))],
        ),
        (
            &[],
            vec![
                packet(ppp::CHAP, 1, 1, [&[16][..], &SERVER_CHALLENGE].concat()),
                packet(ppp::CHAP, 3, 1, proof),
            ],
        ),
        (&[ppp::CCP, ppp::IPCP], network),
    ];
    let mut sent = exchange(None);
    for (protocols, frames) in phases.into_iter().take(phase.into()) {
        let mut queue = VecDeque::from(frames);
        // Requests of a later phase wait for it.
        sent.retain(|frame| match answer(frame, protocols) {
            Some(reply) => {
                queue.push_back(reply);
                false
            }
            None => true,
        });
        while let Some(frame) = queue.pop_front() {
            for frame in exchange(Some(frame)) {
                match answer(&frame, protocols) {
                    Some(reply) => queue.push_back(reply),
                    None => sent.push(frame),
                }
            }
        }
    }
}

pub(crate) fn check_link(link: Option<&Link>) {
    if let Some(link) = link {
        assert!(!link.address.is_unspecified());
        assert!((500..=1500).contains(&link.mtu));
    }
}

fn frames(link: &mut Ppp) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| link.poll())
        .filter_map(|event| match event {
            Event::Frame(frame) => {
                assert!(ppp::parse_frame(&frame).is_some());
                Some(frame)
            }
            Event::Ip(_) => None,
        })
        .collect()
}

/// Input: whether PPP itself encrypts and a phase, then frames of a hostile
/// server (and the clock) from there.
pub fn ppp_link(data: &[u8]) -> bool {
    let mut input = Input::new(data);
    let encryption = match input.u8() % 2 {
        0 => Encryption::Transport,
        _ => Encryption::Mppe,
    };
    let phase = input.u8() % 4;
    let mut link = Ppp::client(identity(), encryption).unwrap();
    let mut now = Duration::ZERO;
    link.open(now);
    bring_up(phase, encryption, |frame| {
        if let Some(frame) = frame {
            link.receive(&frame, now).unwrap();
        }
        frames(&mut link)
    });
    assert_eq!(link.link().is_some(), phase == 3);
    assert_eq!(
        link.binding_key().is_some(),
        encryption == Encryption::Transport && phase >= 2
    );
    let mut keys = self::encryption().1;
    while !input.is_empty() {
        let step = input.u8();
        let length = usize::from(input.u16()) % 2048;
        let result = match step % 4 {
            0 => link.receive(input.take(length), now),
            1 => {
                let encrypted = keys.encrypt(ppp::IPV4, input.take(length));
                link.receive(&ppp::frame(ppp::MPPE, &encrypted), now)
            }
            2 => {
                now += Duration::from_millis(100 * length as u64);
                link.tick(now)
            }
            _ => {
                link.send_ip(input.take(length));
                Ok(())
            }
        };
        frames(&mut link);
        check_link(link.link());
        if result.is_err() {
            link.close();
            frames(&mut link);
            assert!(link.link().is_none());
            return false;
        }
    }
    true
}

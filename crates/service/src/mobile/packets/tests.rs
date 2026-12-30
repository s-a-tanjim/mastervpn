use super::*;
use crate::mobile::tests::packet as raw;

const APP: &str = "10.8.0.2";
const APP_V6: &str = "fd00::2";

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// The ones' complement sum of RFC 1071, as its section 4.1 writes it: not the
/// code under test.
fn plain_sum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u64;
    for part in parts {
        for word in part.chunks(2) {
            sum += u64::from(word[0]) << 8 | u64::from(*word.get(1).unwrap_or(&0));
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Whether every checksum of an unfragmented packet without options is right.
fn valid(packet: &[u8]) -> bool {
    let (header, addresses, protocol) = if packet[0] >> 4 == 4 {
        (20, &packet[12..20], packet[9])
    } else {
        (40, &packet[8..40], packet[6])
    };
    let body = &packet[header..];
    let length = (body.len() as u32).to_be_bytes();
    let covered = if protocol == ICMP {
        plain_sum(&[body])
    } else {
        plain_sum(&[addresses, &length, &[0, protocol], body])
    };
    covered == 0xffff && (header == 40 || plain_sum(&[&packet[..20]]) == 0xffff)
}

/// `body` under a right header of `protocol`, with its checksum made right.
fn whole(source: &str, destination: &str, protocol: u8, body: &[u8]) -> Vec<u8> {
    let mut packet = with_header(ip(source), ip(destination), protocol, body.to_vec()).unwrap();
    let layout = Layout::read(&packet, false).unwrap();
    let (at, sum) = if matches!(protocol, ICMP | ICMPV6) {
        (layout.payload.0 + 2, layout.icmp_sum(&packet).unwrap())
    } else {
        let sum = layout.pseudo_header(body.len()) + sum(body);
        (layout.checksum().unwrap(), sum)
    };
    put(&mut packet, at, (!fold(sum)).to_be_bytes()).unwrap();
    assert!(valid(&packet));
    packet
}

fn tcp(flags: u8, data: &[u8]) -> Vec<u8> {
    let mut segment = vec![0xc0, 0x01, 0, 53];
    segment.extend(1000u32.to_be_bytes());
    segment.extend(2000u32.to_be_bytes());
    segment.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    segment.extend(data);
    segment
}

/// Replaces `from` by `to`, and refuses `bad`.
fn swap(packet: &mut [u8], end: End, from: &str, to: &str) -> bool {
    let (from, to) = (ip(from), ip(to));
    readdress(packet, end, |address| {
        if address == from {
            Readdressed::Instead(to)
        } else {
            Readdressed::Same
        }
    })
}

#[test]
fn checksums_stay_right_for_every_protocol_and_both_ends() {
    let echo = [8, 0, 0, 0, 1, 2, 3, 4, 5];
    let echo_v6 = [128, 0, 0, 0, 1, 2, 3, 4, 5];
    let datagram = [0xc0, 0, 0, 53, 0, 11, 0, 0, 1, 2, 3];
    for (source, real, told, bodies) in [
        (
            APP,
            "203.0.113.5",
            "198.18.0.2",
            [
                (ICMP, &echo[..]),
                (UDP, &datagram),
                (TCP, &tcp(ACK, b"odd")),
            ],
        ),
        (
            APP_V6,
            "2001:db8::5",
            "fdb3:5c1e:9a47:1::2",
            [
                (ICMPV6, &echo_v6[..]),
                (UDP, &datagram),
                (TCP, &tcp(ACK, b"odd")),
            ],
        ),
    ] {
        for (protocol, body) in bodies {
            let mut out = whole(source, told, protocol, body);
            assert!(swap(&mut out, End::Destination, told, real));
            assert_eq!(out, whole(source, real, protocol, body));
            let mut back = whole(real, source, protocol, body);
            assert!(swap(&mut back, End::Source, real, told));
            assert_eq!(back, whole(told, source, protocol, body));
        }
    }
}

#[test]
fn a_wrong_checksum_is_not_made_right() {
    let mut packet = whole(APP, "198.18.0.2", TCP, &tcp(ACK, b"data"));
    packet[36] ^= 0x55;
    assert!(swap(
        &mut packet,
        End::Destination,
        "198.18.0.2",
        "203.0.113.5"
    ));
    assert!(!valid(&packet));
}

#[test]
fn every_value_of_a_udp_checksum_stays_right_and_never_becomes_none() {
    // The identifier walks the checksum through all it can be, also to zero.
    let mut ones = false;
    for id in 0..=u16::MAX {
        let [high, low] = id.to_be_bytes();
        let body = [0xc0, 0, 0, 53, 0, 10, 0, 0, high, low];
        let mut packet = with_header(ip(APP), ip("198.18.0.2"), UDP, body.to_vec()).unwrap();
        let layout = Layout::read(&packet, false).unwrap();
        let value = !fold(layout.pseudo_header(10) + sum(&body));
        let value = if value == 0 { 0xffff } else { value };
        put(&mut packet, 26, value.to_be_bytes()).unwrap();
        assert!(swap(
            &mut packet,
            End::Destination,
            "198.18.0.2",
            "203.0.113.5"
        ));
        assert!(valid(&packet), "{id}");
        assert_ne!(packet[26..28], [0, 0], "{id}");
        ones |= packet[26..28] == [0xff, 0xff];
    }
    assert!(ones);
}

#[test]
fn udp_without_a_checksum_stays_without() {
    let body = [0xc0, 0, 0, 53, 0, 10, 0, 0, 1, 2];
    let mut packet = with_header(ip(APP), ip("198.18.0.2"), UDP, body.to_vec()).unwrap();
    assert!(swap(
        &mut packet,
        End::Destination,
        "198.18.0.2",
        "203.0.113.5"
    ));
    let wanted = with_header(ip(APP), ip("203.0.113.5"), UDP, body.to_vec()).unwrap();
    assert_eq!(packet, wanted);
}

#[test]
fn of_a_fragment_that_is_not_the_first_only_the_header_changes() {
    // What looks like a checksum is data there.
    let data = [7; 32];
    let mut later = with_header(ip(APP), ip("198.18.0.2"), TCP, data.to_vec()).unwrap();
    put(&mut later, 6, [0x20, 0x10]).unwrap();
    put(&mut later, 10, [0; 2]).unwrap();
    let checksum = !plain_sum(&[&later[..20]]);
    put(&mut later, 10, checksum.to_be_bytes()).unwrap();
    assert!(swap(
        &mut later,
        End::Destination,
        "198.18.0.2",
        "203.0.113.5"
    ));
    assert_eq!(later[20..], data);
    assert_eq!(plain_sum(&[&later[..20]]), 0xffff);

    // The first one's covers the whole, so it changes by the addresses alone.
    let mut first = whole(APP, "198.18.0.2", TCP, &tcp(ACK, b"start"));
    put(&mut first, 6, [0x20, 0]).unwrap();
    let mut unmarked = whole(APP, "203.0.113.5", TCP, &tcp(ACK, b"start"));
    assert!(swap(
        &mut first,
        End::Destination,
        "198.18.0.2",
        "203.0.113.5"
    ));
    assert_eq!(first[20..], unmarked[20..]);

    // IPv6 says it in a header of its own.
    let fragment = |offset: u16, rest: &[u8]| {
        let mut body = vec![TCP, 0];
        body.extend(offset.to_be_bytes());
        body.extend([0, 0, 0, 1]);
        body.extend(rest);
        with_header(ip(APP_V6), ip("fdb3:5c1e:9a47:1::2"), 44, body).unwrap()
    };
    let (told, real) = ("fdb3:5c1e:9a47:1::2", "2001:db8::5");
    let mut later = fragment(8 | 1, &data);
    assert!(swap(&mut later, End::Destination, told, real));
    assert_eq!(later[48..], data);
    let segment = whole(APP_V6, told, TCP, &tcp(ACK, b"start"));
    let mut first = fragment(1, &segment[40..]);
    assert!(swap(&mut first, End::Destination, told, real));
    unmarked = whole(APP_V6, real, TCP, &tcp(ACK, b"start"));
    assert_eq!(first[48..], unmarked[40..]);
}

#[test]
fn the_packet_quoted_in_an_error_is_changed_too() {
    for (router, app, real, told, protocol, kind) in [
        ("10.8.0.1", APP, "203.0.113.5", "198.18.0.2", ICMP, 3),
        (
            "fd00::1",
            APP_V6,
            "2001:db8::5",
            "fdb3:5c1e:9a47:1::2",
            ICMPV6,
            2,
        ),
    ] {
        // Whole, as IPv6 has them, and cut after eight bytes, as IPv4 may.
        for cut in [0, 12] {
            let error = |source: &str, quoted: &str| {
                let quoted = whole(app, quoted, TCP, &tcp(ACK, b""));
                let mut body = vec![kind, 4, 0, 0, 0, 0, 5, 0];
                body.extend(&quoted[..quoted.len() - cut]);
                whole(source, app, protocol, &body)
            };
            let mut from_router = error(router, real);
            assert!(swap(&mut from_router, End::Source, real, told));
            assert_eq!(from_router, error(router, told));
            let mut from_host = error(real, real);
            assert!(swap(&mut from_host, End::Source, real, told));
            assert_eq!(from_host, error(told, told));

            // One about a host that is kept from the apps goes nowhere.
            let mut kept = error(router, real);
            assert!(!readdress(&mut kept, End::Source, |address| {
                if address == ip(real) {
                    Readdressed::Withheld
                } else {
                    Readdressed::Same
                }
            }));
            // Nor does a damaged one, which a new checksum would hide.
            let mut damaged = error(router, real);
            *damaged.last_mut().unwrap() ^= 1;
            assert!(!swap(&mut damaged, End::Source, real, told));
        }
    }
}

#[test]
fn a_source_route_is_not_followed() {
    let mut body = vec![TCP, 2, 0, 1, 0, 0, 0, 0];
    body.extend([0; 16]);
    body.extend(tcp(ACK, b""));
    let told = "fdb3:5c1e:9a47:1::2";
    let mut packet = with_header(ip(APP_V6), ip(told), 43, body).unwrap();
    assert!(!swap(&mut packet, End::Destination, told, "2001:db8::5"));
}

/// The packet with these IPv4 options, and a right header checksum.
fn with_options(packet: &[u8], options: &[u8]) -> Vec<u8> {
    let mut packet = [&packet[..20], options, &packet[20..]].concat();
    packet[0] += (options.len() / 4) as u8;
    let length = packet.len() as u16;
    put(&mut packet, 2, length.to_be_bytes()).unwrap();
    put(&mut packet, 10, [0; 2]).unwrap();
    let checksum = !plain_sum(&[&packet[..20 + options.len()]]);
    put(&mut packet, 10, checksum.to_be_bytes()).unwrap();
    packet
}

#[test]
fn an_ipv4_source_route_or_malformed_option_is_dropped() {
    let (told, real) = ("198.18.0.2", "203.0.113.5");
    let goes_on = |options: &[u8], from: &str| {
        let packet = whole(APP, told, TCP, &tcp(ACK, b"data"));
        let mut packet = with_options(&packet, options);
        let sent = swap(&mut packet, End::Destination, from, real);
        assert!(parse_udp(&packet).is_none());
        sent
    };
    // No operation, the end, router alert and a timestamp.
    for options in [
        &[1, 1, 1, 0][..],
        &[0, 131, 0, 0],
        &[148, 4, 0, 0],
        &[1, 1, 1, 1, 68, 4, 5, 0],
    ] {
        assert!(goes_on(options, told), "{options:?}");
    }
    let (loose, strict) = ([131, 7, 4, 192, 0, 2, 1, 0], [137, 7, 4, 192, 0, 2, 1, 0]);
    let after_others = [148, 4, 0, 0, 1, 131, 3, 4];
    for options in [
        &loose[..],
        &strict,
        &after_others,
        // Without a length, with one too small and with one too large.
        &[1, 1, 1, 7],
        &[7, 0, 0, 0],
        &[7, 1, 0, 0],
        &[7, 5, 4, 0],
    ] {
        assert!(!goes_on(options, told), "{options:?}");
        // Also where no address of the packet changes.
        assert!(!goes_on(options, "192.0.2.77"), "{options:?}");
    }

    // Nor does an error go on that quotes such a packet.
    let quoted = whole(APP, real, TCP, &tcp(ACK, b""));
    for (options, sent) in [(&[1, 1, 1, 0][..], true), (&loose, false), (&[7; 4], false)] {
        let mut body = vec![3, 4, 0, 0, 0, 0, 5, 0];
        body.extend(with_options(&quoted, options));
        let mut error = whole("10.8.0.1", APP, ICMP, &body);
        assert_eq!(swap(&mut error, End::Source, real, told), sent);
    }
}

#[test]
fn an_address_of_the_other_family_is_refused() {
    let mut packet = whole(APP, "198.18.0.2", TCP, &tcp(ACK, b""));
    assert!(!swap(
        &mut packet,
        End::Destination,
        "198.18.0.2",
        "2001:db8::5"
    ));
}

#[test]
fn datagrams_are_read_as_they_were_written() {
    for (source, destination) in [
        ("10.8.0.2:50000", "198.18.0.1:53"),
        ("[fd00::2]:50000", "[fdb3:5c1e:9a47:1::1]:53"),
    ] {
        let (source, destination) = (source.parse().unwrap(), destination.parse().unwrap());
        for payload in [&b""[..], b"odd", b"even"] {
            let packet = udp(source, destination, payload).unwrap();
            assert!(valid(&packet));
            let read = parse_udp(&packet).unwrap();
            let wanted = Datagram {
                source,
                destination,
                payload,
            };
            assert_eq!(read, wanted);
            for at in 0..packet.len() {
                let mut damaged = packet.clone();
                damaged[at] ^= 0x04;
                // IPv6 has no checksum over its own header.
                if source.is_ipv4() || at >= 40 {
                    assert_ne!(parse_udp(&damaged), Some(wanted), "{at}");
                }
            }
        }
    }
    let v6 = "[fd00::2]:1".parse().unwrap();
    assert!(udp("10.8.0.2:1".parse().unwrap(), v6, b"").is_none());
    assert!(udp(v6, v6, &[0; 65_535]).is_none());
    // IPv6 may not leave the checksum out.
    let body = [0xc0, 0, 0, 53, 0, 9, 0, 0, 1];
    let bare = |source, destination| with_header(source, destination, UDP, body.to_vec()).unwrap();
    assert!(parse_udp(&bare(ip(APP), ip("198.18.0.1"))).is_some());
    assert!(parse_udp(&bare(ip(APP_V6), ip("fd00::1"))).is_none());
    // Neither may a fragment pass for a whole datagram.
    let mut fragment = udp(
        "10.8.0.2:1".parse().unwrap(),
        "10.8.0.1:53".parse().unwrap(),
        b"a",
    )
    .unwrap();
    fragment[6] = 0x20;
    assert!(parse_udp(&fragment).is_none());
}

#[test]
fn a_connection_is_reset_as_a_closed_port_does() {
    for (app, resolver) in [(APP, "198.18.0.1"), (APP_V6, "fdb3:5c1e:9a47:1::1")] {
        let answer = |flags, data| reset(&whole(app, resolver, TCP, &tcp(flags, data)));
        let header = if ip(app).is_ipv4() { 20 } else { 40 };
        let read = |packet: Vec<u8>| {
            assert!(valid(&packet));
            assert_eq!(addresses(&packet), Some((ip(resolver), ip(app))));
            let segment = &packet[header..];
            assert_eq!(segment[..4], [0, 53, 0xc0, 0x01]);
            let number = |at| u32::from_be_bytes(array(segment, at).unwrap());
            (number(4), number(8), segment[13])
        };
        // A SYN takes one number, and so does a FIN.
        assert_eq!(read(answer(SYN, b"").unwrap()), (0, 1001, RST | ACK));
        assert_eq!(read(answer(FIN, b"abc").unwrap()), (0, 1004, RST | ACK));
        assert_eq!(read(answer(ACK, b"abc").unwrap()), (2000, 0, RST));
        assert_eq!(answer(RST, b""), None);
        assert_eq!(answer(RST | ACK, b""), None);
    }
}

#[test]
fn hostile_bytes_are_refused_without_a_panic() {
    let quoted = whole(APP, "203.0.113.5", TCP, &tcp(ACK, b"data"));
    let mut error = vec![3, 4, 0, 0, 0, 0, 5, 0];
    error.extend(&quoted);
    let quoted = whole(APP_V6, "2001:db8::5", UDP, &[0, 1, 0, 53, 0, 8, 0, 0]);
    let mut error_v6 = vec![1, 0, 0, 0, 0, 0, 0, 0];
    error_v6.extend(&quoted);
    let options = [&[TCP, 0, 1, 4, 0, 0, 0, 0][..], &tcp(SYN, b"")].concat();
    let good = [
        whole(APP, "198.18.0.2", TCP, &tcp(SYN, b"")),
        whole("10.8.0.1", APP, ICMP, &error),
        whole("fd00::1", APP_V6, ICMPV6, &error_v6),
        with_header(ip(APP_V6), ip("2001:db8::5"), 60, options).unwrap(),
        raw(APP, "203.0.113.5", b"other"),
    ];
    let try_all = |packet: &[u8]| {
        let _ = (addresses(packet), parse_udp(packet), reset(packet));
        for end in [End::Source, End::Destination] {
            for new in ["203.0.113.9", "2001:db8::9"] {
                let _ = readdress(&mut packet.to_vec(), end, |_| Readdressed::Instead(ip(new)));
            }
        }
    };
    for packet in &good {
        for end in 0..packet.len() {
            try_all(&packet[..end]);
            assert_eq!(addresses(&packet[..end]), None);
        }
        for at in 0..packet.len() {
            for value in 0..=u8::MAX {
                let mut damaged = packet.clone();
                damaged[at] = value;
                try_all(&damaged);
            }
        }
    }
    // More extension headers than anybody has reason for.
    let chain = [60, 0, 1, 4, 0, 0, 0, 0].repeat(200);
    assert_eq!(
        addresses(&with_header(ip(APP_V6), ip("2001:db8::5"), 60, chain).unwrap()),
        None
    );
}

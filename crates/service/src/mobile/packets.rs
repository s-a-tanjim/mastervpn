//! The IP packets that a phone's controller reads, makes and changes itself,
//! for the names of a session ([`names`](super::names)).
//!
//! They come from the device's apps and from the VPN, so nothing in them is
//! trusted: what is cut short or malformed is `None` or refused.
use mastervpn_core::domain::message::Readdressed;
use std::net::{IpAddr, SocketAddr};

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;
/// IPv4 options (RFC 791, section 3.1).
const OPTIONS_END: u8 = 0;
const OPTION_PADDING: u8 = 1;
const LOOSE_SOURCE_ROUTE: u8 = 131;
const STRICT_SOURCE_ROUTE: u8 = 137;
/// IPv6 extension headers followed to the one that holds the ports.
const MAX_EXTENSIONS: usize = 8;
/// An ICMP error quotes the packet it is about after its own header.
const ICMP_HEADER: usize = 8;
const UDP_HEADER: usize = 8;
const TCP_HEADER: usize = 20;
const HOPS: u8 = 64;
/// TCP flags.
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// Which end of a packet an address is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum End {
    Source,
    Destination,
}

impl End {
    fn other(self) -> Self {
        match self {
            Self::Source => Self::Destination,
            Self::Destination => Self::Source,
        }
    }
}

/// What the headers of a packet say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout {
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    /// Where the protocol's own header begins, and where the packet ends.
    payload: (usize, usize),
    /// A part of a larger packet, and whether it is its beginning, which has
    /// the protocol's header.
    fragment: bool,
    begins: bool,
    /// An IPv4 source route or an IPv6 routing header, whose final destination
    /// is not the packet's.
    routed: bool,
}

/// Whether these IPv4 options hold a loose or strict source route; `None` for
/// options that are malformed.
fn is_source_routed(mut options: &[u8]) -> Option<bool> {
    let mut routed = false;
    while let [kind, rest @ ..] = options {
        options = match *kind {
            OPTIONS_END => break,
            OPTION_PADDING => rest,
            kind => {
                routed |= matches!(kind, LOOSE_SOURCE_ROUTE | STRICT_SOURCE_ROUTE);
                // It counts the kind and itself.
                let length = usize::from(*rest.first()?);
                options.get(length..).filter(|_| length >= 2)?
            }
        };
    }
    Some(routed)
}

impl Layout {
    /// `quoted` packets may be cut short, as those in ICMP errors are.
    fn read(packet: &[u8], quoted: bool) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => Self::read_v4(packet, quoted),
            6 => Self::read_v6(packet, quoted),
            _ => None,
        }
    }

    fn read_v4(packet: &[u8], quoted: bool) -> Option<Self> {
        let header = usize::from(packet.first()? & 0x0f) * 4;
        let length = usize::from(u16_at(packet, 2)?);
        if header < 20 || header > packet.len() || length < header {
            return None;
        }
        if length > packet.len() && !quoted {
            return None;
        }
        let fragment = u16_at(packet, 6)?;
        let begins = fragment & 0x1fff == 0;
        Some(Self {
            source: IpAddr::from(array::<4>(packet, 12)?),
            destination: IpAddr::from(array::<4>(packet, 16)?),
            protocol: *packet.get(9)?,
            payload: (header, length.min(packet.len())),
            fragment: !begins || fragment & 0x2000 != 0,
            begins,
            routed: is_source_routed(packet.get(20..header)?)?,
        })
    }

    fn read_v6(packet: &[u8], quoted: bool) -> Option<Self> {
        let length = 40 + usize::from(u16_at(packet, 4)?);
        if packet.len() < 40 || (length > packet.len() && !quoted) {
            return None;
        }
        let end = length.min(packet.len());
        let mut layout = Self {
            source: IpAddr::from(array::<16>(packet, 8)?),
            destination: IpAddr::from(array::<16>(packet, 24)?),
            protocol: *packet.get(6)?,
            payload: (40, end),
            fragment: false,
            begins: true,
            routed: false,
        };
        for _ in 0..MAX_EXTENSIONS {
            let start = layout.payload.0;
            let length = match layout.protocol {
                // Hop-by-hop options, routing and destination options.
                0 | 43 | 60 => (usize::from(*packet.get(start + 1)?) + 1) * 8,
                44 => 8,
                _ => return Some(layout),
            };
            layout.routed |= layout.protocol == 43;
            if layout.protocol == 44 {
                let fragment = u16_at(packet, start + 2)?;
                layout.fragment = fragment & 0xfff9 != 0;
                layout.begins = fragment & 0xfff8 == 0;
            }
            layout.protocol = *packet.get(start)?;
            layout.payload.0 = start + length;
            if layout.payload.0 > end {
                return None;
            }
            if !layout.begins {
                // The rest belongs to a header in the first fragment.
                return Some(layout);
            }
        }
        None
    }

    fn address(&self, end: End) -> IpAddr {
        match end {
            End::Source => self.source,
            End::Destination => self.destination,
        }
    }

    fn body<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        packet.get(self.payload.0..self.payload.1)
    }

    /// Where the packet has a checksum over its addresses, if it has one.
    fn checksum(&self) -> Option<usize> {
        let offset = match self.protocol {
            TCP => 16,
            UDP => 6,
            ICMPV6 if self.source.is_ipv6() => 2,
            _ => return None,
        };
        self.begins.then_some(self.payload.0 + offset)
    }

    /// The sum of what TCP, UDP and ICMPv6 checksums cover beside the body.
    fn pseudo_header(&self, length: usize) -> u32 {
        sum_of(self.source)
            + sum_of(self.destination)
            + u32::from(self.protocol)
            + (length >> 16) as u32
            + (length & 0xffff) as u32
    }

    /// The packet an ICMP error quotes, and nothing for other packets.
    fn quoted(&self, packet: &[u8]) -> Option<usize> {
        let kind = *self.body(packet)?.first()?;
        let error = match (self.protocol, self.source) {
            (ICMP, IpAddr::V4(_)) => matches!(kind, 3 | 4 | 5 | 11 | 12),
            (ICMPV6, IpAddr::V6(_)) => kind < 128,
            _ => false,
        };
        (error && self.begins).then_some(self.payload.0 + ICMP_HEADER)
    }

    /// The sum an ICMP message's checksum covers.
    fn icmp_sum(&self, packet: &[u8]) -> Option<u32> {
        let body = self.body(packet)?;
        let pseudo = if self.protocol == ICMPV6 {
            self.pseudo_header(body.len())
        } else {
            0
        };
        Some(sum(body) + pseudo)
    }
}

/// The addresses of a packet, if it is one.
pub(super) fn addresses(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let layout = Layout::read(packet, false)?;
    Some((layout.source, layout.destination))
}

/// Puts another address at one end of `packet`, as `instead` says, and at the
/// other end of the packet it quotes if it is an ICMP error: that one went the
/// other way. Every checksum that covers them stays as right, or as wrong, as
/// it was. `false` when the packet may not go on; it is then of no more use.
pub(super) fn readdress(
    packet: &mut [u8],
    end: End,
    instead: impl Fn(IpAddr) -> Readdressed,
) -> bool {
    let Some(layout) = Layout::read(packet, false) else {
        return false;
    };
    // Its final destination would go on unread.
    if layout.routed {
        return false;
    }
    let address = match instead(layout.address(end)) {
        Readdressed::Same => None,
        Readdressed::Instead(address) => Some(address),
        Readdressed::Withheld => return false,
    };
    let quote = match layout.quoted(packet) {
        None => None,
        Some(start) => {
            let quoted = packet
                .get(start..layout.payload.1)
                .and_then(|quoted| Layout::read(quoted, true))
                .filter(|quoted| !quoted.routed);
            let Some(quoted) = quoted else {
                return false;
            };
            match instead(quoted.address(end.other())) {
                Readdressed::Same => None,
                Readdressed::Instead(address) => Some((start, quoted, address)),
                Readdressed::Withheld => return false,
            }
        }
    };
    if address.is_none() && quote.is_none() {
        return true;
    }
    let mut done = || -> Option<()> {
        if let Some((start, quoted, address)) = quote {
            // Its checksum is made anew below, so it must be right now; that
            // cannot be told of a part.
            if layout.fragment || fold(layout.icmp_sum(packet)?) != 0xffff {
                return None;
            }
            let quote = packet.get_mut(start..layout.payload.1)?;
            quoted.put(quote, end.other(), address, true)?;
        }
        if let Some(address) = address {
            layout.put(packet, end, address, false)?;
        }
        if quote.is_some() {
            let checksum = layout.payload.0 + 2;
            put(packet, checksum, [0; 2])?;
            let layout = Layout::read(packet, false)?;
            let value = !fold(layout.icmp_sum(packet)?);
            put(packet, checksum, value.to_be_bytes())?;
        }
        Some(())
    };
    done().is_some()
}

impl Layout {
    /// Writes `address` over the one at `end`. A checksum that is missing from
    /// a `quoted` packet needs no change.
    fn put(&self, packet: &mut [u8], end: End, address: IpAddr, quoted: bool) -> Option<()> {
        let old = sum_of(self.address(end));
        let new = sum_of(address);
        match (address, self.source) {
            (IpAddr::V4(address), IpAddr::V4(_)) => {
                let at = if end == End::Source { 12 } else { 16 };
                put(packet, at, address.octets())?;
                adjust(packet, 10, old, new)?;
            }
            (IpAddr::V6(address), IpAddr::V6(_)) => {
                let at = if end == End::Source { 8 } else { 24 };
                put(packet, at, address.octets())?;
            }
            _ => return None,
        }
        let Some(at) = self.checksum() else {
            return Some(());
        };
        if at + 2 > self.payload.1 {
            return quoted.then_some(());
        }
        // UDP without a checksum stays without.
        if self.protocol == UDP && u16_at(packet, at)? == 0 {
            return Some(());
        }
        adjust(packet, at, old, new)?;
        if self.protocol == UDP && u16_at(packet, at)? == 0 {
            put(packet, at, [0xff; 2])?;
        }
        Some(())
    }
}

/// A whole UDP datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Datagram<'a> {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub payload: &'a [u8],
}

/// `None` for other packets, for fragments and where a checksum is wrong.
pub(super) fn parse_udp(packet: &[u8]) -> Option<Datagram<'_>> {
    let layout = Layout::read(packet, false)?;
    if layout.protocol != UDP || layout.fragment || layout.routed {
        return None;
    }
    if layout.source.is_ipv4() {
        let header = packet.get(..usize::from(packet.first()? & 0x0f) * 4)?;
        if fold(sum(header)) != 0xffff {
            return None;
        }
    }
    let body = layout.body(packet)?;
    let length = usize::from(u16_at(body, 4)?);
    let segment = body.get(..length)?;
    let payload = segment.get(UDP_HEADER..)?;
    let checked = match u16_at(segment, 6)? {
        // Only IPv4 may leave it out.
        0 => layout.source.is_ipv4(),
        _ => fold(layout.pseudo_header(length) + sum(segment)) == 0xffff,
    };
    checked.then_some(Datagram {
        source: SocketAddr::new(layout.source, u16_at(segment, 0)?),
        destination: SocketAddr::new(layout.destination, u16_at(segment, 2)?),
        payload,
    })
}

/// A UDP datagram as a packet; `None` for mixed families or one too long.
pub(super) fn udp(source: SocketAddr, destination: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let length = u16::try_from(UDP_HEADER + payload.len()).ok()?;
    let mut segment = Vec::with_capacity(usize::from(length));
    segment.extend(source.port().to_be_bytes());
    segment.extend(destination.port().to_be_bytes());
    segment.extend(length.to_be_bytes());
    segment.extend([0; 2]);
    segment.extend(payload);
    let mut packet = with_header(source.ip(), destination.ip(), UDP, segment)?;
    let layout = Layout::read(&packet, false)?;
    let at = layout.checksum()?;
    let value = !fold(layout.pseudo_header(usize::from(length)) + sum(layout.body(&packet)?));
    // Zero would say that there is no checksum.
    put(
        &mut packet,
        at,
        if value == 0 { 0xffff } else { value }.to_be_bytes(),
    )?;
    Some(packet)
}

/// What answers a TCP segment to a port where nobody listens (RFC 9293,
/// section 3.10.7.1); `None` for a reset and for what is no whole segment.
pub(super) fn reset(packet: &[u8]) -> Option<Vec<u8>> {
    let layout = Layout::read(packet, false)?;
    if layout.protocol != TCP || layout.fragment {
        return None;
    }
    let body = layout.body(packet)?;
    let (ports, sequence) = (array::<4>(body, 0)?, u32::from_be_bytes(array(body, 4)?));
    let acknowledged = array::<4>(body, 8)?;
    let header = usize::from(*body.get(12)? >> 4) * 4;
    let flags = *body.get(13)?;
    if flags & RST != 0 || header < TCP_HEADER {
        return None;
    }
    let data = body.get(header..)?.len() as u32;
    let (sequence, acknowledged, flags) = if flags & ACK != 0 {
        (acknowledged, [0; 4], RST)
    } else {
        let took = data + u32::from(flags & SYN != 0) + u32::from(flags & FIN != 0);
        ([0; 4], sequence.wrapping_add(took).to_be_bytes(), RST | ACK)
    };
    let [from_high, from_low, to_high, to_low] = ports;
    let mut segment = vec![to_high, to_low, from_high, from_low];
    segment.extend(sequence);
    segment.extend(acknowledged);
    segment.extend([(TCP_HEADER as u8 / 4) << 4, flags]);
    // No window, checksum or urgent data.
    segment.extend([0; 6]);
    let mut answer = with_header(layout.destination, layout.source, TCP, segment)?;
    let layout = Layout::read(&answer, false)?;
    let value = !fold(layout.pseudo_header(TCP_HEADER) + sum(layout.body(&answer)?));
    put(&mut answer, layout.checksum()?, value.to_be_bytes())?;
    Some(answer)
}

fn with_header(
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    segment: Vec<u8>,
) -> Option<Vec<u8>> {
    let mut packet = Vec::with_capacity(40 + segment.len());
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            packet.extend([0x45, 0]);
            packet.extend(u16::try_from(20 + segment.len()).ok()?.to_be_bytes());
            // No identification, since it may not be cut into fragments.
            packet.extend([0, 0, 0x40, 0, HOPS, protocol, 0, 0]);
            packet.extend(source.octets());
            packet.extend(destination.octets());
            let checksum = !fold(sum(&packet));
            put(&mut packet, 10, checksum.to_be_bytes())?;
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            packet.extend([0x60, 0, 0, 0]);
            packet.extend(u16::try_from(segment.len()).ok()?.to_be_bytes());
            packet.extend([protocol, HOPS]);
            packet.extend(source.octets());
            packet.extend(destination.octets());
        }
        _ => return None,
    }
    packet.extend(segment);
    Some(packet)
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    array(bytes, offset).map(u16::from_be_bytes)
}

fn array<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..offset + N)?.try_into().ok()
}

fn put<const N: usize>(bytes: &mut [u8], offset: usize, value: [u8; N]) -> Option<()> {
    bytes.get_mut(offset..offset + N)?.copy_from_slice(&value);
    Some(())
}

/// The sum of 16-bit words that every Internet checksum is made of (RFC 1071).
/// A packet's cannot overflow it.
fn sum(bytes: &[u8]) -> u32 {
    let (words, rest) = bytes.as_chunks::<2>();
    let last = rest.first().map_or(0, |byte| u32::from(*byte) << 8);
    words
        .iter()
        .map(|word| u32::from(u16::from_be_bytes(*word)))
        .sum::<u32>()
        + last
}

fn sum_of(address: IpAddr) -> u32 {
    match address {
        IpAddr::V4(address) => sum(&address.octets()),
        IpAddr::V6(address) => sum(&address.octets()),
    }
}

fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    sum as u16
}

/// Changes the checksum at `offset` for words that added up to `old` and now
/// add up to `new` (RFC 1624, equation 3).
fn adjust(packet: &mut [u8], offset: usize, old: u32, new: u32) -> Option<()> {
    let checksum = u16_at(packet, offset)?;
    let changed = u32::from(!checksum) + u32::from(!fold(old)) + u32::from(fold(new));
    put(packet, offset, (!fold(changed)).to_be_bytes())
}

#[cfg(test)]
mod tests;

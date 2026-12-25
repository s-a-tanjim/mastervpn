//! Addresses that stand for the ones a tunnel name resolved to.
//!
//! A phone's routes are fixed when its VPN is established, so an address
//! learned later cannot get a route of its own. Instead one range is routed
//! from the start. An app is told an address of it, and the packets it sends
//! there go into the tunnel with the real one.
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use mastervpn_core::domain::message::Readdressed;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard},
};

/// Set aside for benchmarks between two routers (RFC 2544), so no host on the
/// Internet or in a home has an address of it. Other Android VPN apps route it
/// for the same purpose. The reserved 240.0.0.0/4 would be as free, but systems
/// may refuse it as a route.
const RANGE_V4: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15);
/// A subnet of the network that is only this app's, beside the placeholder
/// address of [`vpn`](super::vpn).
const RANGE_V6: Ipv6Net =
    Ipv6Net::new_assert(Ipv6Addr::new(0xfdb3, 0x5c1e, 0x9a47, 1, 0, 0, 0, 0), 64);
/// The first address of a range is the resolver's; these follow it.
const FIRST: u32 = 2;

pub(crate) fn range(ipv4: bool) -> IpNet {
    if ipv4 {
        RANGE_V4.into()
    } else {
        RANGE_V6.into()
    }
}

pub(crate) fn ranges() -> [IpNet; 2] {
    [true, false].map(range)
}

/// Also of an IPv4 address in its IPv6 form, which a socket for both families
/// sends to over IPv4.
pub(crate) fn in_range(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => RANGE_V4.contains(&address),
        IpAddr::V6(address) => RANGE_V6.contains(&address),
    }
}

/// The address of a range at `offset`, short of its last one.
fn numbered(ipv4: bool, offset: u32) -> Option<IpAddr> {
    if ipv4 {
        let address = Ipv4Addr::from(u32::from(RANGE_V4.network()).checked_add(offset)?);
        (address < RANGE_V4.broadcast()).then_some(address.into())
    } else {
        let address = u128::from(RANGE_V6.network()) + u128::from(offset);
        Some(Ipv6Addr::from(address).into())
    }
}

/// The resolver's address in the range of a family.
pub(crate) fn resolver(ipv4: bool) -> IpAddr {
    if ipv4 {
        Ipv4Addr::from(u32::from(RANGE_V4.network()) + 1).into()
    } else {
        Ipv6Addr::from(u128::from(RANGE_V6.network()) + 1).into()
    }
}

/// What an address of a tunnel name is to the apps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    /// The one that stands for it; none where the tunnel cannot carry it.
    translated: Option<IpAddr>,
    /// Whether packets pass.
    live: bool,
}

#[derive(Default)]
struct Table {
    entries: HashMap<IpAddr, Entry>,
    /// From a translated address to the real one, for as long as the session
    /// lasts: none is ever given to another.
    real: HashMap<IpAddr, IpAddr>,
    given_v4: u32,
    given_v6: u32,
}

/// The addresses of one session. As many as it may learn
/// ([`Learned`](mastervpn_core::domain::Learned)), which is fewer than a range
/// has.
#[derive(Default)]
pub(crate) struct Translation(RwLock<Table>);

impl Translation {
    fn read(&self) -> RwLockReadGuard<'_, Table> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Table> {
        self.0.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lets packets to `real` pass, at the address that stood for it before if
    /// one did. `false` when there is none to give; the address is then held.
    pub fn assign(&self, real: IpAddr) -> bool {
        let mut table = self.write();
        let known = table.entries.get(&real).and_then(|entry| entry.translated);
        let translated = known.or_else(|| {
            if in_range(real) {
                return None;
            }
            let given = if real.is_ipv4() {
                &mut table.given_v4
            } else {
                &mut table.given_v6
            };
            let translated = numbered(real.is_ipv4(), FIRST.checked_add(*given)?)?;
            *given += 1;
            table.real.insert(translated, real);
            Some(translated)
        });
        let live = translated.is_some();
        table.entries.insert(real, Entry { translated, live });
        live
    }

    /// Keeps `real` from the apps: no packet passes, and no answer names it.
    pub fn hold(&self, real: IpAddr) {
        let mut table = self.write();
        let entry = table.entries.entry(real).or_insert(Entry {
            translated: None,
            live: false,
        });
        entry.live = false;
    }

    /// Whether an address of this family's range was ever given: an app may
    /// still send to it.
    pub fn has_given(&self, ipv4: bool) -> bool {
        let table = self.read();
        (if ipv4 { table.given_v4 } else { table.given_v6 }) > 0
    }

    /// What the apps are told for a real address, in answers and as the source
    /// of packets from the tunnel. Nobody else may name an address of a range.
    /// One that has another in its place is not told in its IPv6 form either.
    pub fn for_apps(&self, real: IpAddr) -> Readdressed {
        if in_range(real) {
            return Readdressed::Withheld;
        }
        let canonical = real.to_canonical();
        match self.read().entries.get(&canonical) {
            Some(_) if canonical != real => Readdressed::Withheld,
            None => Readdressed::Same,
            Some(Entry {
                translated: Some(translated),
                live: true,
            }) => Readdressed::Instead(*translated),
            Some(_) => Readdressed::Withheld,
        }
    }

    /// Where a packet goes that an app sent to `address`.
    pub fn for_tunnel(&self, address: IpAddr) -> Readdressed {
        if !in_range(address) {
            return Readdressed::Same;
        }
        let table = self.read();
        table
            .real
            .get(&address)
            .filter(|real| table.entries.get(real).is_some_and(|entry| entry.live))
            .map_or(Readdressed::Withheld, |real| Readdressed::Instead(*real))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_address_keeps_its_translation_and_none_is_given_twice() {
        let table = Translation::default();
        let (one, two, six) = (ip("203.0.113.5"), ip("203.0.113.6"), ip("2001:db8::5"));
        assert_eq!(table.for_apps(one), Readdressed::Same);
        for real in [one, two, six, one] {
            assert!(table.assign(real));
        }
        let told = |real| match table.for_apps(real) {
            Readdressed::Instead(address) => address,
            other => panic!("{other:?}"),
        };
        let expected = ["198.18.0.2", "198.18.0.3", "fdb3:5c1e:9a47:1::2"].map(ip);
        assert_eq!([one, two, six].map(told), expected);
        for real in [one, two, six] {
            assert_eq!(table.for_tunnel(told(real)), Readdressed::Instead(real));
        }

        // Retired, it is told to nobody and nothing passes, and it comes back
        // as it was.
        table.hold(one);
        assert_eq!(table.for_apps(one), Readdressed::Withheld);
        assert_eq!(table.for_tunnel(expected[0]), Readdressed::Withheld);
        assert!(table.assign(ip("203.0.113.7")));
        assert_eq!(told(ip("203.0.113.7")), ip("198.18.0.4"));
        assert!(table.assign(one));
        assert_eq!(told(one), expected[0]);
    }

    #[test]
    fn nothing_else_in_a_range_leads_anywhere_and_nobody_may_name_it() {
        let table = Translation::default();
        table.hold(ip("2001:db8::9"));
        assert_eq!(table.for_apps(ip("2001:db8::9")), Readdressed::Withheld);
        for address in [
            "198.18.0.1",
            "198.18.0.2",
            "198.19.255.255",
            "fdb3:5c1e:9a47:1::2",
        ] {
            assert_eq!(table.for_tunnel(ip(address)), Readdressed::Withheld);
            assert_eq!(table.for_apps(ip(address)), Readdressed::Withheld);
            assert!(!table.assign(ip(address)));
        }
        assert_eq!(table.for_tunnel(ip("203.0.113.1")), Readdressed::Same);
        assert_eq!(resolver(true), ip("198.18.0.1"));
        assert_eq!(resolver(false), ip("fdb3:5c1e:9a47:1::1"));
    }

    #[test]
    fn the_ipv6_form_of_an_ipv4_address_leads_around_no_translation() {
        let table = Translation::default();
        assert!(table.assign(ip("203.0.113.5")));
        for (address, told) in [
            ("::ffff:203.0.113.5", Readdressed::Withheld),
            ("::ffff:198.18.0.2", Readdressed::Withheld),
            ("::ffff:203.0.113.6", Readdressed::Same),
        ] {
            assert_eq!(table.for_apps(ip(address)), told, "{address}");
        }
        assert_eq!(
            table.for_tunnel(ip("::ffff:198.18.0.2")),
            Readdressed::Withheld
        );
    }

    #[test]
    fn a_range_that_is_used_up_holds_what_comes_after() {
        let table = Translation::default();
        let last = u32::from(RANGE_V4.broadcast()) - u32::from(RANGE_V4.network());
        table.write().given_v4 = last - FIRST - 1;
        assert!(table.assign(ip("203.0.113.5")));
        assert_eq!(
            table.for_apps(ip("203.0.113.5")),
            Readdressed::Instead(ip("198.19.255.254"))
        );
        assert!(!table.assign(ip("203.0.113.6")));
        assert_eq!(table.for_apps(ip("203.0.113.6")), Readdressed::Withheld);
    }
}

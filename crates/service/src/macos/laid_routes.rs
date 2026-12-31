//! The host routes this service laid around the tunnel, recorded beside the
//! journal so that a restarted service or "restore networking" removes them,
//! and only them: a route counts as ours while it still leads where it was
//! laid, and only in the boot that laid it, as the kernel keeps none.
use super::{
    net::{DefaultRoute, field, parse_default},
    store::{remove_file, write_private},
};
use crate::names::host_routes::{Listed, listed};
use std::{collections::BTreeMap, ffi::CStr, fmt::Write as _, io, net::IpAddr, path::Path};

/// Written for a route without a gateway.
const NO_GATEWAY: &str = "-";

/// Each host with the ways its route may lead: more than one only while it is
/// moved from one to the other.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct LaidRoutes(BTreeMap<IpAddr, Vec<DefaultRoute>>);

impl LaidRoutes {
    /// What `file` in `directory` holds of this boot.
    pub(super) fn read(directory: &Path, file: &str) -> io::Result<Self> {
        match std::fs::read_to_string(directory.join(file)) {
            Ok(text) => Ok(Self::parse(&text, &boot_session()?)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    /// Replaces the record, or removes it when there is nothing to record.
    pub(super) fn write(&self, directory: &Path, file: &str) -> io::Result<()> {
        let path = directory.join(file);
        if self.0.is_empty() {
            remove_file(&path)
        } else {
            write_private(&path, &self.text(&boot_session()?))
        }
    }

    /// The boot, then one line for each way: host, gateway, interface.
    fn text(&self, boot: &str) -> String {
        let mut text = format!("{boot}\n");
        for (host, ways) in &self.0 {
            for way in ways {
                let gateway = way
                    .gateway
                    .map_or_else(|| NO_GATEWAY.to_owned(), |gateway| gateway.to_string());
                let _ = writeln!(text, "{host} {gateway} {}", way.interface);
            }
        }
        text
    }

    /// Nothing for a record of another boot.
    fn parse(text: &str, boot: &str) -> Self {
        let mut routes = Self::default();
        let mut lines = text.lines();
        if lines.next() != Some(boot) {
            return routes;
        }
        for line in lines {
            let [host, gateway, interface] = line.split(' ').collect::<Vec<_>>()[..] else {
                continue;
            };
            let gateway = match gateway {
                NO_GATEWAY => None,
                address => match address.parse() {
                    Ok(address) => Some(address),
                    Err(_) => continue,
                },
            };
            if let Ok(host) = host.parse() {
                routes.add(
                    host,
                    DefaultRoute {
                        gateway,
                        interface: interface.to_owned(),
                    },
                );
            }
        }
        routes
    }

    /// None for a host whose route is not ours.
    pub(super) fn ways(&self, host: IpAddr) -> Vec<DefaultRoute> {
        self.0.get(&host).cloned().unwrap_or_default()
    }

    /// Before the route to `host` is laid or moved.
    pub(super) fn add(&mut self, host: IpAddr, via: DefaultRoute) {
        let ways = self.0.entry(host).or_default();
        if !ways.contains(&via) {
            ways.push(via);
        }
    }

    /// Once the route to `host` leads by `via` and no other way.
    pub(super) fn settle(&mut self, host: IpAddr, via: DefaultRoute) {
        self.0.insert(host, vec![via]);
    }

    /// Whether it was there.
    pub(super) fn forget(&mut self, host: IpAddr) -> bool {
        self.0.remove(&host).is_some()
    }

    /// Every host with the ways its route may lead.
    pub(super) fn iter(&self) -> impl Iterator<Item = (IpAddr, &[DefaultRoute])> {
        self.0.iter().map(|(host, ways)| (*host, ways.as_slice()))
    }
}

/// Whether the host route in `route -n get` output is one that was laid to lead
/// one of these `ways`. A router's redirect changes the gateway of a route and
/// marks it.
pub(super) fn still_laid(listing: &str, ways: &[DefaultRoute]) -> bool {
    if listed(listing) == Listed::None {
        return false;
    }
    let Some(current) = parse_default(listing) else {
        return false;
    };
    let redirected = field(listing, "flags").is_some_and(|flags| {
        flags
            .trim_matches(['<', '>'])
            .split(',')
            .any(|flag| flag == "MODIFIED")
    });
    ways.iter().any(|way| {
        way.interface == current.interface
            // Without one, `route` names the link in its place.
            && (way.gateway.is_none() || way.gateway == current.gateway || redirected)
    })
}

/// The kernel's identifier of this boot, unlike the boot time not changed by
/// setting the clock.
fn boot_session() -> io::Result<String> {
    // A UUID as text, and its end.
    let mut text = [0u8; 37];
    let mut size = text.len();
    // SAFETY: a NUL-terminated name and a live buffer of the stated size.
    let read = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            text.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if read != 0 {
        return Err(io::Error::last_os_error());
    }
    CStr::from_bytes_until_nul(&text)
        .ok()
        .and_then(|text| text.to_str().ok())
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("the kernel named no boot session"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn via(gateway: Option<&str>, interface: &str) -> DefaultRoute {
        DefaultRoute {
            gateway: gateway.map(ip),
            interface: interface.into(),
        }
    }

    #[test]
    fn a_record_counts_in_its_own_boot_only() {
        let mut routes = LaidRoutes::default();
        routes.add(ip("203.0.113.7"), via(Some("192.0.2.1"), "en0"));
        routes.add(ip("203.0.113.7"), via(Some("198.51.100.1"), "en1"));
        routes.add(ip("203.0.113.7"), via(Some("198.51.100.1"), "en1"));
        routes.add(ip("2001:db8::7"), via(None, "ppp0"));
        let text = routes.text("one");
        assert_eq!(
            text,
            "one\n203.0.113.7 192.0.2.1 en0\n203.0.113.7 198.51.100.1 en1\n2001:db8::7 - ppp0\n"
        );
        assert_eq!(LaidRoutes::parse(&text, "one"), routes);
        assert_eq!(LaidRoutes::parse(&text, "two"), LaidRoutes::default());
        // Without a boot, or not a record at all.
        for foreign in ["", "203.0.113.7\n", "one two\n"] {
            assert_eq!(LaidRoutes::parse(foreign, "one"), LaidRoutes::default());
        }
        let damaged = "one\n203.0.113.7\nx - en0\n203.0.113.8 y en0\n203.0.113.9 - en0\n";
        let read = LaidRoutes::parse(damaged, "one");
        assert_eq!(read.iter().count(), 1);
        assert_eq!(read.ways(ip("203.0.113.9")), [via(None, "en0")]);
    }

    #[test]
    fn a_moved_route_leads_one_way_again() {
        let host = ip("203.0.113.7");
        let mut routes = LaidRoutes::default();
        routes.add(host, via(Some("192.0.2.1"), "en0"));
        routes.settle(host, via(Some("198.51.100.1"), "en1"));
        let ways = [via(Some("198.51.100.1"), "en1")];
        assert_eq!(routes.iter().collect::<Vec<_>>(), [(host, &ways[..])]);
        assert_eq!(routes.ways(host), ways);
        assert!(routes.forget(host) && !routes.forget(host));
        assert!(routes.ways(host).is_empty());
    }

    #[test]
    fn only_a_route_that_leads_where_it_was_laid_is_ours() {
        let get = |gateway: &str, interface: &str, flags: &str| {
            format!(
                "   route to: 203.0.113.7\ndestination: 203.0.113.7\n    \
                 gateway: {gateway}\n  interface: {interface}\n      flags: <{flags}>\n"
            )
        };
        let set = "UP,GATEWAY,HOST,DONE,STATIC";
        let ways = [via(Some("192.0.2.1"), "en0")];
        assert!(still_laid(&get("192.0.2.1", "en0", set), &ways));
        // Another program's in its place.
        assert!(!still_laid(&get("192.0.2.9", "en0", set), &ways));
        assert!(!still_laid(&get("192.0.2.1", "en1", set), &ways));
        // Gone: the default route carries the host.
        assert!(!still_laid(
            &get("192.0.2.1", "en0", "UP,GATEWAY,DONE,STATIC"),
            &ways
        ));
        assert!(!still_laid("", &ways));
        // Moved by a router, not by a program.
        let redirected = "UP,GATEWAY,HOST,DONE,MODIFIED,STATIC";
        assert!(still_laid(&get("192.0.2.9", "en0", redirected), &ways));
        assert!(!still_laid(&get("192.0.2.9", "en1", redirected), &ways));
        // Laid on a link, whatever stands for its gateway.
        let link = [via(None, "utun4")];
        assert!(still_laid(
            &get("link#20", "utun4", "UP,HOST,DONE,STATIC"),
            &link
        ));
        assert!(still_laid(&get("10.8.0.2", "utun4", set), &link));
        assert!(!still_laid(&get("192.0.2.1", "en0", set), &link));
    }

    #[test]
    fn the_boot_session_stays_and_a_record_is_kept_in_a_file() {
        assert_eq!(boot_session().unwrap(), boot_session().unwrap());
        let directory = std::env::temp_dir().join(format!("pyxis-laid-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let mut routes = LaidRoutes::default();
        assert_eq!(LaidRoutes::read(&directory, "routes").unwrap(), routes);
        routes.add(ip("203.0.113.7"), via(Some("192.0.2.1"), "en0"));
        routes.write(&directory, "routes").unwrap();
        assert_eq!(LaidRoutes::read(&directory, "routes").unwrap(), routes);
        LaidRoutes::default().write(&directory, "routes").unwrap();
        assert!(!directory.join("routes").exists());
        std::fs::remove_dir_all(directory).unwrap();
    }
}

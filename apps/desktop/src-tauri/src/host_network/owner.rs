//! Who put an entry on this computer, judged from its table, protocol and
//! interface. The interface decides first: software that brings its own
//! interface owns what leaves through it, whoever installed the route.
use mastervpn_core::{
    model::{HostOwner, HostRouteOrigin},
    other_vpn::FORWARDER_RANGE,
};
use std::net::IpAddr;

/// The DNS forwarder of a session listens inside this network
/// (docs/ARCHITECTURE.md, section 7).
pub(super) fn is_forwarder(server: IpAddr) -> bool {
    matches!(server, IpAddr::V4(address) if address.octets()[..2] == FORWARDER_RANGE)
}

fn from_origin(origin: HostRouteOrigin) -> HostOwner {
    match origin {
        HostRouteOrigin::Kernel => HostOwner::Kernel,
        HostRouteOrigin::Dhcp => HostOwner::Dhcp,
        HostRouteOrigin::RouterAdvertisement => HostOwner::Router,
        HostRouteOrigin::Static | HostRouteOrigin::Boot => HostOwner::Static,
        HostRouteOrigin::Other => HostOwner::Unknown,
    }
}

#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) mod linux {
    use super::*;
    use mastervpn_core::{
        app_rules::{DIRECT_MARK, TUNNEL_ONLY_MARK},
        model::HostMark,
        other_vpn::{
            OtherVpnProgram, SESSION_LINKS, SESSION_PROTOCOL, SESSION_TABLE, SESSION_TABLE_MASK,
            TAILSCALE_BYPASS_MARK, TAILSCALE_MARK_MASK, TAILSCALE_SUBNET_MARK, TAILSCALE_TABLE,
            docker_interface, libvirt_interface, named_program,
        },
    };

    pub(crate) fn origin(protocol: u8) -> HostRouteOrigin {
        // rtnetlink.h, RTPROT_*.
        match protocol {
            2 => HostRouteOrigin::Kernel,
            3 => HostRouteOrigin::Boot,
            4 => HostRouteOrigin::Static,
            9 => HostRouteOrigin::RouterAdvertisement,
            16 => HostRouteOrigin::Dhcp,
            _ => HostRouteOrigin::Other,
        }
    }

    fn is_session(table: u32, protocol: u8) -> bool {
        protocol == SESSION_PROTOCOL
            && (table & SESSION_TABLE_MASK == SESSION_TABLE || table == TUNNEL_ONLY_MARK)
    }

    pub(crate) fn interface(name: &str) -> Option<HostOwner> {
        if SESSION_LINKS.iter().any(|link| name.starts_with(link)) {
            Some(HostOwner::MasterVpn)
        } else if let Some(program) = named_program(name) {
            match program {
                OtherVpnProgram::Tailscale => Some(HostOwner::Tailscale),
                OtherVpnProgram::Twingate => Some(HostOwner::Twingate),
                OtherVpnProgram::Unknown => None,
            }
        } else if docker_interface(name) {
            Some(HostOwner::Docker)
        } else if libvirt_interface(name) {
            Some(HostOwner::Libvirt)
        } else {
            None
        }
    }

    pub(crate) fn route(name: Option<&str>, table: u32, protocol: u8) -> HostOwner {
        if is_session(table, protocol) {
            HostOwner::MasterVpn
        } else if let Some(owner) = name.and_then(interface) {
            owner
        } else if table == TAILSCALE_TABLE {
            HostOwner::Tailscale
        } else {
            from_origin(origin(protocol))
        }
    }

    pub(crate) fn rule(table: Option<u32>, mark: Option<HostMark>, protocol: u8) -> HostOwner {
        let marked = mark.is_some_and(|mark| {
            mark.mask == TAILSCALE_MARK_MASK
                && [TAILSCALE_BYPASS_MARK, TAILSCALE_SUBNET_MARK].contains(&mark.value)
        });
        let of_apps = protocol == SESSION_PROTOCOL
            && mark.is_some_and(|mark| {
                mark.mask == u32::MAX && [DIRECT_MARK, TUNNEL_ONLY_MARK].contains(&mark.value)
            });
        if of_apps || table.is_some_and(|table| is_session(table, protocol)) {
            HostOwner::MasterVpn
        } else if table == Some(TAILSCALE_TABLE) || marked {
            HostOwner::Tailscale
        } else {
            from_origin(origin(protocol))
        }
    }
}

#[cfg(any(windows, test))]
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) mod windows {
    use super::*;

    /// By the adapter's connection name and driver description. The adapters
    /// and the phone book entry are named in crates/service/src/windows
    /// (`ADAPTER_NAME`, `plan::ENTRY`).
    pub(crate) fn interface(name: &str, description: &str) -> Option<HostOwner> {
        let begins = |start: &str| name.starts_with(start) || description.starts_with(start);
        if begins("MasterVPN") {
            Some(HostOwner::MasterVpn)
        } else if begins("Tailscale") {
            Some(HostOwner::Tailscale)
        } else if begins("Twingate") {
            Some(HostOwner::Twingate)
        } else {
            None
        }
    }

    pub(crate) fn route(name: &str, description: &str, origin: HostRouteOrigin) -> HostOwner {
        interface(name, description).unwrap_or_else(|| from_origin(origin))
    }
}

/// macOS names every tunnel `utun`, so only the route itself tells.
/// `leased`: the gateway came from the interface's DHCP lease.
#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn macos_route(origin: HostRouteOrigin, tunnel: bool, leased: bool) -> HostOwner {
    if tunnel {
        HostOwner::Unknown
    } else if leased {
        HostOwner::Dhcp
    } else {
        from_origin(origin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::model::HostMark;

    #[test]
    fn linux_routes_by_interface_then_table_then_protocol() {
        for (name, table, protocol, owner) in [
            ("eth0", 254, 2, HostOwner::Kernel),
            ("eth0", 254, 16, HostOwner::Dhcp),
            ("eth0", 254, 9, HostOwner::Router),
            ("eth0", 254, 3, HostOwner::Static),
            ("eth0", 254, 4, HostOwner::Static),
            ("eth0", 254, 0, HostOwner::Unknown),
            ("eth0", 254, 186, HostOwner::Unknown),
            ("tailscale0", 254, 2, HostOwner::Tailscale),
            ("eth0", 52, 3, HostOwner::Tailscale),
            ("sdwan0", 254, 3, HostOwner::Twingate),
            ("docker0", 254, 2, HostOwner::Docker),
            ("br-0123456789ab", 254, 2, HostOwner::Docker),
            // A bridge someone named by hand.
            ("br-lan", 254, 2, HostOwner::Kernel),
            ("br-guestnetwork", 254, 2, HostOwner::Kernel),
            ("virbr0", 254, 2, HostOwner::Libvirt),
            ("mvpn0123456789a", 255, 2, HostOwner::MasterVpn),
            ("mvpt0123456789a", 254, 2, HostOwner::MasterVpn),
            ("eth0", 0x6d12_3456, 253, HostOwner::MasterVpn),
            // Either half alone proves nothing.
            ("eth0", 0x6d12_3456, 3, HostOwner::Static),
            ("eth0", 254, 253, HostOwner::Unknown),
        ] {
            assert_eq!(
                linux::route(Some(name), table, protocol),
                owner,
                "{name} {table} {protocol}"
            );
        }
        // A blackhole has no interface.
        assert_eq!(linux::route(None, 254, 4), HostOwner::Static);
        assert_eq!(linux::route(None, 0x6d00_0001, 253), HostOwner::MasterVpn);
        assert_eq!(linux::route(None, 0x6e00_0002, 253), HostOwner::MasterVpn);
    }

    #[test]
    fn linux_rules_by_table_and_mark() {
        let mark = |value, mask| Some(HostMark { value, mask });
        for (table, mark, protocol, owner) in [
            (Some(254), None, 2, HostOwner::Kernel),
            (Some(100), None, 3, HostOwner::Static),
            (
                Some(0x6d12_3456),
                mark(0x6d12_3456, u32::MAX),
                253,
                HostOwner::MasterVpn,
            ),
            // A session's rules for apps with an exit of their own.
            (
                Some(254),
                mark(0x6e00_0001, u32::MAX),
                253,
                HostOwner::MasterVpn,
            ),
            (None, mark(0x6e00_0001, u32::MAX), 253, HostOwner::MasterVpn),
            (Some(254), mark(0x6e00_0001, u32::MAX), 3, HostOwner::Static),
            (Some(52), None, 3, HostOwner::Tailscale),
            (Some(254), mark(0x80000, 0xff0000), 3, HostOwner::Tailscale),
            (None, mark(0x80000, 0xff0000), 3, HostOwner::Tailscale),
            (Some(51820), mark(51820, u32::MAX), 3, HostOwner::Static),
            (Some(220), None, 0, HostOwner::Unknown),
        ] {
            assert_eq!(linux::rule(table, mark, protocol), owner, "{table:?}");
        }
    }

    #[test]
    fn windows_routes_by_adapter_then_origin() {
        use HostRouteOrigin::{Dhcp, Kernel, Static};
        for (name, description, origin, owner) in [
            ("Ethernet", "Example Controller", Dhcp, HostOwner::Dhcp),
            ("Ethernet", "Example Controller", Kernel, HostOwner::Kernel),
            ("Ethernet", "Example Controller", Static, HostOwner::Static),
            ("MasterVPN OpenVPN", "", Static, HostOwner::MasterVpn),
            (
                "Tailscale",
                "Tailscale Tunnel",
                Static,
                HostOwner::Tailscale,
            ),
            ("Twingate", "", Kernel, HostOwner::Twingate),
        ] {
            assert_eq!(windows::route(name, description, origin), owner, "{name}");
        }
    }

    #[test]
    fn macos_routes_by_lease_and_origin_and_never_guesses_a_tunnel() {
        use HostRouteOrigin::{Kernel, Static};
        assert_eq!(macos_route(Static, false, true), HostOwner::Dhcp);
        assert_eq!(macos_route(Static, false, false), HostOwner::Static);
        assert_eq!(macos_route(Kernel, false, false), HostOwner::Kernel);
        assert_eq!(macos_route(Static, true, false), HostOwner::Unknown);
    }
}

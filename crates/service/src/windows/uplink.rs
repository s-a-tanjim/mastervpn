//! This computer's own network: the interfaces its traffic outside the tunnel
//! may use, whose DNS servers are its own and whose networks are local. Never
//! MasterVPN's own interfaces, nor a tunnel that may be any user's, whatever
//! Windows routes into it ([`Origin::may_be_uplink`]).
//!
//! [`Origin::may_be_uplink`]: mastervpn_core::other_vpn::windows::Origin::may_be_uplink
use super::{names, net, other_vpns::Seen};
use mastervpn_core::other_vpn::windows;
use std::{io, net::IpAddr};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

/// The LUID values of its interfaces, up or not. `session` is that of the
/// session's own one.
pub(super) fn interfaces(session: Option<u64>) -> io::Result<Vec<u64>> {
    let own = names::own_adapters();
    Ok(Seen::read()?
        .adapters
        .into_iter()
        .filter(|(adapter, origin)| {
            origin.may_be_uplink(adapter.kind)
                && !windows::ours(adapter.view.luid, origin, session, &own)
        })
        .map(|(adapter, _)| adapter.view.luid)
        .collect())
}

/// Its default route of one family: the interface's LUID value and the next
/// hop.
pub(super) fn default_route(ipv6: bool, session: Option<u64>) -> io::Result<Option<(u64, IpAddr)>> {
    let routes = net::default_routes(ipv6)?;
    if routes.is_empty() {
        return Ok(None);
    }
    // Read after the routes: a tunnel that came up since has none of them.
    Ok(windows::uplink(&routes, &interfaces(session)?))
}

/// The index and LUID of the interface that reaches the VPN `server`, where a
/// transport's sockets are bound (`IP_UNICAST_IF`), so they never loop into a
/// tunnel. Read before the session's own routes exist.
pub(super) fn interface_to(server: IpAddr) -> io::Result<(u32, NET_LUID_LH)> {
    let (index, luid) = net::best_interface(server)?;
    // SAFETY: reading the integer view of the LUID union.
    if interfaces(None)?.contains(&unsafe { luid.Value }) {
        Ok((index, luid))
    } else {
        Err(io::Error::other(
            "the route to it leads into a tunnel that is not this computer's network",
        ))
    }
}

/// The addresses of its interfaces, with their prefix lengths, for "allow
/// local network access". Read when a connection is requested; later changes
/// do not widen the exemption.
pub(super) fn addresses() -> io::Result<Vec<(IpAddr, u8)>> {
    let addresses = net::unicast_addresses()?;
    let interfaces = interfaces(None)?;
    Ok(addresses
        .into_iter()
        .filter(|(luid, ..)| interfaces.contains(luid))
        .map(|(_, address, prefix)| (address, prefix))
        .collect())
}

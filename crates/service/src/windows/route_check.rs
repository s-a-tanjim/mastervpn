//! Whether Windows follows a session's routes. That they are in the table does
//! not show it: beside a dialled line's default route it ignored ours, and the
//! guard then blocked everything the tunnel should have carried. And whether
//! the session's interface has only what the session set on it.
use super::{net, ras};
use crate::{
    names::state::DomainState,
    routes_windows::{foreign_address, foreign_route, probe},
};
use ipnet::IpNet;
use mastervpn_core::connection::model::FailureCode;
use std::{
    io,
    net::IpAddr,
    time::{Duration, Instant},
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

/// How long the network may take to settle after a change.
const SETTLE: Duration = Duration::from_secs(2);
const PAUSE: Duration = Duration::from_millis(100);

/// Asks Windows where it would send an address that only the `made` routes on
/// the session's interface can carry ([`probe`]), in each family. A family
/// without one, or without an address on the interface, is not asked.
pub(super) async fn followed(tunnel: NET_LUID_LH, made: &[IpNet]) -> Result<(), FailureCode> {
    let deadline = Instant::now() + SETTLE;
    loop {
        let problem = match other_way(tunnel, made) {
            Ok(None) => return Ok(()),
            Ok(Some(interface)) => format!(
                "Windows sends what the tunnel should carry through {}.",
                name(interface)
            ),
            Err(error) => format!("Windows named no way for what the tunnel should carry: {error}"),
        };
        if Instant::now() >= deadline {
            crate::log_error!("routing", "{problem}");
            return Err(FailureCode::PolicyVerificationFailed);
        }
        tokio::time::sleep(PAUSE).await;
    }
}

/// Fails if the session's interface has an address or a route that is none of
/// `addresses` and the `made` routes, nor leads to an address that `names`
/// learned: a server or another program would steer this computer with it.
pub(super) async fn only_ours(
    tunnel: NET_LUID_LH,
    addresses: &[IpNet],
    made: &[IpNet],
    names: Option<&DomainState>,
) -> Result<(), FailureCode> {
    let clean = match names {
        Some(state) => {
            state
                .read_consistent(|learned| async move {
                    let mut expected = made.to_vec();
                    expected.extend(learned.tunnel().iter().copied().map(IpNet::from));
                    nothing_foreign(tunnel, addresses, &expected)
                })
                .await
        }
        None => nothing_foreign(tunnel, addresses, made),
    };
    match clean {
        Ok(true) => Ok(()),
        Ok(false) => {
            crate::log_error!(
                "routing",
                "The tunnel's interface has an address or a route that the session did not set."
            );
            Err(FailureCode::PolicyVerificationFailed)
        }
        Err(error) => {
            crate::log_error!("routing", "Reading the tunnel's interface failed: {error}");
            Err(FailureCode::PolicyVerificationFailed)
        }
    }
}

fn nothing_foreign(
    tunnel: NET_LUID_LH,
    addresses: &[IpNet],
    expected: &[IpNet],
) -> io::Result<bool> {
    let luid = net::luid_value(tunnel);
    let addressed = net::unicast_addresses()?
        .into_iter()
        .any(|(on, address, _)| on == luid && foreign_address(address, addresses));
    let routed = net::routes_on(tunnel)?
        .iter()
        .any(|route| foreign_route(route, expected, addresses));
    Ok(!addressed && !routed)
}

/// The LUID value of the interface Windows prefers to the `tunnel`.
fn other_way(tunnel: NET_LUID_LH, made: &[IpNet]) -> io::Result<Option<u64>> {
    // SAFETY: reading the integer view of the LUID union.
    let tunnel = unsafe { tunnel.Value };
    let addresses = net::unicast_addresses()?;
    let (own, elsewhere): (Vec<_>, Vec<_>) = net::routes()?
        .into_iter()
        .partition(|(luid, ..)| *luid == tunnel);
    let networks = |routes: Vec<(u64, u32, IpNet)>| -> Vec<IpNet> {
        routes.into_iter().map(|(_, _, network)| network).collect()
    };
    let (own, elsewhere) = (networks(own), networks(elsewhere));
    for ipv6 in [false, true] {
        let addressed = addresses.iter().any(|(luid, address, _)| {
            *luid == tunnel
                && match address {
                    IpAddr::V4(_) => !ipv6,
                    IpAddr::V6(address) => ipv6 && !address.is_unicast_link_local(),
                }
        });
        if !addressed {
            continue;
        }
        let Some(address) = probe(made, &own, &elsewhere, ipv6) else {
            continue;
        };
        let (_, chosen) = net::best_interface(address)?;
        // SAFETY: as above.
        let chosen = unsafe { chosen.Value };
        if chosen != tunnel {
            return Ok(Some(chosen));
        }
    }
    Ok(None)
}

/// The connection name of an interface.
fn name(luid: u64) -> String {
    ras::adapters()
        .ok()
        .and_then(|adapters| {
            adapters
                .into_iter()
                .find(|adapter| adapter.view.luid == luid)
        })
        .map_or_else(
            || "an unknown interface".to_owned(),
            |adapter| format!("{:?}", adapter.view.name),
        )
}

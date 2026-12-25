//! Other VPN software on Windows, read when a session connects and in every
//! full check. What the readings mean is decided in
//! [`mastervpn_core::other_vpn::windows`], tested on any platform.
use super::{
    name_rules, names, net, ras,
    registry::Key,
    uplink,
    wfp::{self, BlockedTunnel, Guard, OtherTunnel, Others},
};
use crate::{
    names::state::DomainState,
    other_vpns::{
        LinkNames, OtherVpn, OtherVpns, Present, Refused, SystemLookups, changed, lost, pin,
        system_lookups,
    },
    remote_access_windows::ENTRY,
};
use ipnet::IpNet;
use mastervpn_core::{
    connection::model::FailureCode,
    other_vpn::{
        OtherVpnProgram,
        windows::{self, Adapter, Device, Found, NameRules, Origin, RasConnection},
    },
};
use mastervpn_ipc::{network_devices, ras_connections};
use std::{collections::BTreeMap, io, net::IpAddr, path::Path, time::Duration};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

/// Tailscale's service.
const TAILSCALE_SERVICE: &str = r"SYSTEM\CurrentControlSet\Services\Tailscale";

struct Snapshot {
    found: Vec<Found>,
    rules: NameRules,
    /// Each adapter's LUID value and GUID by interface index.
    adapters: BTreeMap<u32, (u64, String)>,
    /// What was seen of each adapter that may be any user's: one that should
    /// have a device and has none, and a dialled one.
    untrusted: Vec<String>,
}

/// The adapters of this computer, up or not, their devices and what RAS lists.
pub(super) struct Seen {
    pub adapters: Vec<(ras::Adapter, Origin)>,
    devices: Vec<Device>,
    pub connections: Vec<RasConnection>,
}

impl Seen {
    pub fn read() -> io::Result<Self> {
        let devices = network_devices::read()?;
        let (adapters, connections) = dialled()?;
        let adapters = adapters
            .into_iter()
            .map(|adapter| {
                let luid = adapter.view.luid;
                let origin = Origin::of(adapter.kind, &adapter.guid, luid, &devices, &connections);
                (adapter, origin)
            })
            .collect();
        Ok(Self {
            adapters,
            devices,
            connections,
        })
    }

    fn present(&self) -> Vec<Present> {
        self.adapters
            .iter()
            .map(|(adapter, origin)| Present {
                luid: adapter.view.luid,
                guid: adapter.guid.clone(),
                installed: origin.installed(),
            })
            .collect()
    }

    /// Every DNS server an adapter lists.
    fn servers(&self) -> Vec<IpAddr> {
        self.adapters
            .iter()
            .flat_map(|(adapter, _)| adapter.dns.iter().copied())
            .collect()
    }
}

/// The adapters, and RAS's connections if one of them is dialled and not ours.
/// RAS lists a connection only once it is complete, which can be after its
/// interface is up. So one without a connection is read again for a moment, or
/// a line to the Internet that is just coming up would count as a VPN.
fn dialled() -> io::Result<(Vec<ras::Adapter>, Vec<RasConnection>)> {
    const TRIES: u32 = 5;
    const PAUSE: Duration = Duration::from_millis(100);
    let mut connections: Vec<RasConnection> = Vec::new();
    let mut attempt = 0;
    loop {
        let adapters = ras::adapters()?;
        // Whoever else names a connection like ours only gives up the wait.
        let unlisted = adapters.iter().any(|adapter| {
            adapter.view.ppp
                && adapter.view.up
                && adapter.view.name != ENTRY
                && !connections.iter().any(|known| known.on(&adapter.guid))
        });
        if !unlisted || attempt == TRIES {
            return Ok((adapters, connections));
        }
        if attempt > 1 {
            std::thread::sleep(PAUSE);
        }
        connections = match ras_connections::read() {
            Ok(listed) => listed.into_iter().map(|one| one.connection).collect(),
            Err(error) => {
                crate::log_warn!(
                    "routing",
                    "RAS did not list its connections, so each counts as a VPN: {error}"
                );
                return Ok((adapters, Vec::new()));
            }
        };
        attempt += 1;
    }
}

/// Takes the permits of kept VPNs whose adapter is not among `present` out of
/// the guard. An adapter that comes back is reachable from the next Connect.
fn withdraw(
    others: &OtherVpns,
    present: &[Present],
    guard: Option<&mut Guard>,
) -> Result<(), FailureCode> {
    let (Some(pinned), Some(guard)) = (others.pinned(), guard) else {
        return Ok(());
    };
    let lost = lost(pinned, present);
    guard.withdraw(&lost).map_err(|error| {
        crate::log_error!(
            "guard",
            "A VPN that is gone could not be taken out of the guard: {error}"
        );
        FailureCode::ProtectionLost
    })
}

/// Without a session that [`check`] watches, Windows' own resolver asks kept
/// VPNs nothing.
fn withdraw_lookups(guard: Option<&mut Guard>) -> Result<(), FailureCode> {
    guard
        .map_or(Ok(()), Guard::withdraw_lookups)
        .map_err(unguarded)
}

fn unguarded(error: io::Error) -> FailureCode {
    crate::log_error!(
        "guard",
        "What Windows' resolver may ask other VPNs could not be changed: {error}"
    );
    FailureCode::ProtectionLost
}

/// While only the guard is held: withdraws what [`check`] would, and what only
/// it permits. Adapters that cannot be read count as gone.
pub(super) fn recheck(
    others: &OtherVpns,
    mut guard: Option<&mut Guard>,
) -> Result<(), FailureCode> {
    if guard.is_none() || others.pinned().is_none() {
        return Ok(());
    }
    withdraw_lookups(guard.as_deref_mut())?;
    let present = Seen::read().map(|seen| seen.present());
    let present = present.unwrap_or_else(|error| {
        unread(error);
        Vec::new()
    });
    withdraw(others, &present, guard)
}

/// `link` is the LUID value of the session's own interface. Another of
/// MasterVPN's is left out by its GUID, but only with its device: a dialled
/// connection can name any GUID.
fn read(seen: Seen, link: Option<u64>) -> io::Result<Snapshot> {
    let own = names::own_adapters();
    let Seen {
        adapters,
        devices,
        connections,
    } = seen;
    let mut known = BTreeMap::new();
    let adapters: Vec<Adapter> = adapters
        .into_iter()
        .filter(|(adapter, origin)| {
            let luid = adapter.view.luid;
            adapter.view.up && !windows::ours(luid, origin, link, &own)
        })
        .map(|(adapter, origin)| {
            known.insert(adapter.index, (adapter.view.luid, adapter.guid.clone()));
            Adapter {
                index: adapter.index,
                name: adapter.view.name,
                origin,
                guid: adapter.guid,
                kind: adapter.kind,
                addresses: adapter.view.addresses,
                dns: adapter.dns,
                suffix: adapter.suffix,
            }
        })
        .collect();
    let dialled = adapters
        .iter()
        .filter(|adapter| adapter.origin == Origin::Dialled)
        .map(|adapter| {
            format!(
                "A dialled connection counts as a VPN: {:?}, {}, of {connections:?}.",
                adapter.name, adapter.guid
            )
        });
    let untrusted = adapters
        .iter()
        .filter(|adapter| adapter.lacks_device())
        .map(|adapter| {
            // Those that name it, or whose own names could not be read.
            let near: Vec<_> = devices
                .iter()
                .filter(|device| {
                    device
                        .adapter
                        .as_deref()
                        .is_none_or(|guid| guid.eq_ignore_ascii_case(&adapter.guid))
                })
                .collect();
            format!(
                "No device was found for an adapter: {:?}, type {}, {}, LUID {:#x}, of {} devices {near:?}.",
                adapter.name,
                adapter.kind,
                adapter.guid,
                known.get(&adapter.index).map_or(0, |(luid, _)| *luid),
                devices.len(),
            )
        })
        .chain(dialled)
        .collect();
    let routes: Vec<(u32, IpNet)> = net::routes()?
        .into_iter()
        .map(|(_, index, destination)| (index, destination))
        .collect();
    let rules = name_rules::foreign()?;
    Ok(Snapshot {
        found: windows::find(&adapters, &routes, &rules),
        rules,
        adapters: known,
        untrusted,
    })
}

fn unread(error: io::Error) -> FailureCode {
    crate::log_error!("routing", "Other VPNs could not be read: {error}");
    FailureCode::PolicyVerificationFailed
}

/// Refuses an attempt beside a VPN that takes everything or software that
/// answers every name, before its server is looked up, and pins the other
/// VPNs once per connection. On a retry, permits of `guard` whose VPN is gone
/// are withdrawn first, and those only [`check`] gives. `link` is what an
/// earlier attempt of the session left of its own interface.
pub(super) fn pin_found(
    others: &OtherVpns,
    link: Option<NET_LUID_LH>,
    mut guard: Option<&mut Guard>,
) -> Result<(), FailureCode> {
    withdraw_lookups(guard.as_deref_mut())?;
    let seen = Seen::read().map_err(unread)?;
    withdraw(others, &seen.present(), guard)?;
    // SAFETY: reading the integer view of the LUID union.
    let link = link.map(|link| unsafe { link.Value });
    let line = uplink::dialled_line(&seen, link);
    let snapshot = read(seen, link).map_err(unread)?;
    let pinned = others.pinned().is_some();
    if !pinned {
        if let Some(line) = line {
            crate::log_info!(
                "routing",
                "This computer reaches the Internet over a dialled line ({line})."
            );
        }
        for seen in &snapshot.untrusted {
            crate::log_warn!("routing", "{seen}");
        }
    }
    if let Some(conflict) = windows::conflict(&snapshot.found, &snapshot.rules) {
        return Err(conflict.into());
    }
    if pinned {
        return Ok(());
    }
    // Such a tunnel may be any user's, so no request opens it.
    if let Some(found) = snapshot
        .found
        .iter()
        .find(|found| !found.keepable() && others.allowed().contains(&found.vpn.interface))
    {
        crate::log_warn!(
            "routing",
            "Another VPN on {} cannot stay reachable: {:?}.",
            found.vpn.interface,
            found.origin
        );
        return Err(Refused::Changed.into());
    }
    let links: Vec<LinkNames> = snapshot
        .found
        .iter()
        .map(|found| LinkNames {
            index: found.vpn.index,
            servers: found.servers.clone(),
            domains: found.domains.clone(),
        })
        .collect();
    let untrusted: Vec<u32> = snapshot
        .found
        .iter()
        .filter(|found| found.untrusted())
        .map(|found| found.vpn.index)
        .collect();
    let found = snapshot.found.into_iter().map(|found| found.vpn).collect();
    let mut pinned = pin(others.allowed(), found, &links)?;
    for vpn in &mut pinned {
        vpn.untrusted = untrusted.contains(&vpn.index);
        (vpn.luid, vpn.guid) = snapshot
            .adapters
            .get(&vpn.index)
            .cloned()
            .ok_or(FailureCode::PolicyVerificationFailed)?;
    }
    others.pin(pinned);
    others.log_pinned();
    Ok(())
}

/// What the guard holds for the pinned VPNs. One that went away since it was
/// pinned is only blocked.
pub(super) fn guarded(others: &OtherVpns) -> Result<Others, FailureCode> {
    guard_inputs(others).map_err(|error| {
        crate::log_error!("guard", "Other VPNs could not be guarded: {error}");
        FailureCode::PolicyVerificationFailed
    })
}

fn guard_inputs(others: &OtherVpns) -> io::Result<Others> {
    let pinned = others.pinned().unwrap_or_default();
    if pinned.is_empty() {
        return Ok(Others::default());
    }
    let lost = lost(pinned, &Seen::read()?.present());
    let open = |vpn: &OtherVpn| vpn.reachable.clone().filter(|_| !lost.contains(&vpn.luid));
    let tailscale = pinned
        .iter()
        .any(|vpn| vpn.program == OtherVpnProgram::Tailscale && open(vpn).is_some());
    Ok(Others {
        tunnels: pinned
            .iter()
            .map(|vpn| OtherTunnel {
                luid: vpn.luid,
                untrusted: vpn.untrusted,
                tailscale: vpn.program == OtherVpnProgram::Tailscale,
                open: open(vpn),
            })
            .collect(),
        service: names::application_id()?,
        tailscaled: if tailscale { tailscaled()? } else { None },
        system: wfp::local_system()?,
    })
}

/// The application ID of Tailscale's service, when that is what it seems.
fn tailscaled() -> io::Result<Option<Vec<u8>>> {
    let text = |path: &str, name: &str| -> io::Result<String> {
        Ok(Key::open(path)?
            .map(|key| key.text("", name))
            .transpose()?
            .flatten()
            .unwrap_or_default())
    };
    let path = windows::tailscaled(
        &text(TAILSCALE_SERVICE, "ImagePath")?,
        &text(TAILSCALE_SERVICE, "ObjectName")?,
        &text(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion",
            "ProgramFilesDir",
        )?,
    );
    let Some(path) = path else {
        crate::log_warn!(
            "routing",
            "Tailscale's service is not where it belongs: its own packets stay blocked."
        );
        return Ok(None);
    };
    wfp::application_id(Path::new(&path)).map(Some)
}

/// Withdraws the permits of kept VPNs whose adapter is gone or another, before
/// anything else. Then reports what differs from the pinned VPNs, and blocks
/// tunnels that were not there: nothing new is reachable until the next connection. A conflict
/// that would refuse Connect fails the session. `link` is
/// the session's own interface, `state` its names: Windows' own resolver may
/// ask a kept VPN directly only while no other name can go that way.
pub(super) fn check(
    others: &OtherVpns,
    link: NET_LUID_LH,
    mut guard: Option<&mut Guard>,
    state: Option<&DomainState>,
) -> Result<(), FailureCode> {
    let Some(pinned) = others.pinned() else {
        return Ok(());
    };
    let seen = Seen::read().map_err(unread)?;
    withdraw(others, &seen.present(), guard.as_deref_mut())?;
    let listed = seen.servers();
    // SAFETY: reading the integer view of the LUID union.
    let snapshot = read(seen, Some(unsafe { link.Value })).map_err(unread)?;
    let conflict = windows::conflict(&snapshot.found, &snapshot.rules);
    if let Some(guard) = guard.as_deref_mut() {
        let lookups = match state {
            Some(state) if conflict.is_none() => {
                system_lookups(pinned, &snapshot.rules, &listed, state)
            }
            _ => Vec::new(),
        };
        permit_lookups(pinned, guard, lookups, snapshot.rules.unclear())?;
    }
    let new: Vec<BlockedTunnel> = snapshot
        .found
        .iter()
        .filter_map(|found| {
            let (luid, _) = snapshot.adapters.get(&found.vpn.index)?;
            Some(BlockedTunnel {
                luid: *luid,
                untrusted: found.untrusted(),
            })
        })
        .filter(|tunnel| !pinned.iter().any(|vpn| vpn.luid == tunnel.luid))
        .collect();
    let found: Vec<_> = snapshot.found.into_iter().map(|found| found.vpn).collect();
    let mut different = changed(pinned, &found);
    // An index can be given to another interface, and a permit once withdrawn
    // stays so.
    different.extend(
        pinned
            .iter()
            .filter(|vpn| {
                snapshot.adapters.get(&vpn.index).map(|(luid, _)| *luid) != Some(vpn.luid)
                    || (vpn.reachable.is_some()
                        && guard.as_ref().is_some_and(|guard| !guard.permits(vpn.luid)))
            })
            .map(|vpn| vpn.interface.clone()),
    );
    others.set_changed(different);
    if let Some(guard) = guard {
        guard.block_new(&new).map_err(|error| {
            crate::log_error!("guard", "A new VPN could not be blocked: {error}");
            FailureCode::ProtectionLost
        })?;
    }
    conflict.map_or(Ok(()), |conflict| Err(conflict.into()))
}

/// Lets Windows' own resolver ask kept VPNs exactly `lookups`, and logs what
/// it may not ask when that is new, with the name rules nobody understood.
fn permit_lookups(
    pinned: &[OtherVpn],
    guard: &mut Guard,
    lookups: Vec<SystemLookups>,
    unclear: &[String],
) -> Result<(), FailureCode> {
    let open: Vec<u64> = lookups.iter().map(|vpn| vpn.luid).collect();
    if !guard.permit_lookups(lookups).map_err(unguarded)? {
        return Ok(());
    }
    for vpn in pinned {
        let asked = vpn
            .reachable
            .as_ref()
            .is_some_and(|kept| !kept.resolvers.is_empty());
        if asked && !open.contains(&vpn.luid) {
            crate::log_info!(
                "dns",
                "Windows may not ask the DNS servers of {} itself: other names could reach them.",
                vpn.interface
            );
        }
    }
    for rule in unclear {
        crate::log_warn!("dns", "A name rule is not understood: {rule}.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads this computer only.
    #[test]
    fn this_computers_ethernet_has_its_device() {
        let devices = network_devices::read().unwrap();
        let ethernet: Vec<_> = ras::adapters()
            .unwrap()
            .into_iter()
            .filter(|adapter| adapter.view.up && adapter.kind == 6)
            .map(|adapter| Origin::of(6, &adapter.guid, adapter.view.luid, &devices, &[]))
            .collect();
        assert!(
            ethernet.iter().any(Origin::installed),
            "{ethernet:?} of {devices:?}"
        );
    }
}

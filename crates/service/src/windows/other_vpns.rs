//! Other VPN software on Windows, read when a session connects and in every
//! full check. What the readings mean is decided in
//! [`mastervpn_core::other_vpn::windows`], tested on any platform.
use super::{
    name_rules, names, net, ras,
    registry::Key,
    wfp::{self, Guard, OtherTunnel, Others},
};
use crate::other_vpns::{LinkNames, OtherVpn, OtherVpns, Present, Refused, changed, lost, pin};
use ipnet::IpNet;
use mastervpn_core::{
    connection::model::FailureCode,
    other_vpn::{
        OtherVpnProgram,
        windows::{self, Adapter, Device, Found, NameRule, Origin},
    },
};
use mastervpn_ipc::network_devices;
use std::{collections::BTreeMap, io, path::Path};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

/// Tailscale's service.
const TAILSCALE_SERVICE: &str = r"SYSTEM\CurrentControlSet\Services\Tailscale";

struct Snapshot {
    found: Vec<Found>,
    rules: Vec<NameRule>,
    /// Each adapter's LUID value and GUID by interface index.
    adapters: BTreeMap<u32, (u64, String)>,
    /// What was seen of each adapter that should have a device and has none.
    unidentified: Vec<String>,
}

/// The adapters of this computer, up or not, and their devices.
struct Seen {
    adapters: Vec<(ras::Adapter, Origin)>,
    devices: Vec<Device>,
}

impl Seen {
    fn read() -> io::Result<Self> {
        let devices = network_devices::read()?;
        let adapters = ras::adapters()?
            .into_iter()
            .map(|adapter| {
                let luid = adapter.view.luid;
                let origin = Origin::of(adapter.kind, &adapter.guid, luid, &devices);
                (adapter, origin)
            })
            .collect();
        Ok(Self { adapters, devices })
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

/// While only the guard is held: withdraws what [`check`] would. Adapters that
/// cannot be read count as gone.
pub(super) fn recheck(others: &OtherVpns, guard: Option<&mut Guard>) -> Result<(), FailureCode> {
    if guard.is_none() || others.pinned().is_none() {
        return Ok(());
    }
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
    let Seen { adapters, devices } = seen;
    let mut known = BTreeMap::new();
    let adapters: Vec<Adapter> = adapters
        .into_iter()
        .filter(|(adapter, origin)| {
            let luid = adapter.view.luid;
            adapter.view.up && Some(luid) != link && !(origin.installed() && own.contains(&luid))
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
    let unidentified = adapters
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
                "{:?}, type {}, {}, LUID {:#x}, of {} devices {near:?}",
                adapter.name,
                adapter.kind,
                adapter.guid,
                known.get(&adapter.index).map_or(0, |(luid, _)| *luid),
                devices.len(),
            )
        })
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
        unidentified,
    })
}

fn unread(error: io::Error) -> FailureCode {
    crate::log_error!("routing", "Other VPNs could not be read: {error}");
    FailureCode::PolicyVerificationFailed
}

/// Refuses an attempt beside a VPN that takes everything or software that
/// answers every name, before its server is looked up, and pins the other
/// VPNs once per connection. On a retry, permits of `guard` whose VPN is gone
/// are withdrawn first.
pub(super) fn pin_found(others: &OtherVpns, guard: Option<&mut Guard>) -> Result<(), FailureCode> {
    let seen = Seen::read().map_err(unread)?;
    withdraw(others, &seen.present(), guard)?;
    let snapshot = read(seen, None).map_err(unread)?;
    if let Some(conflict) = windows::conflict(&snapshot.found, &snapshot.rules) {
        return Err(conflict.into());
    }
    if others.pinned().is_some() {
        return Ok(());
    }
    for seen in &snapshot.unidentified {
        crate::log_warn!("routing", "No device was found for an adapter: {seen}.");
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
    let found = snapshot.found.into_iter().map(|found| found.vpn).collect();
    let mut pinned = pin(others.allowed(), found, &links)?;
    for vpn in &mut pinned {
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
/// the session's own interface.
pub(super) fn check(
    others: &OtherVpns,
    link: NET_LUID_LH,
    mut guard: Option<&mut Guard>,
) -> Result<(), FailureCode> {
    let Some(pinned) = others.pinned() else {
        return Ok(());
    };
    let seen = Seen::read().map_err(unread)?;
    withdraw(others, &seen.present(), guard.as_deref_mut())?;
    // SAFETY: reading the integer view of the LUID union.
    let snapshot = read(seen, Some(unsafe { link.Value })).map_err(unread)?;
    let conflict = windows::conflict(&snapshot.found, &snapshot.rules);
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
    let new: Vec<u64> = found
        .iter()
        .filter_map(|vpn| snapshot.adapters.get(&vpn.index).map(|(luid, _)| *luid))
        .filter(|luid| !pinned.iter().any(|vpn| vpn.luid == *luid))
        .collect();
    if let Some(guard) = guard {
        guard.block_new(&new).map_err(|error| {
            crate::log_error!("guard", "A new VPN could not be blocked: {error}");
            FailureCode::ProtectionLost
        })?;
    }
    conflict.map_or(Ok(()), |conflict| Err(conflict.into()))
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
            .map(|adapter| Origin::of(6, &adapter.guid, adapter.view.luid, &devices))
            .collect();
        assert!(
            ethernet.iter().any(Origin::installed),
            "{ethernet:?} of {devices:?}"
        );
    }
}

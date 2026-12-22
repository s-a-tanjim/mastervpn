//! Other VPN software on Windows, read when a session connects and in every
//! full check. What the readings mean is decided in
//! [`mastervpn_core::other_vpn::windows`], tested on any platform.
use super::{
    name_rules, names, net, ras,
    registry::Key,
    wfp::{self, Guard, OtherTunnel, Others},
};
use crate::other_vpns::{LinkNames, OtherVpns, Refused, changed, pin};
use ipnet::IpNet;
use mastervpn_core::{
    connection::model::FailureCode,
    other_vpn::{
        OtherVpnProgram,
        windows::{self, Adapter, DEVICE_CLASS, Found, NameRule},
    },
};
use std::{collections::BTreeMap, io, path::Path};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

/// Tailscale's service.
const TAILSCALE_SERVICE: &str = r"SYSTEM\CurrentControlSet\Services\Tailscale";

struct Snapshot {
    found: Vec<Found>,
    rules: Vec<NameRule>,
    /// LUID values by interface index.
    luids: BTreeMap<u32, u64>,
}

/// The driver of every installed network device, by its adapter's GUID in
/// lower case.
fn drivers() -> io::Result<BTreeMap<String, String>> {
    let Some(class) = Key::open(DEVICE_CLASS)? else {
        return Ok(BTreeMap::new());
    };
    let mut drivers = BTreeMap::new();
    for device in class.subkeys()? {
        // The key's `Properties` is the system's alone.
        if !device.bytes().all(|digit| digit.is_ascii_digit()) {
            continue;
        }
        let mut driver = class.text(&device, "ComponentId")?;
        if driver.is_none() {
            driver = class.text(&device, "MatchingDeviceId")?;
        }
        if let Some(guid) = class.text(&device, "NetCfgInstanceId")?
            && let Some(driver) = driver.filter(|driver| !driver.is_empty())
        {
            drivers.insert(guid.to_ascii_lowercase(), driver);
        }
    }
    Ok(drivers)
}

/// `own` are the LUID values of MasterVPN's interfaces.
fn read(own: &[u64]) -> io::Result<Snapshot> {
    let drivers = drivers()?;
    let mut luids = BTreeMap::new();
    let adapters: Vec<Adapter> = ras::adapters()?
        .into_iter()
        .filter(|adapter| adapter.view.up && !own.contains(&adapter.view.luid))
        .map(|adapter| {
            luids.insert(adapter.index, adapter.view.luid);
            Adapter {
                index: adapter.index,
                name: adapter.view.name,
                driver: drivers.get(&adapter.guid.to_ascii_lowercase()).cloned(),
                guid: adapter.guid,
                kind: adapter.kind,
                addresses: adapter.view.addresses,
                dns: adapter.dns,
                suffix: adapter.suffix,
            }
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
        luids,
    })
}

fn unread(error: io::Error) -> FailureCode {
    crate::log_error!("routing", "Other VPNs could not be read: {error}");
    FailureCode::PolicyVerificationFailed
}

/// Refuses an attempt beside a VPN that takes everything or software that
/// answers every name, before its server is looked up, and pins the other
/// VPNs once per connection.
pub(super) fn pin_found(others: &OtherVpns) -> Result<(), FailureCode> {
    let snapshot = read(&names::own_adapters()).map_err(unread)?;
    if let Some(conflict) = windows::conflict(&snapshot.found, &snapshot.rules) {
        return Err(conflict.into());
    }
    if others.pinned().is_some() {
        return Ok(());
    }
    // Anyone may dial such a connection, so no request opens it.
    if snapshot
        .found
        .iter()
        .any(|found| found.dialled && others.allowed().contains(&found.vpn.interface))
    {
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
        vpn.luid = *snapshot
            .luids
            .get(&vpn.index)
            .ok_or(FailureCode::PolicyVerificationFailed)?;
    }
    others.pin(pinned);
    others.log_pinned();
    Ok(())
}

/// What the guard holds for the pinned VPNs.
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
    let tailscale = pinned
        .iter()
        .any(|vpn| vpn.program == OtherVpnProgram::Tailscale && vpn.reachable.is_some());
    Ok(Others {
        tunnels: pinned
            .iter()
            .map(|vpn| OtherTunnel {
                luid: vpn.luid,
                tailscale: vpn.program == OtherVpnProgram::Tailscale,
                open: vpn.reachable.clone(),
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

/// Reports what differs from the pinned VPNs, and blocks tunnels that were
/// not there: nothing new is reachable until the next connection. A conflict
/// that would refuse Connect fails the session. `link` is
/// the session's own interface.
pub(super) fn check(
    others: &OtherVpns,
    link: NET_LUID_LH,
    guard: Option<&mut Guard>,
) -> Result<(), FailureCode> {
    let Some(pinned) = others.pinned() else {
        return Ok(());
    };
    let mut own = names::own_adapters();
    // SAFETY: reading the integer view of the LUID union.
    own.push(unsafe { link.Value });
    let snapshot = read(&own).map_err(unread)?;
    let conflict = windows::conflict(&snapshot.found, &snapshot.rules);
    let found: Vec<_> = snapshot.found.into_iter().map(|found| found.vpn).collect();
    let mut different = changed(pinned, &found);
    // An index can be given to another interface.
    different.extend(
        pinned
            .iter()
            .filter(|vpn| snapshot.luids.get(&vpn.index) != Some(&vpn.luid))
            .map(|vpn| vpn.interface.clone()),
    );
    others.set_changed(different);
    let new: Vec<u64> = found
        .iter()
        .filter_map(|vpn| snapshot.luids.get(&vpn.index).copied())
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

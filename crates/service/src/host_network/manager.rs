//! NetworkManager over the system bus, behind a trait so that the rules of
//! an edit are tested without it.
use super::{
    bus::{Bus, Failure},
    fields::{Fields, Section, Settings, Wire},
};
use crate::wireguard::{backend::trusted_program, process::run_helper_bounded};
use ipnet::IpNet;
use mastervpn_core::other_vpn::{
    SESSION_LINKS, docker_interface, libvirt_interface, named_program,
};
use std::{collections::HashMap, future::Future, net::IpAddr, pin::Pin, time::Duration};
use tokio::sync::watch;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

const SERVICE: &str = "org.freedesktop.NetworkManager";
const PATH: &str = "/org/freedesktop/NetworkManager";
const SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
const SETTINGS: &str = "org.freedesktop.NetworkManager.Settings";
const PROFILE: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const DEVICE: &str = "org.freedesktop.NetworkManager.Device";

/// NM_ACTIVE_CONNECTION_STATE_ACTIVATED.
const ACTIVATED: u32 = 2;
/// NM_SETTINGS_CONNECTION_FLAG_UNSAVED: the connection, or a change to it, is in
/// memory only, and `Update` would write that to disk.
const UNSAVED: u32 = 0x1;
/// _VOLATILE and _EXTERNAL: it goes with its device, or another program made it,
/// or its interface, and NetworkManager only follows.
const FOREIGN: u32 = 0x4 | 0x8;
/// Active connections looked at, and saved ones read for the backup.
const MAX_ACTIVE: usize = 64;
const MAX_PROFILES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum HostError {
    #[error("NetworkManager did not answer")]
    Unavailable,
    #[error("NetworkManager refused the change")]
    Refused,
    #[error("the connection changed in between")]
    Changed,
    #[error("the connection is gone")]
    Gone,
    #[error("the connection was changed in memory only, or is another program's")]
    NotSaved,
    #[error("the controller's own files could not be written")]
    Storage,
}

impl From<Failure> for HostError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Refused(_) => Self::Refused,
            Failure::Unavailable => Self::Unavailable,
        }
    }
}

/// Where NetworkManager has a connection's settings from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Origin {
    Disk,
    /// In memory only, or changed there.
    Memory,
    /// Made or followed for another program.
    Program,
}

/// A connection NetworkManager knows.
pub(super) struct Profile {
    pub(super) settings: Settings,
    pub(super) origin: Origin,
}

impl Profile {
    /// `flags` are NetworkManager's own of the connection.
    fn new(settings: Settings, flags: u32) -> Self {
        let origin = if flags & FOREIGN != 0 {
            Origin::Program
        } else if flags & UNSAVED != 0 {
            Origin::Memory
        } else {
            Origin::Disk
        };
        Self { settings, origin }
    }

    pub(super) fn editable(&self) -> bool {
        self.origin == Origin::Disk && self.of_this_computer()
    }

    /// Of a kind MasterVPN edits, and for no interface of a program's.
    fn of_this_computer(&self) -> bool {
        self.settings.editable() && !self.settings.interface().is_some_and(belongs_to_a_program)
    }

    /// Whether it may be edited now: see [`left_to_us`](Self::left_to_us).
    pub(super) fn writable(&self, active: &[Active]) -> bool {
        self.editable() && self.left_to_us(active)
    }

    /// Whether neither its kind nor its interface, which `active` tells of one
    /// that does not name it, makes it another program's.
    pub(super) fn left_to_us(&self, active: &[Active]) -> bool {
        let id = self.settings.id();
        let mut uses = active
            .iter()
            .filter(|active| active.profile.settings.id() == id);
        self.of_this_computer() && uses.all(|active| !belongs_to_a_program(&active.interface))
    }
}

/// A connection in use.
pub(super) struct Active {
    pub(super) profile: Profile,
    pub(super) interface: String,
    pub(super) addresses: Vec<IpNet>,
}

impl Active {
    pub(super) fn editable(&self) -> bool {
        self.profile.editable() && !belongs_to_a_program(&self.interface)
    }
}

/// Interfaces that MasterVPN, another VPN, Docker or libvirt manages.
fn belongs_to_a_program(interface: &str) -> bool {
    SESSION_LINKS.iter().any(|link| interface.starts_with(link))
        || named_program(interface).is_some()
        || docker_interface(interface)
        || libvirt_interface(interface)
}

pub(super) type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub(super) trait Manager: Send + Sync {
    fn running(&self) -> Pending<'_, bool>;
    fn active(&self) -> Pending<'_, Result<Vec<Active>, HostError>>;
    fn profiles(&self) -> Pending<'_, Result<Vec<Profile>, HostError>>;
    /// This computer's routes and rules, for whoever reads the backup.
    fn routing(&self) -> Pending<'_, serde_json::Value>;
    /// `Gone` only once NetworkManager knows all its connections.
    fn profile<'a>(&'a self, id: &'a str) -> Pending<'a, Result<Profile, HostError>>;
    /// Replaces the saved settings. NetworkManager keeps the secrets it has.
    fn update<'a>(&'a self, id: &'a str, settings: Settings) -> Pending<'a, Result<(), HostError>>;
    /// Changes `fields` on the devices that use the connection, and nothing
    /// when none does.
    fn reapply<'a>(&'a self, id: &'a str, fields: &'a Fields)
    -> Pending<'a, Result<(), HostError>>;
}

pub(super) struct NetworkManager;

const ROUTING_LIMIT: usize = 1024 * 1024;

impl NetworkManager {
    async fn bus() -> Result<Bus, HostError> {
        Ok(Bus::connect(SERVICE, true).await?)
    }
}

type Properties = HashMap<String, OwnedValue>;

fn take<T: TryFrom<OwnedValue>>(properties: &mut Properties, name: &str) -> Result<T, HostError> {
    properties
        .remove(name)
        .and_then(|value| value.try_into().ok())
        .ok_or(HostError::Unavailable)
}

/// "/" is D-Bus for no object.
fn object(path: OwnedObjectPath) -> Option<OwnedObjectPath> {
    (path.as_str() != "/").then_some(path)
}

async fn active_paths(bus: &Bus) -> Result<Vec<OwnedObjectPath>, HostError> {
    let mut manager = bus.properties(PATH, SERVICE).await?;
    let mut paths: Vec<OwnedObjectPath> = take(&mut manager, "ActiveConnections")?;
    paths.truncate(MAX_ACTIVE);
    Ok(paths)
}

async fn read_profile(bus: &Bus, path: &OwnedObjectPath) -> Result<Profile, HostError> {
    let wire: Wire = bus.call(path, PROFILE, "GetSettings", &()).await?;
    let mut properties = bus.properties(path, PROFILE).await?;
    let flags: u32 = take(&mut properties, "Flags")?;
    Ok(Profile::new(Settings::new(wire), flags))
}

async fn addresses(
    bus: &Bus,
    path: OwnedObjectPath,
    interface: &str,
) -> Result<Vec<IpNet>, HostError> {
    let Some(path) = object(path) else {
        return Ok(Vec::new());
    };
    let mut properties = bus.properties(&path, interface).await?;
    let entries: Vec<Section> = take(&mut properties, "AddressData")?;
    Ok(entries
        .into_iter()
        .filter_map(|mut entry| {
            let address: String = take(&mut entry, "address").ok()?;
            let prefix: u32 = take(&mut entry, "prefix").ok()?;
            IpNet::new(address.parse::<IpAddr>().ok()?, u8::try_from(prefix).ok()?).ok()
        })
        .collect())
}

/// `None` for a connection that is not fully up, or has no device.
async fn read_active(bus: &Bus, path: &OwnedObjectPath) -> Result<Option<Active>, HostError> {
    let mut active = bus.properties(path, ACTIVE).await?;
    let state: u32 = take(&mut active, "State")?;
    let vpn: bool = take(&mut active, "Vpn")?;
    let devices: Vec<OwnedObjectPath> = take(&mut active, "Devices")?;
    let profile = object(take(&mut active, "Connection")?);
    let ([device], Some(profile)) = (devices.as_slice(), profile) else {
        return Ok(None);
    };
    if state != ACTIVATED || vpn {
        return Ok(None);
    }
    let profile = read_profile(bus, &profile).await?;
    let mut device = bus.properties(device, DEVICE).await?;
    let interface: String = take(&mut device, "IpInterface")?;
    let mut found = addresses(
        bus,
        take(&mut device, "Ip4Config")?,
        "org.freedesktop.NetworkManager.IP4Config",
    )
    .await?;
    found.extend(
        addresses(
            bus,
            take(&mut device, "Ip6Config")?,
            "org.freedesktop.NetworkManager.IP6Config",
        )
        .await?,
    );
    Ok(Some(Active {
        profile,
        interface,
        addresses: found,
    }))
}

async fn profile_path(bus: &Bus, id: &str) -> Result<OwnedObjectPath, HostError> {
    match bus
        .call(SETTINGS_PATH, SETTINGS, "GetConnectionByUuid", &(id,))
        .await
    {
        Ok(path) => Ok(path),
        Err(Failure::Refused(name)) if name.ends_with(".Settings.InvalidConnection") => {
            let mut manager = bus.properties(PATH, SERVICE).await?;
            // While it starts, it may not have read this one yet.
            if take::<bool>(&mut manager, "Startup")? {
                Err(HostError::Unavailable)
            } else {
                Err(HostError::Gone)
            }
        }
        Err(failure) => Err(failure.into()),
    }
}

/// Changes `fields` in the settings the device runs with, so that an edit
/// saved by another program but not yet in use stays unused. The version
/// makes NetworkManager refuse when those changed since they were read.
async fn reapply_device(
    bus: &Bus,
    device: &OwnedObjectPath,
    fields: &Fields,
) -> Result<(), Failure> {
    let (wire, version): (Wire, u64) = bus
        .call(device, DEVICE, "GetAppliedConnection", &(0u32,))
        .await?;
    let mut settings = Settings::new(wire);
    if fields.holds_in(&settings.fields()) {
        return Ok(());
    }
    settings.set(fields).ok_or(Failure::Unavailable)?;
    bus.call(
        device,
        DEVICE,
        "Reapply",
        &(settings.into_wire(), version, 0u32),
    )
    .await
}

impl Manager for NetworkManager {
    fn running(&self) -> Pending<'_, bool> {
        Box::pin(async { Self::bus().await.is_ok() })
    }

    fn active(&self) -> Pending<'_, Result<Vec<Active>, HostError>> {
        Box::pin(async {
            let bus = Self::bus().await?;
            let mut found = Vec::new();
            for path in active_paths(&bus).await? {
                // One that ends while it is read is no longer active.
                match read_active(&bus, &path).await {
                    Ok(active) => found.extend(active),
                    Err(HostError::Refused) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(found)
        })
    }

    fn profiles(&self) -> Pending<'_, Result<Vec<Profile>, HostError>> {
        Box::pin(async {
            let bus = Self::bus().await?;
            let paths: Vec<OwnedObjectPath> = bus
                .call(SETTINGS_PATH, SETTINGS, "ListConnections", &())
                .await?;
            let mut found = Vec::new();
            for path in paths.iter().take(MAX_PROFILES) {
                match read_profile(&bus, path).await {
                    Ok(profile) => found.push(profile),
                    Err(HostError::Refused) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(found)
        })
    }

    fn routing(&self) -> Pending<'_, serde_json::Value> {
        Box::pin(routing_dump())
    }

    fn profile<'a>(&'a self, id: &'a str) -> Pending<'a, Result<Profile, HostError>> {
        Box::pin(async move {
            let bus = Self::bus().await?;
            let path = profile_path(&bus, id).await?;
            read_profile(&bus, &path).await
        })
    }

    fn update<'a>(&'a self, id: &'a str, settings: Settings) -> Pending<'a, Result<(), HostError>> {
        Box::pin(async move {
            let bus = Self::bus().await?;
            let path = profile_path(&bus, id).await?;
            Ok(bus
                .call(&path, PROFILE, "Update", &(settings.into_wire(),))
                .await?)
        })
    }

    fn reapply<'a>(
        &'a self,
        id: &'a str,
        fields: &'a Fields,
    ) -> Pending<'a, Result<(), HostError>> {
        Box::pin(async move {
            let bus = Self::bus().await?;
            for path in active_paths(&bus).await? {
                let Ok(mut active) = bus.properties(&path, ACTIVE).await else {
                    continue;
                };
                if take::<String>(&mut active, "Uuid")? != id {
                    continue;
                }
                // One that is still coming up may run with the settings from
                // before; the caller tries again.
                if take::<u32>(&mut active, "State")? < ACTIVATED {
                    return Err(HostError::Unavailable);
                }
                for device in take::<Vec<OwnedObjectPath>>(&mut active, "Devices")? {
                    match reapply_device(&bus, &device, fields).await {
                        Err(Failure::Refused(name)) if name.ends_with(".VersionIdMismatch") => {
                            reapply_device(&bus, &device, fields).await?;
                        }
                        result => result?,
                    }
                }
            }
            Ok(())
        })
    }
}

/// Routes and rules as `ip` prints them; `null` for what it cannot.
async fn routing_dump() -> serde_json::Value {
    let mut dump = serde_json::Map::new();
    let ip = trusted_program(&["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"]).ok();
    for (name, args) in [
        (
            "routes4",
            &["-json", "-4", "route", "show", "table", "all"][..],
        ),
        ("routes6", &["-json", "-6", "route", "show", "table", "all"]),
        ("rules4", &["-json", "-4", "rule", "show"]),
        ("rules6", &["-json", "-6", "rule", "show"]),
    ] {
        let mut value = serde_json::Value::Null;
        if let Some(ip) = &ip {
            let (_never, uncancelled) = watch::channel(false);
            let limit = Duration::from_secs(1);
            if let Ok(output) =
                run_helper_bounded(ip, args, None, uncancelled, limit, ROUTING_LIMIT).await
            {
                value = serde_json::from_slice(&output).unwrap_or_default();
            }
        }
        dump.insert(name.to_owned(), value);
    }
    dump.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::zvariant::Value;

    #[test]
    fn a_connection_in_memory_or_of_another_program_is_never_edited() {
        let wifi = || {
            let value = OwnedValue::try_from(Value::from("802-11-wireless")).unwrap();
            let connection = Section::from([("type".to_owned(), value)]);
            Settings::new(Wire::from([("connection".to_owned(), connection)]))
        };
        // 0x2 comes with 0x1: NetworkManager made the connection itself.
        for (flags, origin) in [
            (0x0, Origin::Disk),
            (0x1, Origin::Memory),
            (0x3, Origin::Memory),
            (0x4, Origin::Program),
            (0x5, Origin::Program),
            (0x8, Origin::Program),
            (0xf, Origin::Program),
        ] {
            let profile = Profile::new(wifi(), flags);
            assert_eq!(profile.origin, origin, "{flags:#x}");
            assert_eq!(profile.editable(), flags == 0, "{flags:#x}");
        }
    }

    #[test]
    fn interfaces_of_other_programs_are_left_to_them() {
        for name in [
            "mvpn0123",
            "mvpp0123",
            "tailscale0",
            "sdwan0",
            "docker0",
            "br-0123456789ab",
            "virbr0",
        ] {
            assert!(belongs_to_a_program(name), "{name}");
        }
        for name in ["eth0", "wlp2s0", "br0", "br-lan", "wwan0"] {
            assert!(!belongs_to_a_program(name), "{name}");
        }
    }
}

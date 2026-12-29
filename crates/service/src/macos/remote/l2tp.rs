//! L2TP/IPsec through a System Configuration service, as System Settings
//! creates one, started with the session's credentials as user options.
//! UNVERIFIED on a real Mac: see the module root.
//!
//! The service is ours by name ([`L2TP_SERVICE_NAME`]) and by the ID kept in
//! the leftovers record. It is never primary (`OverridePrimary = 0`): the
//! controller routes the selection and publishes DNS itself. Credentials and
//! the shared secret go only into `SCNetworkConnectionStart`'s user options,
//! never into the preferences file.
//!
//! System Configuration objects are not `Send`; they are made and released
//! inside one call, except the connection, which lives on the controller's
//! single thread. It is started with `linger` off, so macOS stops the link
//! when the connection is released or the controller dies.
use super::{
    super::dynamic_store::{self, Value},
    ipsec,
};
use crate::remote_access_macos::{
    self as plan, Dictionary, L2TP_SERVICE_NAME, Setting, plain_service_id,
};
use core_foundation::{
    array::CFArray,
    base::{CFRelease, CFType, CFTypeRef, TCFType},
    dictionary::CFDictionary,
    number::CFNumber,
    string::{CFString, CFStringRef},
};
use mastervpn_core::connection::model::FailureCode;
use std::{
    ffi::c_void,
    io,
    net::{IpAddr, Ipv4Addr},
    ptr,
    time::{Duration, Instant},
};
use system_configuration::sys::{
    network_configuration::{
        SCNetworkConnectionCopyExtendedStatus, SCNetworkConnectionCopyStatistics,
        SCNetworkConnectionCreateWithServiceID, SCNetworkConnectionGetStatus,
        SCNetworkConnectionStart, SCNetworkConnectionStop, SCNetworkInterfaceCreateWithInterface,
        SCNetworkInterfaceSetConfiguration, SCNetworkInterfaceSetExtendedConfiguration,
        SCNetworkProtocolSetConfiguration, SCNetworkProtocolSetEnabled,
        SCNetworkServiceAddProtocolType, SCNetworkServiceCopyAll, SCNetworkServiceCopyProtocol,
        SCNetworkServiceCreate, SCNetworkServiceEstablishDefaultConfiguration,
        SCNetworkServiceGetInterface, SCNetworkServiceGetName, SCNetworkServiceGetServiceID,
        SCNetworkServiceRemove, SCNetworkServiceSetName, SCNetworkSetAddService,
        SCNetworkSetCopyCurrent, kSCNetworkInterfaceIPv4, kSCNetworkInterfaceTypeL2TP,
        kSCNetworkInterfaceTypePPP,
    },
    preferences::{
        SCPreferencesApplyChanges, SCPreferencesCommitChanges, SCPreferencesCreate,
        SCPreferencesLock, SCPreferencesUnlock,
    },
};

/// `SCNetworkConnectionStatus` values.
const DISCONNECTED: i32 = 0;
const CONNECTING: i32 = 1;
const CONNECTED: i32 = 2;
const DISCONNECTING: i32 = 3;
/// A just-started service may still read disconnected for a moment.
const START_GRACE: Duration = Duration::from_secs(5);

/// A Core Foundation object this code created or copied: released on drop.
struct Owned(CFTypeRef);

impl Owned {
    fn new(reference: *const c_void) -> io::Result<Self> {
        if reference.is_null() {
            Err(io::Error::other("System Configuration returned nothing."))
        } else {
            Ok(Self(reference))
        }
    }
    fn get(&self) -> *const c_void {
        self.0
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the reference came from a Create or Copy call and is
        // released exactly once.
        unsafe { CFRelease(self.0) }
    }
}

fn refused(call: &str) -> io::Error {
    io::Error::other(format!("System Configuration refused {call}."))
}

fn check(ok: u8, call: &str) -> io::Result<()> {
    if ok != 0 { Ok(()) } else { Err(refused(call)) }
}

/// A borrowed CFString's text.
fn text_of(reference: CFStringRef) -> Option<String> {
    if reference.is_null() {
        return None;
    }
    // SAFETY: a non-null CFString owned by the object it was read from, which
    // outlives this call; the get rule retains it for the wrapper.
    Some(unsafe { CFString::wrap_under_get_rule(reference) }.to_string())
}

/// Core Foundation's copy of a password or shared secret is freed without
/// being wiped, and macOS passes it on to the processes that make the
/// connection. Nothing here can change either.
fn to_cf(setting: &Setting) -> CFType {
    match setting {
        Setting::Text(text) => CFString::new(text).as_CFType(),
        Setting::Number(number) => CFNumber::from(*number).as_CFType(),
        Setting::Texts(items) => CFArray::from_CFTypes(
            &items
                .iter()
                .map(|item| CFString::new(item).as_CFType())
                .collect::<Vec<_>>(),
        )
        .as_CFType(),
    }
}

fn dictionary(entries: &Dictionary) -> CFDictionary {
    let pairs: Vec<(CFString, CFType)> = entries
        .iter()
        .map(|(key, value)| (CFString::new(key), to_cf(value)))
        .collect();
    CFDictionary::from_CFType_pairs(&pairs).into_untyped()
}

/// Another program, such as System Settings, may hold the network preferences:
/// 5 seconds of tries.
const LOCK_TRIES: u32 = 20;
const LOCK_PAUSE: Duration = Duration::from_millis(250);

/// The system's network preferences, locked while held: never across a wait.
struct Preferences(Owned);

impl Preferences {
    /// Runs `work` on them once they are free.
    async fn with<T>(work: impl FnOnce(&Self) -> io::Result<T>) -> io::Result<T> {
        for _ in 1..LOCK_TRIES {
            if let Ok(preferences) = Self::open() {
                return work(&preferences);
            }
            tokio::time::sleep(LOCK_PAUSE).await;
        }
        work(&Self::open()?)
    }

    /// Fails at once while another program holds the lock. New each time, so
    /// that they hold what that program changed.
    fn open() -> io::Result<Self> {
        let name = CFString::new("mastervpn");
        // SAFETY: a null allocator and preferences ID select the defaults.
        let prefs = Owned::new(unsafe {
            SCPreferencesCreate(ptr::null(), name.as_concrete_TypeRef(), ptr::null())
        })?;
        // SAFETY: `prefs` is a live SCPreferences.
        check(unsafe { SCPreferencesLock(prefs.get(), 0) }, "the lock")?;
        Ok(Self(prefs))
    }

    fn commit(&self) -> io::Result<()> {
        // SAFETY: the preferences are live and locked.
        check(
            unsafe { SCPreferencesCommitChanges(self.0.get()) },
            "a commit",
        )?;
        // SAFETY: as above.
        check(
            unsafe { SCPreferencesApplyChanges(self.0.get()) },
            "an apply",
        )
    }

    /// Our services: those named ours or listed in `ids`.
    fn remove_ours(&self, ids: &[String]) -> io::Result<bool> {
        // SAFETY: the preferences are live; the array is copied (+1).
        let all = Owned::new(unsafe { SCNetworkServiceCopyAll(self.0.get()) }.cast())?;
        // SAFETY: SCNetworkServiceCopyAll returns a CFArray of services.
        let services: CFArray<CFType> = unsafe { CFArray::wrap_under_get_rule(all.get().cast()) };
        let mut removed = false;
        for service in services.iter() {
            let service = service.as_CFTypeRef();
            // SAFETY: each item is a live SCNetworkService of the array.
            let (id, name) = unsafe {
                (
                    text_of(SCNetworkServiceGetServiceID(service)),
                    text_of(SCNetworkServiceGetName(service)),
                )
            };
            let ours = name.as_deref() == Some(L2TP_SERVICE_NAME)
                || id.as_ref().is_some_and(|id| ids.contains(id));
            if !ours {
                continue;
            }
            if let Some(id) = &id {
                // A connected service is stopped before it is removed.
                if let Ok(connection) = Connection::open(id) {
                    connection.stop();
                }
            }
            // SAFETY: as above; removal edits the locked preferences.
            check(unsafe { SCNetworkServiceRemove(service) }, "a removal")?;
            removed = true;
        }
        Ok(removed)
    }
}

impl Drop for Preferences {
    fn drop(&mut self) {
        // SAFETY: the preferences are live and were locked by `open`.
        unsafe { SCPreferencesUnlock(self.0.get()) };
    }
}

/// Removes our L2TP services: `ids` and any with our name. Removing what is
/// already gone is success.
pub(in crate::macos) async fn remove_services(ids: &[String]) -> io::Result<()> {
    Preferences::with(|preferences| {
        if preferences.remove_ours(ids)? {
            preferences.commit()?;
        }
        Ok(())
    })
    .await
}

/// Creates the service in the current set and returns its ID. `record` is
/// called with the ID before the change is committed.
fn create_service(
    preferences: &Preferences,
    server: Ipv4Addr,
    mtu: Option<u16>,
    record: impl FnOnce(&str) -> io::Result<()>,
) -> io::Result<String> {
    preferences.remove_ours(&[])?;
    let prefs = preferences.0.get();
    // SAFETY: constant interface and type references from the framework.
    let l2tp = Owned::new(unsafe {
        SCNetworkInterfaceCreateWithInterface(kSCNetworkInterfaceIPv4, kSCNetworkInterfaceTypeL2TP)
    })?;
    // SAFETY: `l2tp` is a live interface.
    let ppp = Owned::new(unsafe {
        SCNetworkInterfaceCreateWithInterface(l2tp.get(), kSCNetworkInterfaceTypePPP)
    })?;
    // SAFETY: live preferences and interface.
    let service = Owned::new(unsafe { SCNetworkServiceCreate(prefs, ppp.get()) })?;
    let name = CFString::new(L2TP_SERVICE_NAME);
    // SAFETY: a live service and string.
    check(
        unsafe { SCNetworkServiceSetName(service.get(), name.as_concrete_TypeRef()) },
        "the service name",
    )?;
    // SAFETY: a live service.
    check(
        unsafe { SCNetworkServiceEstablishDefaultConfiguration(service.get()) },
        "the default configuration",
    )?;
    // SAFETY: the service's own interface, owned by the service.
    let interface = unsafe { SCNetworkServiceGetInterface(service.get()) };
    if interface.is_null() {
        return Err(refused("the interface"));
    }
    let ppp_settings = dictionary(&plan::ppp_configuration(server, mtu));
    // SAFETY: a live interface and dictionary.
    check(
        unsafe {
            SCNetworkInterfaceSetConfiguration(interface, ppp_settings.as_concrete_TypeRef())
        },
        "the PPP settings",
    )?;
    let ipsec = dictionary(&plan::ipsec_configuration());
    let ipsec_type = CFString::new("IPSec");
    // SAFETY: a live interface, string and dictionary.
    check(
        unsafe {
            SCNetworkInterfaceSetExtendedConfiguration(
                interface,
                ipsec_type.as_concrete_TypeRef(),
                ipsec.as_concrete_TypeRef(),
            )
        },
        "the IPsec settings",
    )?;
    let ipv4_type = CFString::new("IPv4");
    // SAFETY: a live service; the protocol is copied (+1).
    let mut ipv4 =
        unsafe { SCNetworkServiceCopyProtocol(service.get(), ipv4_type.as_concrete_TypeRef()) };
    if ipv4.is_null() {
        // SAFETY: a live service and string.
        check(
            unsafe {
                SCNetworkServiceAddProtocolType(service.get(), ipv4_type.as_concrete_TypeRef())
            },
            "IPv4",
        )?;
        // SAFETY: as above.
        ipv4 =
            unsafe { SCNetworkServiceCopyProtocol(service.get(), ipv4_type.as_concrete_TypeRef()) };
    }
    let ipv4 = Owned::new(ipv4)?;
    let ipv4_settings = dictionary(&plan::ipv4_configuration());
    // SAFETY: a live protocol and dictionary.
    check(
        unsafe {
            SCNetworkProtocolSetConfiguration(ipv4.get(), ipv4_settings.as_concrete_TypeRef())
        },
        "the IPv4 settings",
    )?;
    // L2TP carries IPv4 only.
    let ipv6_type = CFString::new("IPv6");
    // SAFETY: a live service; the protocol, when present, is copied (+1).
    let ipv6 =
        unsafe { SCNetworkServiceCopyProtocol(service.get(), ipv6_type.as_concrete_TypeRef()) };
    if let Ok(ipv6) = Owned::new(ipv6) {
        // SAFETY: a live protocol.
        check(
            unsafe { SCNetworkProtocolSetEnabled(ipv6.get(), 0) },
            "IPv6 off",
        )?;
    }
    // SAFETY: live preferences; the set is copied (+1).
    let set = Owned::new(unsafe { SCNetworkSetCopyCurrent(prefs) })?;
    // SAFETY: a live set and service.
    check(
        unsafe { SCNetworkSetAddService(set.get(), service.get()) },
        "the service set",
    )?;
    // SAFETY: a live service.
    let id = text_of(unsafe { SCNetworkServiceGetServiceID(service.get()) })
        .filter(|id| plain_service_id(id))
        .ok_or_else(|| refused("the service ID"))?;
    record(&id)?;
    preferences.commit()?;
    Ok(id)
}

/// A connection to one service.
struct Connection(Owned);

impl Connection {
    fn open(id: &str) -> io::Result<Self> {
        let id = CFString::new(id);
        // SAFETY: no callback and no context: status is read on demand.
        Ok(Self(Owned::new(unsafe {
            SCNetworkConnectionCreateWithServiceID(
                ptr::null(),
                id.as_concrete_TypeRef(),
                None,
                ptr::null_mut(),
            )
        })?))
    }

    fn start(&self, options: &[(&'static str, Dictionary)]) -> io::Result<()> {
        let pairs: Vec<(CFString, CFType)> = options
            .iter()
            .map(|(key, entries)| (CFString::new(key), dictionary(entries).as_CFType()))
            .collect();
        let options = CFDictionary::from_CFType_pairs(&pairs);
        // SAFETY: a live connection and dictionary; linger off.
        check(
            unsafe { SCNetworkConnectionStart(self.0.get(), options.as_concrete_TypeRef(), 0) },
            "the connection start",
        )
    }

    fn status(&self) -> i32 {
        // SAFETY: a live connection.
        unsafe { SCNetworkConnectionGetStatus(self.0.get()) }
    }

    /// A copied dictionary as a plain value.
    fn copied(reference: *const c_void) -> Option<Value> {
        let owned = Owned::new(reference).ok()?;
        // SAFETY: a live CF object; the get rule adds the wrapper's retain.
        dynamic_store::value_of(&unsafe { CFType::wrap_under_get_rule(owned.get()) })
    }

    fn extended_status(&self) -> Option<Value> {
        // SAFETY: a live connection; the dictionary is copied (+1).
        Self::copied(unsafe { SCNetworkConnectionCopyExtendedStatus(self.0.get()) }.cast())
    }

    fn statistics(&self) -> Option<Value> {
        // SAFETY: as above.
        Self::copied(unsafe { SCNetworkConnectionCopyStatistics(self.0.get()) }.cast())
    }

    fn stop(&self) {
        // SAFETY: a live connection; forced, whoever else uses it.
        unsafe { SCNetworkConnectionStop(self.0.get(), 1) };
    }
}

fn number(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(number) => Some(*number),
        _ => None,
    }
}

/// The link the service brought up.
pub(in crate::macos) struct Up {
    pub interface: String,
    pub addresses: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
}

fn addresses(value: Option<&Value>) -> Vec<IpAddr> {
    value
        .map(Value::items)
        .unwrap_or_default()
        .iter()
        .filter_map(|item| match item {
            Value::Text(text) => text.parse().ok(),
            _ => None,
        })
        .collect()
}

/// One session's L2TP service and its connection.
pub(in crate::macos) struct L2tp {
    pub id: String,
    server: Ipv4Addr,
    connection: Option<Connection>,
    started: Instant,
    active: bool,
    up: bool,
}

impl L2tp {
    /// Creates the service; `record` saves its ID before it is committed.
    pub async fn create(
        server: Ipv4Addr,
        mtu: Option<u16>,
        record: impl FnOnce(&str) -> io::Result<()>,
    ) -> io::Result<Self> {
        let id = Preferences::with(|preferences| create_service(preferences, server, mtu, record))
            .await?;
        Ok(Self {
            id,
            server,
            connection: None,
            started: Instant::now(),
            active: false,
            up: false,
        })
    }

    pub fn start(&mut self, username: &str, password: &str, psk: &str) -> io::Result<()> {
        let connection = Connection::open(&self.id)?;
        connection.start(&plan::user_options(username, password, psk))?;
        self.connection = Some(connection);
        self.started = Instant::now();
        Ok(())
    }

    /// The link once connected; `None` while connecting. A fall back to
    /// disconnected is the failure the extended status names, or, once the
    /// link was up, a transport failure.
    pub fn poll(&mut self) -> Result<Option<Up>, FailureCode> {
        let connection = self.connection.as_ref().ok_or(FailureCode::EngineFailed)?;
        match connection.status() {
            CONNECTED => {
                self.active = true;
                let state = |entity: &str| {
                    dynamic_store::get(&format!("State:/Network/Service/{}/{entity}", self.id))
                        .ok()
                        .flatten()
                };
                let Some(ipv4) = state("IPv4") else {
                    return if self.up {
                        Err(FailureCode::Transport)
                    } else {
                        Ok(None)
                    };
                };
                let interface = match ipv4.get("InterfaceName") {
                    Some(Value::Text(name)) if plan::is_ppp(name) => name.clone(),
                    _ => return Ok(None),
                };
                let addresses: Vec<IpAddr> = addresses(ipv4.get("Addresses"))
                    .into_iter()
                    .filter(IpAddr::is_ipv4)
                    .collect();
                if addresses.is_empty() {
                    return Ok(None);
                }
                let dns = state("DNS")
                    .map(|dns| addresses_of_dns(&dns))
                    .unwrap_or_default();
                if !self.up {
                    self.check_ipsec()?;
                }
                self.up = true;
                Ok(Some(Up {
                    interface,
                    addresses,
                    dns,
                }))
            }
            CONNECTING | DISCONNECTING => {
                self.active = true;
                if self.up {
                    Err(FailureCode::Transport)
                } else {
                    Ok(None)
                }
            }
            DISCONNECTED => {
                if self.up {
                    return Err(FailureCode::Transport);
                }
                if !self.active && self.started.elapsed() < START_GRACE {
                    return Ok(None);
                }
                let status = connection.extended_status();
                let ppp = status.as_ref().and_then(|status| status.get("PPP"));
                let ipsec = status.as_ref().and_then(|status| status.get("IPSec"));
                let last = number(ppp.and_then(|ppp| ppp.get("LastCause")));
                let device = number(ppp.and_then(|ppp| ppp.get("DeviceLastCause")))
                    .filter(|&cause| cause != 0)
                    .or_else(|| number(ipsec.and_then(|ipsec| ipsec.get("LastCause"))));
                crate::log_warn!(
                    "engine",
                    "The L2TP service disconnected (PPP cause {last:?}, device cause {device:?})."
                );
                Err(plan::l2tp_failure(last, device))
            }
            _ => Err(FailureCode::EngineFailed),
        }
    }

    /// The service reports a connection, not that IPsec protects it, so the
    /// associations are looked for before anything uses the link.
    fn check_ipsec(&self) -> Result<(), FailureCode> {
        match ipsec::protects(self.server) {
            Ok(true) => Ok(()),
            Ok(false) => {
                crate::log_error!(
                    "engine",
                    "L2TP connected, but no IPsec association encrypts it."
                );
                Err(FailureCode::PolicyVerificationFailed)
            }
            Err(error) => {
                crate::log_error!("engine", "Reading the IPsec associations failed: {error}");
                Err(FailureCode::PolicyVerificationFailed)
            }
        }
    }

    /// PPP's byte counters (received, sent).
    pub fn counters(&self) -> Option<(u64, u64)> {
        let statistics = self.connection.as_ref()?.statistics()?;
        let ppp = statistics.get("PPP")?;
        let read = |key: &str| number(ppp.get(key)).and_then(|n| u64::try_from(n).ok());
        Some((read("BytesIn")?, read("BytesOut")?))
    }

    /// Stops the connection and removes the service.
    pub async fn stop(&mut self) -> io::Result<()> {
        if let Some(connection) = self.connection.take() {
            connection.stop();
        }
        remove_services(std::slice::from_ref(&self.id)).await
    }
}

fn addresses_of_dns(dns: &Value) -> Vec<IpAddr> {
    addresses(dns.get("ServerAddresses"))
}

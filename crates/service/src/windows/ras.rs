//! Remote Access Service calls for the IKEv2, L2TP, PPTP and SSTP engine
//! ([`super::remote`]), and the hosts-file pin.
//!
//! The service keeps one private phonebook, `%ProgramData%\MasterVPN\ras\
//! session.pbk`, with one entry, [`plan::ENTRY`]. It is written afresh for
//! every attempt and deleted at cleanup, with the entry's pre-shared key.
//! Connections are found again after a restart by that phonebook's path
//! (`RasEnumConnectionsW`), never by entry name alone. The interface of the
//! one that was dialled is told by its handle and that path ([`Dial::entry_guid`]).
use super::public_files;
use crate::{
    hosts_windows::{self, HostsFile, patiently},
    remote_access_windows::{self as plan, AdapterView, EntryPlan, flags, hresult},
};
use mastervpn_ipc::ras_connections;
use std::{
    ffi::c_void,
    fs, io, mem,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    ptr,
    sync::{
        Mutex,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{self, ERROR_BUFFER_OVERFLOW, ERROR_INVALID_HANDLE, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IF_TYPE_PPP,
            IP_ADAPTER_ADDRESSES_LH,
        },
        Ndis::{IfOperStatusUp, NET_LUID_LH},
        Rras::{
            ERROR_BUFFER_TOO_SMALL, ET_RequireMax, HRASCONN, PROJECTION_INFO_TYPE_IKEv2,
            PROJECTION_INFO_TYPE_PPP, RAS_PROJECTION_INFO, RAS_STATS, RASAPIVERSION_601,
            RASCM_PreSharedKey, RASCONNSTATE, RASCONNSTATUSW, RASCREDENTIALSW,
            RASCS_PasswordExpired, RASCS_RetryAuthentication, RASDEVINFOW, RASDIALPARAMSW,
            RASENTRYW, RASEO_RemoteDefaultGateway, RASEO_RequireDataEncryption, RASEO_RequireEAP,
            RASEO_RequireMsCHAP2, RASEO2_DisableClassBasedStaticRoute,
            RASEO2_DisableIKENameEkuCheck, RASEO2_DisableMobility, RASEO2_DisableNbtOverIP,
            RASEO2_DontNegotiateMultilink, RASEO2_DontUseRasCredentials, RASEO2_IPv4ExplicitMetric,
            RASEO2_IPv6ExplicitMetric, RASEO2_IPv6RemoteDefaultGateway, RASEO2_UsePreSharedKey,
            RASET_Vpn, RASFP_Ppp, RASIDS_Disabled, RASNP_Ip, RASNP_Ipv6, RasDeleteEntryW, RasDialW,
            RasEnumDevicesW, RasGetConnectStatusW, RasGetConnectionStatistics,
            RasGetProjectionInfoEx, RasHangUpW, RasSetCredentialsW, RasSetEntryPropertiesW,
            VS_Ikev2Only, VS_L2tpOnly, VS_PptpOnly, VS_SstpOnly,
        },
    },
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6},
};
use zeroize::Zeroize;

// The pure plan's copies of ras.h must match the bindings.
const _: () = {
    assert!(flags::RASEO_REMOTE_DEFAULT_GATEWAY == RASEO_RemoteDefaultGateway);
    assert!(flags::RASEO_REQUIRE_DATA_ENCRYPTION == RASEO_RequireDataEncryption);
    assert!(flags::RASEO_REQUIRE_EAP == RASEO_RequireEAP);
    assert!(flags::RASEO_REQUIRE_MSCHAP2 == RASEO_RequireMsCHAP2);
    assert!(flags::RASEO2_DONT_NEGOTIATE_MULTILINK == RASEO2_DontNegotiateMultilink);
    assert!(flags::RASEO2_DONT_USE_RAS_CREDENTIALS == RASEO2_DontUseRasCredentials);
    assert!(flags::RASEO2_USE_PRE_SHARED_KEY == RASEO2_UsePreSharedKey);
    assert!(flags::RASEO2_DISABLE_NBT_OVER_IP == RASEO2_DisableNbtOverIP);
    assert!(flags::RASEO2_IPV6_REMOTE_DEFAULT_GATEWAY == RASEO2_IPv6RemoteDefaultGateway);
    assert!(flags::RASEO2_IPV4_EXPLICIT_METRIC == RASEO2_IPv4ExplicitMetric);
    assert!(flags::RASEO2_IPV6_EXPLICIT_METRIC == RASEO2_IPv6ExplicitMetric);
    assert!(flags::RASEO2_DISABLE_IKE_NAME_EKU_CHECK == RASEO2_DisableIKENameEkuCheck);
    assert!(flags::RASEO2_DISABLE_CLASS_BASED_STATIC_ROUTE == RASEO2_DisableClassBasedStaticRoute);
    assert!(flags::RASEO2_DISABLE_MOBILITY == RASEO2_DisableMobility);
    assert!(flags::VS_PPTP_ONLY == VS_PptpOnly);
    assert!(flags::VS_L2TP_ONLY == VS_L2tpOnly);
    assert!(flags::VS_SSTP_ONLY == VS_SstpOnly);
    assert!(flags::VS_IKEV2_ONLY == VS_Ikev2Only);
    assert!(flags::ET_REQUIRE_MAX == ET_RequireMax);
    assert!(flags::RASNP_IP == RASNP_Ip);
    assert!(flags::RASNP_IPV6 == RASNP_Ipv6);
    assert!(flags::RASCS_RETRY_AUTHENTICATION == RASCS_RetryAuthentication);
    assert!(flags::RASCS_PASSWORD_EXPIRED == RASCS_PasswordExpired);
};

// And its copies of winerror.h.
const _: () = {
    assert!(hresult::CERT_E_UNTRUSTEDROOT == Foundation::CERT_E_UNTRUSTEDROOT as u32);
    assert!(hresult::CERT_E_CN_NO_MATCH == Foundation::CERT_E_CN_NO_MATCH as u32);
    assert!(hresult::CERT_E_EXPIRED == Foundation::CERT_E_EXPIRED as u32);
    assert!(hresult::CERT_E_CHAINING == Foundation::CERT_E_CHAINING as u32);
    assert!(hresult::CERT_E_WRONG_USAGE == Foundation::CERT_E_WRONG_USAGE as u32);
    assert!(hresult::CERT_E_REVOKED == Foundation::CERT_E_REVOKED as u32);
    assert!(hresult::CRYPT_E_REVOKED == Foundation::CRYPT_E_REVOKED as u32);
    assert!(hresult::CRYPT_E_NO_REVOCATION_CHECK == Foundation::CRYPT_E_NO_REVOCATION_CHECK as u32);
    assert!(hresult::CRYPT_E_REVOCATION_OFFLINE == Foundation::CRYPT_E_REVOCATION_OFFLINE as u32);
    assert!(hresult::SEC_E_UNTRUSTED_ROOT == Foundation::SEC_E_UNTRUSTED_ROOT as u32);
    assert!(hresult::SEC_E_WRONG_PRINCIPAL == Foundation::SEC_E_WRONG_PRINCIPAL as u32);
    assert!(hresult::SEC_E_CERT_EXPIRED == Foundation::SEC_E_CERT_EXPIRED as u32);
    assert!(hresult::WININET_E_DECODING_FAILED == Foundation::WININET_E_DECODING_FAILED as u32);
    assert!(hresult::WININET_E_NAME_NOT_RESOLVED == Foundation::WININET_E_NAME_NOT_RESOLVED as u32);
    assert!(hresult::WININET_E_TIMEOUT == Foundation::WININET_E_TIMEOUT as u32);
    assert!(hresult::WININET_E_CANNOT_CONNECT == Foundation::WININET_E_CANNOT_CONNECT as u32);
    assert!(
        hresult::WININET_E_CONNECTION_ABORTED == Foundation::WININET_E_CONNECTION_ABORTED as u32
    );
    assert!(hresult::WININET_E_CONNECTION_RESET == Foundation::WININET_E_CONNECTION_RESET as u32);
    assert!(hresult::CONNECTION_REFUSED == 0x8007_0000 | Foundation::ERROR_CONNECTION_REFUSED);
};

/// `ERROR_CANNOT_OPEN_PHONEBOOK`, `ERROR_CANNOT_FIND_PHONEBOOK_ENTRY`.
const CANNOT_OPEN_PHONEBOOK: u32 = 621;
const CANNOT_FIND_ENTRY: u32 = 623;
/// `RasDialW`'s notifier type for a `RasDialFunc2` callback.
const NOTIFIER_FUNC2: u32 = 2;

fn check(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// Copies `text` into a fixed, NUL-terminated field; refuses what does not fit.
fn put<const N: usize>(field: &mut [u16; N], text: &str) -> io::Result<()> {
    let mut length = 0;
    for unit in text.encode_utf16() {
        if length + 1 >= N {
            field.zeroize();
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        field[length] = unit;
        length += 1;
    }
    field[length] = 0;
    Ok(())
}

fn read(field: &[u16]) -> String {
    let end = field
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(field.len());
    String::from_utf16_lossy(&field[..end])
}

/// `%ProgramData%\MasterVPN\ras\session.pbk`, inside the service's protected
/// directory.
pub fn phonebook() -> PathBuf {
    super::store::directory_path()
        .join("ras")
        .join("session.pbk")
}

/// The VPN devices RAS offers, as (type, name).
fn devices() -> Vec<(String, String)> {
    let mut count = 0u32;
    let mut size = mem::size_of::<RASDEVINFOW>() as u32;
    for _ in 0..3 {
        let entries = (size as usize)
            .div_ceil(mem::size_of::<RASDEVINFOW>())
            .max(1);
        // SAFETY: an all-zero RASDEVINFOW is valid; the first carries dwSize.
        let mut list: Vec<RASDEVINFOW> = vec![unsafe { mem::zeroed() }; entries];
        list[0].dwSize = mem::size_of::<RASDEVINFOW>() as u32;
        size = (entries * mem::size_of::<RASDEVINFOW>()) as u32;
        // SAFETY: `list` holds `size` bytes.
        match unsafe { RasEnumDevicesW(list.as_mut_ptr(), &mut size, &mut count) } {
            NO_ERROR => {
                return list
                    .iter()
                    .take(count as usize)
                    .map(|device| (read(&device.szDeviceType), read(&device.szDeviceName)))
                    .collect();
            }
            ERROR_BUFFER_TOO_SMALL => continue,
            _ => break,
        }
    }
    Vec::new()
}

/// Writes the phonebook with its one entry, replacing any earlier one.
pub fn write_entry(phonebook: &Path, entry: &EntryPlan) -> io::Result<()> {
    if let Some(directory) = phonebook.parent() {
        fs::create_dir_all(directory)?;
    }
    // SAFETY: an all-zero RASENTRYW is valid; the fields below are set.
    let mut row: RASENTRYW = unsafe { mem::zeroed() };
    row.dwSize = mem::size_of::<RASENTRYW>() as u32;
    row.dwType = RASET_Vpn;
    row.dwfOptions = entry.options;
    row.dwfOptions2 = entry.options2;
    row.dwVpnStrategy = entry.strategy;
    row.dwEncryptionType = entry.encryption;
    row.dwCustomAuthKey = entry.eap_type;
    row.dwfNetProtocols = entry.protocols;
    row.dwFramingProtocol = RASFP_Ppp;
    row.dwIdleDisconnectSeconds = RASIDS_Disabled;
    row.dwRedialCount = 0;
    row.dwIPv4InterfaceMetric = plan::METRIC;
    row.dwIPv6InterfaceMetric = plan::METRIC;
    put(&mut row.szLocalPhoneNumber, &entry.phone)?;
    put(&mut row.szDeviceType, "vpn")?;
    let devices = devices();
    if let Some(index) = plan::device_for(entry, &devices) {
        put(&mut row.szDeviceName, &devices[index].1)?;
    }
    let path = wide_path(phonebook);
    let name = wide(plan::ENTRY);
    // SAFETY: NUL-terminated strings; `row` is fully initialised with its size.
    check(unsafe {
        RasSetEntryPropertiesW(
            path.as_ptr(),
            name.as_ptr(),
            &row,
            row.dwSize,
            ptr::null(),
            0,
        )
    })
}

/// Stores L2TP's pre-shared key with the entry.
pub fn set_psk(phonebook: &Path, psk: &str) -> io::Result<()> {
    // SAFETY: an all-zero RASCREDENTIALSW is valid.
    let mut credentials: RASCREDENTIALSW = unsafe { mem::zeroed() };
    credentials.dwSize = mem::size_of::<RASCREDENTIALSW>() as u32;
    credentials.dwMask = RASCM_PreSharedKey;
    put(&mut credentials.szPassword, psk)?;
    let path = wide_path(phonebook);
    let name = wide(plan::ENTRY);
    // SAFETY: valid strings and structure.
    let code = unsafe { RasSetCredentialsW(path.as_ptr(), name.as_ptr(), &credentials, 0) };
    credentials.szPassword.zeroize();
    check(code)
}

/// Removes the entry's pre-shared key, the entry and the phonebook. Absent
/// pieces are not an error.
pub fn delete_phonebook(phonebook: &Path) -> io::Result<()> {
    let path = wide_path(phonebook);
    let name = wide(plan::ENTRY);
    // SAFETY: an all-zero RASCREDENTIALSW is valid; only the mask is set.
    let mut credentials: RASCREDENTIALSW = unsafe { mem::zeroed() };
    credentials.dwSize = mem::size_of::<RASCREDENTIALSW>() as u32;
    credentials.dwMask = RASCM_PreSharedKey;
    if phonebook.exists() {
        // SAFETY: valid strings and structure; TRUE clears the key.
        match unsafe { RasSetCredentialsW(path.as_ptr(), name.as_ptr(), &credentials, 1) } {
            NO_ERROR | CANNOT_OPEN_PHONEBOOK | CANNOT_FIND_ENTRY => {}
            code => check(code)?,
        }
        // SAFETY: valid strings.
        match unsafe { RasDeleteEntryW(path.as_ptr(), name.as_ptr()) } {
            NO_ERROR | CANNOT_OPEN_PHONEBOOK | CANNOT_FIND_ENTRY => {}
            code => check(code)?,
        }
    }
    match fs::remove_file(phonebook) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// The last error `RasDialFunc2` reported, tagged with its dial's number.
static DIAL_ERROR: AtomicU64 = AtomicU64::new(0);
static DIAL_NUMBER: AtomicU32 = AtomicU32::new(0);

/// Runs on a RAS thread for each state change of an asynchronous dial. It
/// only records a failure; the engine polls the connection's state.
unsafe extern "system" fn notify(
    callback: usize,
    _sub_entry: u32,
    _connection: HRASCONN,
    _message: u32,
    _state: RASCONNSTATE,
    error: u32,
    _extended: u32,
) -> u32 {
    if error != 0 {
        DIAL_ERROR.store(
            ((callback as u64) << 32) | u64::from(error),
            Ordering::SeqCst,
        );
    }
    1
}

/// One asynchronous `RasDialW`. Hanging up is explicit ([`hang_up`]).
pub struct Dial {
    handle: HRASCONN,
    number: u32,
    started: Instant,
}

/// A connection's state and its error, if any.
pub struct Status {
    pub state: RASCONNSTATE,
    pub error: u32,
}

impl Dial {
    /// Starts dialling the entry. An immediate refusal is the RAS error code.
    pub fn start(phonebook: &Path, username: &str, password: &str) -> Result<Self, u32> {
        let number = DIAL_NUMBER.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        // SAFETY: an all-zero RASDIALPARAMSW is valid.
        let mut parameters: RASDIALPARAMSW = unsafe { mem::zeroed() };
        parameters.dwSize = mem::size_of::<RASDIALPARAMSW>() as u32;
        parameters.dwCallbackId = number as usize;
        let filled = put(&mut parameters.szEntryName, plan::ENTRY)
            .and_then(|()| put(&mut parameters.szUserName, username))
            .and_then(|()| put(&mut parameters.szPassword, password));
        if filled.is_err() {
            parameters.szPassword.zeroize();
            // ERROR_INVALID_PARAMETER.
            return Err(87);
        }
        let path = wide_path(phonebook);
        let callback: unsafe extern "system" fn(
            usize,
            u32,
            HRASCONN,
            u32,
            RASCONNSTATE,
            u32,
            u32,
        ) -> u32 = notify;
        let mut handle: HRASCONN = ptr::null_mut();
        // SAFETY: the parameters and path outlive the call, which copies
        // them; the callback is a plain function that lives forever.
        let code = unsafe {
            RasDialW(
                ptr::null(),
                path.as_ptr(),
                &parameters,
                NOTIFIER_FUNC2,
                callback as *const c_void,
                &mut handle,
            )
        };
        parameters.szPassword.zeroize();
        parameters.szUserName.zeroize();
        if code != NO_ERROR {
            if !handle.is_null() {
                // SAFETY: a handle RasDialW returned; RAS requires hanging it up.
                unsafe { RasHangUpW(handle) };
            }
            return Err(code);
        }
        Ok(Self {
            handle,
            number,
            started: Instant::now(),
        })
    }

    pub fn handle(&self) -> HRASCONN {
        self.handle
    }

    /// `Err` is the code `RasGetConnectStatusW` returned, such as
    /// `ERROR_INVALID_HANDLE` once the connection is gone.
    pub fn status(&self) -> Result<Status, u32> {
        status(self.handle)
    }

    /// RAS may not know the handle yet, so `ERROR_INVALID_HANDLE` from
    /// [`Dial::status`] does not yet mean the connection is gone.
    pub fn registering(&self) -> bool {
        plan::registering(self.started.elapsed(), self.reported_error())
    }

    /// A failure the dial's callback recorded.
    pub fn reported_error(&self) -> Option<u32> {
        let value = DIAL_ERROR.load(Ordering::SeqCst);
        ((value >> 32) as u32 == self.number && value as u32 != 0).then_some(value as u32)
    }

    /// The GUID of the entry this connection was dialled from, which Windows
    /// gives its interface too. RAS may list a connection a moment after it is up.
    pub fn entry_guid(&self, phonebook: &Path) -> io::Result<String> {
        const WAIT: Duration = Duration::from_millis(500);
        let asked = Instant::now();
        loop {
            let listed = ras_connections::read()?;
            let dialled: Vec<_> = listed
                .iter()
                .map(|one| plan::Dialled {
                    handle: one.handle as usize,
                    phonebook: &one.phonebook,
                    guid: &one.connection.entry,
                })
                .collect();
            let phonebook = phonebook.to_string_lossy();
            if let Some(guid) = plan::own_entry(&dialled, self.handle as usize, &phonebook) {
                return Ok(guid.to_owned());
            }
            if asked.elapsed() >= WAIT {
                return Err(io::Error::other(
                    "RAS does not list it, or lists another with its GUID",
                ));
            }
            std::thread::sleep(SETTLE_STEP);
        }
    }

    /// The addresses RAS negotiated for this computer.
    pub fn addresses(&self) -> io::Result<Vec<IpAddr>> {
        let mut size = 4096u32;
        for _ in 0..3 {
            // u64 elements keep the structure aligned.
            let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
            let info = buffer.as_mut_ptr().cast::<RAS_PROJECTION_INFO>();
            size = (buffer.len() * 8) as u32;
            // SAFETY: `buffer` holds `size` bytes, enough for the header.
            unsafe { (*info).version = RASAPIVERSION_601 };
            match unsafe { RasGetProjectionInfoEx(self.handle, info, &mut size) } {
                NO_ERROR => {}
                ERROR_BUFFER_TOO_SMALL => continue,
                code => return Err(io::Error::from_raw_os_error(code as i32)),
            }
            let mut addresses = Vec::new();
            // SAFETY: the type tag selects the union member RAS filled.
            unsafe {
                match (*info).r#type {
                    kind if kind == PROJECTION_INFO_TYPE_PPP => {
                        let ppp = &(*info).Anonymous.ppp;
                        if ppp.dwIPv4NegotiationError == 0 {
                            addresses.push(IpAddr::V4(Ipv4Addr::from(
                                ppp.ipv4Address.S_un.S_addr.to_ne_bytes(),
                            )));
                        }
                    }
                    kind if kind == PROJECTION_INFO_TYPE_IKEv2 => {
                        let ikev2 = &(*info).Anonymous.ikev2;
                        if ikev2.dwIPv4NegotiationError == 0 {
                            addresses.push(IpAddr::V4(Ipv4Addr::from(
                                ikev2.ipv4Address.S_un.S_addr.to_ne_bytes(),
                            )));
                        }
                        if ikev2.dwIPv6NegotiationError == 0 {
                            addresses.push(IpAddr::from(ikev2.ipv6Address.u.Byte));
                        }
                    }
                    _ => return Err(io::Error::other("unknown RAS projection")),
                }
            }
            addresses.retain(|address| !address.is_unspecified());
            return Ok(addresses);
        }
        Err(io::Error::other("the RAS projection did not fit"))
    }

    /// Bytes (received, sent) since the connection started, as 32-bit
    /// counters.
    pub fn statistics(&self) -> io::Result<(u32, u32)> {
        // SAFETY: an all-zero RAS_STATS with its size is a valid out-parameter.
        let mut stats: RAS_STATS = unsafe { mem::zeroed() };
        stats.dwSize = mem::size_of::<RAS_STATS>() as u32;
        check(unsafe { RasGetConnectionStatistics(self.handle, &mut stats) })?;
        Ok((stats.dwBytesRcved, stats.dwBytesXmited))
    }
}

fn status(handle: HRASCONN) -> Result<Status, u32> {
    // SAFETY: an all-zero RASCONNSTATUSW with its size is a valid out-parameter.
    let mut row: RASCONNSTATUSW = unsafe { mem::zeroed() };
    row.dwSize = mem::size_of::<RASCONNSTATUSW>() as u32;
    match unsafe { RasGetConnectStatusW(handle, &mut row) } {
        NO_ERROR => Ok(Status {
            state: row.rasconnstate,
            error: row.dwError,
        }),
        code => Err(code),
    }
}

/// Asks RAS to end a connection; [`gone`] says when it has.
pub fn hang_up(handle: HRASCONN) {
    // SAFETY: RasHangUpW accepts any handle and fails on a stale one.
    unsafe { RasHangUpW(handle) };
}

/// RAS has released the connection (`ERROR_INVALID_HANDLE`).
pub fn gone(handle: HRASCONN) -> bool {
    matches!(status(handle), Err(ERROR_INVALID_HANDLE))
}

/// Connections dialled from this service's phonebook, from this run or an
/// earlier one.
pub fn owned_connections(phonebook: &Path) -> io::Result<Vec<HRASCONN>> {
    let wanted = phonebook.to_string_lossy().to_lowercase();
    Ok(ras_connections::read()?
        .into_iter()
        .filter(|listed| listed.entry == plan::ENTRY && listed.phonebook.to_lowercase() == wanted)
        .map(|listed| listed.handle)
        .collect())
}

/// An interface as the pure plan sees it, with its DNS servers.
pub struct Adapter {
    pub view: AdapterView,
    pub dns: Vec<IpAddr>,
    /// Its interface index (IPv4's, else IPv6's).
    pub index: u32,
    /// Its connection-specific DNS suffix, if any.
    pub suffix: String,
    /// Its GUID in braces.
    pub guid: String,
    /// Its `IfType`.
    pub kind: u32,
}

impl Adapter {
    pub fn luid(&self) -> NET_LUID_LH {
        NET_LUID_LH {
            Value: self.view.luid,
        }
    }
}

/// # Safety
/// `address` must be null or point to a socket address of its family.
unsafe fn socket_address(address: *const SOCKADDR) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    // SAFETY: the family selects the structure the caller vouched for.
    unsafe {
        match (*address).sa_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                (*address.cast::<SOCKADDR_IN>())
                    .sin_addr
                    .S_un
                    .S_addr
                    .to_ne_bytes(),
            ))),
            AF_INET6 => Some(IpAddr::from(
                (*address.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte,
            )),
            _ => None,
        }
    }
}

/// Every interface with its addresses and DNS servers.
pub fn adapters() -> io::Result<Vec<Adapter>> {
    let mut size = 16 * 1024u32;
    for _ in 0..3 {
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        size = (buffer.len() * 8) as u32;
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `buffer` holds `size` bytes.
        match unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                ptr::null(),
                first,
                &mut size,
            )
        } {
            NO_ERROR => {}
            ERROR_BUFFER_OVERFLOW => continue,
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
        let mut adapters = Vec::new();
        let mut current = first.cast_const();
        // SAFETY: a linked list inside `buffer`, which outlives the walk.
        unsafe {
            while !current.is_null() {
                let row = &*current;
                let mut addresses = Vec::new();
                let mut unicast = row.FirstUnicastAddress.cast_const();
                while !unicast.is_null() {
                    addresses.extend(socket_address((*unicast).Address.lpSockaddr));
                    unicast = (*unicast).Next;
                }
                let mut dns = Vec::new();
                let mut server = row.FirstDnsServerAddress.cast_const();
                while !server.is_null() {
                    dns.extend(socket_address((*server).Address.lpSockaddr));
                    server = (*server).Next;
                }
                let text = |wide: *const u16| {
                    if wide.is_null() {
                        String::new()
                    } else {
                        let length = (0..).take_while(|&i| *wide.add(i) != 0).count();
                        String::from_utf16_lossy(std::slice::from_raw_parts(wide, length))
                    }
                };
                let name = text(row.FriendlyName);
                let index = match row.Anonymous1.Anonymous.IfIndex {
                    0 => row.Ipv6IfIndex,
                    index => index,
                };
                adapters.push(Adapter {
                    view: AdapterView {
                        luid: row.Luid.Value,
                        ppp: row.IfType == IF_TYPE_PPP,
                        up: row.OperStatus == IfOperStatusUp,
                        name,
                        addresses,
                    },
                    dns,
                    index,
                    suffix: text(row.DnsSuffix),
                    // SAFETY: a NUL-terminated ANSI string of the list.
                    guid: std::ffi::CStr::from_ptr(row.AdapterName.cast())
                        .to_string_lossy()
                        .into_owned(),
                    kind: row.IfType,
                });
                current = row.Next;
            }
        }
        return Ok(adapters);
    }
    Err(io::Error::other("the adapter list did not fit"))
}

/// How long an interface may take to show its DNS servers, or to go.
const SETTLE: Duration = Duration::from_secs(3);
const SETTLE_STEP: Duration = Duration::from_millis(50);

/// The DNS servers a session put on its tunnel's interface.
pub struct PublishedDns {
    luid: u64,
    servers: Vec<IpAddr>,
}

impl PublishedDns {
    pub fn set(luid: NET_LUID_LH, servers: &[IpAddr]) -> io::Result<Self> {
        super::net::set_dns(luid, servers)?;
        Ok(Self {
            // SAFETY: reading the integer view of the LUID union.
            luid: unsafe { luid.Value },
            servers: servers.to_vec(),
        })
    }

    /// The interface lists every server of a family it has an address of.
    pub async fn confirm(&self) -> io::Result<()> {
        let deadline = Instant::now() + SETTLE;
        while !adapters()?.iter().any(|adapter| self.listed_on(adapter)) {
            if Instant::now() >= deadline {
                return Err(io::Error::other("the DNS servers did not take effect"));
            }
            tokio::time::sleep(SETTLE_STEP).await;
        }
        Ok(())
    }

    fn listed_on(&self, adapter: &Adapter) -> bool {
        let has = |ipv6| {
            adapter
                .view
                .addresses
                .iter()
                .any(|address| address.is_ipv6() == ipv6)
        };
        adapter.view.luid == self.luid
            && self
                .servers
                .iter()
                .filter(|server| has(server.is_ipv6()))
                .all(|server| adapter.dns.contains(server))
    }

    /// Once the interface was closed: no interface with its LUID still lists
    /// one of the servers.
    pub fn confirm_gone(&self) -> io::Result<()> {
        let deadline = Instant::now() + SETTLE;
        while adapters()?.iter().any(|adapter| self.left_on(adapter)) {
            if Instant::now() >= deadline {
                return Err(io::Error::other("the tunnel's DNS servers are still set"));
            }
            std::thread::sleep(SETTLE_STEP);
        }
        Ok(())
    }

    fn left_on(&self, adapter: &Adapter) -> bool {
        adapter.view.luid == self.luid
            && self
                .servers
                .iter()
                .any(|server| adapter.dns.contains(server))
    }
}

/// Windows' `System32`, as the system names it, never as the environment does.
pub(super) fn system_directory() -> PathBuf {
    super::system_folders::windows()
        .unwrap_or_else(|_| PathBuf::from(r"C:\Windows"))
        .join("System32")
}

/// The hosts file in [`system_directory`].
fn hosts_path() -> PathBuf {
    system_directory().join(r"drivers\etc\hosts")
}

/// The longest a change of the hosts file may take.
const HOSTS_LIMIT: Duration = Duration::from_secs(5);
/// Held by the change under way.
static HOSTS_TURN: Mutex<()> = Mutex::new(());

struct Hosts {
    path: PathBuf,
    /// No call begins after this.
    until: Instant,
}

impl HostsFile for Hosts {
    fn read(&self) -> io::Result<Option<Vec<u8>>> {
        match public_files::read(&self.path, u64::MAX, self.until) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            result => result.map(Some),
        }
    }

    /// Through a file beside it, so a crash never leaves half a file. Whoever
    /// has the hosts file open keeps the old one; if they do not share its
    /// deletion, it cannot be replaced.
    fn replace(&self, contents: &[u8]) -> io::Result<()> {
        let temporary = self.path.with_extension("mastervpn");
        let result = (|| {
            let mut file = fs::File::create(&temporary)?;
            io::Write::write_all(&mut file, contents)?;
            file.sync_all()?;
            drop(file);
            patiently(self.until, public_files::irreplaceable, || {
                fs::rename(&temporary, &self.path)
            })
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

fn change_hosts(work: impl FnOnce(&Hosts) -> io::Result<()> + Send + 'static) -> io::Result<()> {
    hosts_windows::change(
        &HOSTS_TURN,
        HOSTS_LIMIT,
        super::store::interrupt,
        move |until| {
            work(&Hosts {
                path: hosts_path(),
                until,
            })
        },
    )
}

/// Pins `name` to `address` for the session. Waits for [`HOSTS_LIMIT`] at most;
/// after an error the line may still appear.
pub fn pin_hosts(address: IpAddr, name: String) -> io::Result<()> {
    change_hosts(move |hosts| hosts_windows::pin(hosts, address, &name))
}

/// Removes MasterVPN's hosts lines, if any, within the same time.
pub fn unpin_hosts() -> io::Result<()> {
    change_hosts(hosts_windows::unpin)
}

/// The hosts file for a lookup of the service's own.
pub(super) fn read_hosts(limit: u64) -> io::Result<Vec<u8>> {
    public_files::read(&hosts_path(), limit, Instant::now() + HOSTS_LIMIT)
}

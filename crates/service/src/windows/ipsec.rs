//! Whether L2TP really runs inside IPsec. RAS says only that it connected; the
//! filtering engine knows the security associations.
use super::registry::Key;
use std::{io, mem, net::Ipv4Addr, ptr};
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::WindowsFilteringPlatform::{
        FWP_IP_VERSION_V4, FWPM_SESSION0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFreeMemory0,
        IPSEC_AUTH_MD5, IPSEC_CIPHER_TYPE_3DES, IPSEC_CIPHER_TYPE_AES_128,
        IPSEC_CIPHER_TYPE_AES_192, IPSEC_CIPHER_TYPE_AES_256, IPSEC_SA_CONTEXT1, IPSEC_SA_DETAILS1,
        IPSEC_TRANSFORM_ESP_AUTH_AND_CIPHER, IPsecSaContextCreateEnumHandle0,
        IPsecSaContextDestroyEnumHandle0, IPsecSaContextEnum1,
    },
    Networking::WinSock::IPPROTO_UDP,
    System::Rpc::RPC_C_AUTHN_WINNT,
};

const RAS_PARAMETERS: &str = r"SYSTEM\CurrentControlSet\Services\RasMan\Parameters";
const ENTRIES: u32 = 64;
/// Far above what a computer has; a list without an end is an error.
const MOST_ROUNDS: usize = 1024;

fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

/// Whether this computer is set to run L2TP without IPsec: `ProhibitIpSec` of
/// the Remote Access Connection Manager, absent by default. With 1 Windows
/// negotiates no IPsec for L2TP. Any value but the number 0 counts.
pub(super) fn l2tp_unprotected() -> io::Result<bool> {
    const VALUE: &str = "ProhibitIpSec";
    let Some(parameters) = Key::open(RAS_PARAMETERS)? else {
        return Ok(false);
    };
    Ok(parameters.has(VALUE)? && parameters.number("", VALUE) != Some(0))
}

struct Engine(HANDLE);

impl Engine {
    fn open() -> io::Result<Self> {
        // SAFETY: an all-zero session is valid.
        let mut session: FWPM_SESSION0 = unsafe { mem::zeroed() };
        session.txnWaitTimeoutInMSec = 5_000;
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: local engine, Windows authentication, valid pointers.
        check(unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut handle,
            )
        })?;
        Ok(Self(handle))
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: a live engine handle, closed once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

struct Associations<'a> {
    engine: &'a Engine,
    handle: HANDLE,
}

impl Drop for Associations<'_> {
    fn drop(&mut self) {
        // SAFETY: both handles are live; this one is closed once.
        unsafe { IPsecSaContextDestroyEnumHandle0(self.engine.0, self.handle) };
    }
}

/// Whether an IPsec security association encrypts and authenticates what goes
/// to and comes from `server`.
pub(super) fn protects(server: Ipv4Addr) -> io::Result<bool> {
    let engine = Engine::open()?;
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: a live engine; no template means every association.
    check(unsafe { IPsecSaContextCreateEnumHandle0(engine.0, ptr::null(), &mut handle) })?;
    let associations = Associations {
        engine: &engine,
        handle,
    };
    for _ in 0..MOST_ROUNDS {
        let mut entries: *mut *mut IPSEC_SA_CONTEXT1 = ptr::null_mut();
        let mut returned = 0u32;
        // SAFETY: live handles and valid outputs.
        check(unsafe {
            IPsecSaContextEnum1(
                engine.0,
                associations.handle,
                ENTRIES,
                &mut entries,
                &mut returned,
            )
        })?;
        if entries.is_null() {
            return Ok(false);
        }
        // SAFETY: `returned` pointers to contexts, which stay valid until they
        // are freed below; so do the details they point to.
        let found = unsafe {
            (0..returned as usize).any(|index| {
                let context = &**entries.add(index);
                encrypts(context.inboundSa, server) && encrypts(context.outboundSa, server)
            })
        };
        // SAFETY: memory of the engine's, freed once.
        unsafe { FwpmFreeMemory0((&raw mut entries).cast()) };
        if found || returned < ENTRIES {
            return Ok(found);
        }
    }
    Err(io::Error::other("too many IPsec associations"))
}

/// Whether one direction runs in ESP with a cipher and an integrity check that
/// L2TP is allowed.
///
/// # Safety
/// `details` is null or points to details as the engine returns them.
unsafe fn encrypts(details: *const IPSEC_SA_DETAILS1, server: Ipv4Addr) -> bool {
    // SAFETY: the caller's promise. A union's IPv4 member is read only for
    // IPv4, and the ESP member only for that transform.
    unsafe {
        let Some(details) = details.as_ref() else {
            return false;
        };
        let traffic = &details.traffic;
        let bundle = &details.saBundle;
        // The engine keeps IPv4 addresses in host order. Protocol 0 is any.
        if traffic.ipVersion != FWP_IP_VERSION_V4
            || traffic.Anonymous2.remoteV4Address != u32::from(server)
            || !(traffic.ipProtocol == 0 || i32::from(traffic.ipProtocol) == IPPROTO_UDP)
            || bundle.numSAs == 0
            || bundle.saList.is_null()
        {
            return false;
        }
        (0..bundle.numSAs as usize).any(|index| {
            let association = &*bundle.saList.add(index);
            if association.saTransformType != IPSEC_TRANSFORM_ESP_AUTH_AND_CIPHER {
                return false;
            }
            association
                .Anonymous
                .espAuthAndCipherInformation
                .as_ref()
                .is_some_and(|esp| {
                    let cipher = esp
                        .saCipherInformation
                        .cipherTransform
                        .cipherTransformId
                        .cipherType;
                    let integrity = esp.saAuthInformation.authTransform.authTransformId.authType;
                    matches!(
                        cipher,
                        IPSEC_CIPHER_TYPE_3DES
                            | IPSEC_CIPHER_TYPE_AES_128
                            | IPSEC_CIPHER_TYPE_AES_192
                            | IPSEC_CIPHER_TYPE_AES_256
                    ) && integrity != IPSEC_AUTH_MD5
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        IPSEC_AUTH_SHA_1, IPSEC_CIPHER_TYPE_DES, IPSEC_SA_AUTH_AND_CIPHER_INFORMATION0, IPSEC_SA0,
        IPSEC_TRANSFORM_ESP_AUTH,
    };

    const SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 5);

    #[test]
    fn only_encryption_with_integrity_to_the_server_counts() {
        let check = |cipher, integrity, transform, remote: Ipv4Addr, protocol| {
            // SAFETY: plain C structures, for which all zeros is valid; every
            // pointer set is to a local that outlives the call.
            unsafe {
                let mut esp: IPSEC_SA_AUTH_AND_CIPHER_INFORMATION0 = mem::zeroed();
                esp.saCipherInformation
                    .cipherTransform
                    .cipherTransformId
                    .cipherType = cipher;
                esp.saAuthInformation.authTransform.authTransformId.authType = integrity;
                let mut association: IPSEC_SA0 = mem::zeroed();
                association.saTransformType = transform;
                association.Anonymous.espAuthAndCipherInformation = &mut esp;
                let mut details: IPSEC_SA_DETAILS1 = mem::zeroed();
                details.traffic.ipVersion = FWP_IP_VERSION_V4;
                details.traffic.Anonymous2.remoteV4Address = u32::from(remote);
                details.traffic.ipProtocol = protocol;
                details.saBundle.numSAs = 1;
                details.saBundle.saList = &mut association;
                encrypts(&details, SERVER)
            }
        };
        const AES: i32 = IPSEC_CIPHER_TYPE_AES_256;
        const SHA: i32 = IPSEC_AUTH_SHA_1;
        const ESP: i32 = IPSEC_TRANSFORM_ESP_AUTH_AND_CIPHER;
        assert!(check(AES, SHA, ESP, SERVER, 17));
        assert!(check(AES, SHA, ESP, SERVER, 0));
        assert!(!check(AES, SHA, ESP, Ipv4Addr::new(203, 0, 113, 6), 17));
        assert!(!check(AES, SHA, ESP, SERVER, 6));
        assert!(!check(IPSEC_CIPHER_TYPE_DES, SHA, ESP, SERVER, 17));
        assert!(!check(AES, IPSEC_AUTH_MD5, ESP, SERVER, 17));
        assert!(!check(AES, SHA, IPSEC_TRANSFORM_ESP_AUTH, SERVER, 17));
        // SAFETY: null is allowed.
        assert!(!unsafe { encrypts(ptr::null(), SERVER) });
    }

    #[test]
    fn the_setting_can_be_read() {
        l2tp_unprotected().unwrap();
    }
}

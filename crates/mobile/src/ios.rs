//! The C interface of the static library in the tunnel extension of iOS.
//! `include/mastervpn_mobile.h` declares it for Swift and says what each
//! function promises; the two change together (`header_tests`). The Swift side
//! is `native/ios/Tunnel/ControllerHost.swift`. UNVERIFIED on a
//! device.
//!
//! No panic unwinds into Swift. The settings and network lists that cross as
//! JSON hold no key; a request can, and Rust wipes its own copies.
pub mod on_demand;
mod trust;
mod utun;

use crate::{
    bytes::{Bytes, lent},
    controller::{self, PhoneController, StartError},
    lifetime::{Extension, Lifetime},
    on_demand::{NoRequest, StoreError},
};
use mastervpn_core::{
    connection::model::{ConnectionSnapshot, FailureCode},
    remote_access::Platform,
};
use mastervpn_service::mobile::{
    HostFailure, Trust, Tun, TunDescriptor, TunnelHost, TunnelSettings, Underlying,
};
pub use mastervpn_service::mobile::{LastSession, answer_without_controller};
use serde::de::DeserializeOwned;
use std::{
    ffi::c_void,
    os::fd::RawFd,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::Notify;

/// `MasterVpnHost`: what Swift does for the controller, on Rust's threads.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HostCalls {
    context: *mut c_void,
    establish: extern "C" fn(*mut c_void, *const u8, usize, *mut Bytes) -> bool,
    applied: extern "C" fn(*mut c_void) -> Bytes,
    underlying: extern "C" fn(*mut c_void) -> Bytes,
    release: extern "C" fn(*mut c_void),
    started: extern "C" fn(*mut c_void),
    end: extern "C" fn(*mut c_void, *const u8, usize),
}

// SAFETY: the header has Swift keep the context for the life of the process
// and take these calls on any thread.
unsafe impl Send for HostCalls {}
// SAFETY: as above.
unsafe impl Sync for HostCalls {}

fn is_noted(result: Result<(), StoreError>) -> bool {
    match result {
        // In a build that shares no keychain iOS has nothing to connect with,
        // now or later.
        Ok(()) | Err(StoreError::NoGroup) => true,
        Err(error) => {
            eprintln!("{error}");
            false
        }
    }
}

impl Extension for HostCalls {
    fn came_to(&self, connection: &ConnectionSnapshot) -> bool {
        is_noted(on_demand::observe(connection))
    }

    fn asked(&self, connection: &ConnectionSnapshot) -> bool {
        is_noted(on_demand::needs_answer(connection))
    }

    fn started(&self) {
        (self.started)(self.context);
    }

    fn end(&self, reason: Option<FailureCode>) {
        let name = reason.map(name).unwrap_or_default();
        (self.end)(self.context, name.as_ptr(), name.len());
    }
}

/// As the app knows the code: its name in JSON.
fn name(code: FailureCode) -> String {
    let name = serde_json::to_value(code).ok();
    name.and_then(|name| name.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// `MasterVpnStoredRequest`: one of them is set.
#[repr(C)]
pub struct StoredRequest {
    request: Bytes,
    refused: Bytes,
    failure: Bytes,
}

/// `NEPacketTunnelProvider` as the controller's [`TunnelHost`].
struct IosHost {
    calls: HostCalls,
    released: Arc<Notify>,
}

impl TunnelHost for IosHost {
    fn profile_platform(&self) -> Platform {
        Platform::Ios
    }

    /// iOS asks when the app saves its VPN configuration, and starts no
    /// extension without one.
    fn permitted(&self) -> bool {
        true
    }

    fn sets_apps_apart(&self) -> bool {
        false
    }

    /// As `planTunnel` in `TunnelPlan.swift` decides.
    fn configures_ipv6(&self, settings: &TunnelSettings) -> bool {
        settings.carries_ipv6() || settings.blocks_ipv6()
    }

    fn establish(&self, settings: &TunnelSettings) -> Result<Tun, HostFailure> {
        let settings =
            serde_json::to_vec(settings).map_err(|error| HostFailure::System(error.to_string()))?;
        let mut failure = Bytes::NONE;
        let established = (self.calls.establish)(
            self.calls.context,
            settings.as_ptr(),
            settings.len(),
            &mut failure,
        );
        // SAFETY: Swift leaves it alone or sets it to bytes that
        // `mastervpn_bytes_copy` made.
        let failure = unsafe { failure.take() };
        if !established {
            let words = failure.map_or_else(
                || "iOS refused the tunnel's settings".into(),
                |words| String::from_utf8_lossy(&words).into_owned(),
            );
            return Err(HostFailure::System(words));
        }
        let Some(descriptor) = utun::find() else {
            // Nothing may stay in force after an error.
            (self.calls.release)(self.calls.context);
            return Err(HostFailure::System("iOS gave no TUN".into()));
        };
        Ok(Tun {
            descriptor: TunDescriptor::Borrowed(descriptor),
            family_header: true,
        })
    }

    /// iOS keeps the sockets of a tunnel extension out of its tunnel.
    fn protect(&self, _: RawFd) -> bool {
        true
    }

    fn applied(&self) -> Option<TunnelSettings> {
        json((self.calls.applied)(self.calls.context))
    }

    fn underlying(&self) -> Result<Underlying, HostFailure> {
        json((self.calls.underlying)(self.calls.context))
            .ok_or_else(|| HostFailure::System("iOS does not tell".into()))
    }

    fn system_trust(&self) -> Result<Trust, HostFailure> {
        Ok(Trust::System(Arc::new(trust::SecTrust)))
    }

    fn release(&self) {
        (self.calls.release)(self.calls.context);
        self.released.notify_one();
    }
}

/// What a call of Swift's said, `None` for nothing.
fn json<T: DeserializeOwned>(answer: Bytes) -> Option<T> {
    // SAFETY: Swift makes its answers with `mastervpn_bytes_copy` and gives
    // each away once.
    serde_json::from_slice(&unsafe { answer.take() }?).ok()
}

/// `otherwise` after a panic, whose message is already in the log.
fn guarded<T>(otherwise: T, work: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(work)).unwrap_or(otherwise)
}

/// How long a new start waits for the end of a session that an earlier one
/// left.
const LEFTOVER: Duration = Duration::from_secs(5);

static LIFETIME: OnceLock<Lifetime<HostCalls>> = OnceLock::new();

/// `None` before the first start.
fn running() -> Option<(&'static PhoneController, &'static Lifetime<HostCalls>)> {
    controller::running().zip(LIFETIME.get())
}

fn launch(
    calls: HostCalls,
) -> Result<(&'static PhoneController, &'static Lifetime<HostCalls>), StartError> {
    mastervpn_ipc::crash::disable_dumps();
    let released = Arc::new(Notify::new());
    let controller = controller::start(IosHost {
        calls,
        released: released.clone(),
    })?;
    let changed = released.clone();
    controller.on_session_change(move || changed.notify_one());
    let lifetime = LIFETIME.get_or_init(|| Lifetime::new(calls, released));
    controller.spawn(lifetime.watch(controller.ask()));
    Ok((controller, lifetime))
}

/// Starts the controller unless it runs, and opens it for one session. Swift
/// makes these calls one at a time.
fn start(calls: HostCalls, on_demand: bool) -> Result<(), StartError> {
    let (controller, lifetime) = match running() {
        Some(running) => running,
        None => launch(calls)?,
    };
    if controller.block_on(lifetime.begin(controller.ask(), LEFTOVER, on_demand)) {
        Ok(())
    } else {
        Err(StartError::LeftoverSession)
    }
}

/// # Safety
/// `host` points to a `MasterVpnHost` whose context lives as long as the
/// process, and `failure` to a `MasterVpnBytes` that can be written.
#[unsafe(no_mangle)]
unsafe extern "C" fn mastervpn_start(
    host: *const HostCalls,
    on_demand: bool,
    failure: *mut Bytes,
) -> bool {
    guarded(false, || {
        // SAFETY: the caller's promise.
        let calls = unsafe { *host };
        let Err(error) = start(calls, on_demand) else {
            return true;
        };
        // SAFETY: the caller's promise. What was there owns nothing.
        unsafe { failure.write(Bytes::copy(error.to_string().as_bytes())) };
        false
    })
}

#[unsafe(no_mangle)]
extern "C" fn mastervpn_stored_request() -> StoredRequest {
    let nothing = || StoredRequest {
        request: Bytes::NONE,
        refused: Bytes::NONE,
        failure: Bytes::NONE,
    };
    guarded(nothing(), || match on_demand::request() {
        Ok(request) => StoredRequest {
            request: Bytes::copy(&request),
            ..nothing()
        },
        Err(NoRequest::Refused(code)) => StoredRequest {
            refused: Bytes::copy(name(code).as_bytes()),
            ..nothing()
        },
        Err(NoRequest::Failed(words)) => StoredRequest {
            failure: Bytes::copy(words.as_bytes()),
            ..nothing()
        },
    })
}

/// # Safety
/// `length` bytes at `request` can be read during the call.
#[unsafe(no_mangle)]
unsafe extern "C" fn mastervpn_answer(request: *const u8, length: usize) -> Bytes {
    guarded(Bytes::NONE, || {
        // SAFETY: the caller's promise.
        let request = unsafe { lent(request, length) };
        running()
            .and_then(|(controller, lifetime)| {
                let answer = async |request| controller.answer(request).await;
                controller.block_on(lifetime.answer(request, answer))
            })
            .map_or(Bytes::NONE, |reply| Bytes::copy(&reply))
    })
}

#[unsafe(no_mangle)]
extern "C" fn mastervpn_disconnect(milliseconds: u32) -> bool {
    guarded(false, || {
        let limit = Duration::from_millis(milliseconds.into());
        running().is_none_or(|(controller, lifetime)| {
            controller.block_on(lifetime.stop(controller.ask(), limit))
        })
    })
}

#[unsafe(no_mangle)]
extern "C" fn mastervpn_network_changed() {
    guarded((), || {
        if let Some(controller) = controller::running() {
            controller.network_changed();
        }
    });
}

/// # Safety
/// `length` bytes at `data` can be read during the call.
#[unsafe(no_mangle)]
unsafe extern "C" fn mastervpn_bytes_copy(data: *const u8, length: usize) -> Bytes {
    // SAFETY: the caller's promise.
    guarded(Bytes::NONE, || Bytes::copy(unsafe { lent(data, length) }))
}

/// # Safety
/// `bytes` came from this library and is freed once.
#[unsafe(no_mangle)]
unsafe extern "C" fn mastervpn_bytes_free(bytes: Bytes) {
    // SAFETY: the caller's promise. Dropping them wipes them.
    guarded((), || drop(unsafe { bytes.take() }));
}

//! `VpnService` as the controller's [`TunnelHost`].
use super::{bridge, ikev2::AndroidIkev2};
use mastervpn_core::{
    model::UnavailableReason,
    remote_access::{Platform, pem},
};
use mastervpn_service::mobile::{
    HostFailure, SystemIkev2, Trust, Tun, TunDescriptor, TunnelHost, TunnelSettings, Underlying,
};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

#[link(name = "android")]
unsafe extern "C" {
    /// Of `android/multinetwork.h`, with a `net_handle_t`.
    fn android_setsocknetwork(network: u64, socket: RawFd) -> i32;
}

/// `NOT_PERMITTED` and `APPS_MISSING` of `NativeBridge`.
const NOT_PERMITTED: RawFd = -1;
const APPS_MISSING: RawFd = -2;

/// Calls the Kotlin service. Where a call has no way to fail, a failed one
/// gives the answer that claims least.
pub struct AndroidHost;

impl TunnelHost for AndroidHost {
    fn permitted(&self) -> bool {
        bridge::call(|env, class| env.call_static_method(class, "permitted", "()Z", &[])?.z())
            .unwrap_or(false)
    }

    fn sets_apps_apart(&self) -> bool {
        true
    }

    fn own_package(&self) -> Option<String> {
        bridge::text_of("ownPackage").ok().flatten()
    }

    fn apps_left_out(&self) -> usize {
        let count = bridge::call(|env, class| {
            env.call_static_method(class, "appsLeftOut", "()I", &[])?
                .i()
        });
        count
            .ok()
            .and_then(|count| count.try_into().ok())
            .unwrap_or(0)
    }

    /// As `planTunnel` in `TunnelPlan.kt` decides.
    fn configures_ipv6(&self, settings: &TunnelSettings) -> bool {
        settings.carries_ipv6()
    }

    fn establish(&self, settings: &TunnelSettings) -> Result<Tun, HostFailure> {
        let settings = serde_json::to_string(settings).map_err(system)?;
        let descriptor = bridge::call(|env, class| {
            let settings = env.new_string(settings)?;
            env.call_static_method(
                class,
                "establish",
                "(Ljava/lang/String;)I",
                &[(&settings).into()],
            )?
            .i()
        })
        .map_err(system)?;
        match descriptor {
            NOT_PERMITTED => Err(HostFailure::NotPermitted),
            APPS_MISSING => Err(HostFailure::AppsMissing),
            ..0 => Err(HostFailure::System("Android gave no TUN".into())),
            descriptor => Ok(Tun {
                // SAFETY: Kotlin detached it from its ParcelFileDescriptor, so
                // it is open and nothing else closes it.
                descriptor: TunDescriptor::Owned(unsafe { OwnedFd::from_raw_fd(descriptor) }),
                family_header: false,
            }),
        }
    }

    fn protect(&self, socket: RawFd) -> bool {
        bridge::call(|env, class| {
            env.call_static_method(class, "protect", "(I)Z", &[socket.into()])?
                .z()
        })
        .unwrap_or(false)
    }

    fn applied(&self) -> Option<TunnelSettings> {
        serde_json::from_str(&bridge::text_of("applied").ok().flatten()?).ok()
    }

    fn underlying(&self) -> Result<Underlying, HostFailure> {
        let networks = bridge::text_of("underlying").map_err(system)?;
        serde_json::from_str(&networks.unwrap_or_default()).map_err(system)
    }

    /// `Network.bindSocket` takes a socket of Java's only.
    fn bind(&self, socket: RawFd, network: i64) -> bool {
        // SAFETY: takes two numbers, and the caller keeps the socket open.
        unsafe { android_setsocknetwork(network as u64, socket) == 0 }
    }

    /// Checked as on a desktop, against the authorities of Android's own store.
    fn system_trust(&self) -> Result<Trust, HostFailure> {
        let store = bridge::text_of("systemAuthorities")
            .map_err(system)?
            .unwrap_or_default();
        let authorities = pem::bundle(&store);
        if authorities.is_empty() {
            return Err(HostFailure::System("Android has none".into()));
        }
        Ok(Trust::Authorities(authorities))
    }

    fn release(&self) {
        // `applied` tells the controller if this did not work.
        let _ =
            bridge::call(|env, class| env.call_static_method(class, "release", "()V", &[])?.v());
    }

    fn profile_platform(&self) -> Platform {
        Platform::Android
    }

    fn system_ikev2(&self) -> Result<&dyn SystemIkev2, UnavailableReason> {
        AndroidIkev2::on_this_device()
    }
}

pub(super) fn system(error: impl std::fmt::Display) -> HostFailure {
    HostFailure::System(error.to_string())
}

//! `VpnService` as the controller's [`TunnelHost`].
use super::bridge::{self, BridgeError};
use mastervpn_service::mobile::{
    HostFailure, Tun, TunDescriptor, TunnelHost, TunnelSettings, Underlying,
};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

/// `NativeBridge.NOT_PERMITTED`.
const NOT_PERMITTED: RawFd = -1;

/// Calls the Kotlin service. Where a call has no way to fail, a failed one
/// gives the answer that claims least.
pub struct AndroidHost;

impl TunnelHost for AndroidHost {
    fn permitted(&self) -> bool {
        bridge::call(|env, class| env.call_static_method(class, "permitted", "()Z", &[])?.z())
            .unwrap_or(false)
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
        serde_json::from_str(&text("applied").ok().flatten()?).ok()
    }

    fn underlying(&self) -> Underlying {
        text("underlying")
            .ok()
            .flatten()
            .and_then(|networks| serde_json::from_str(&networks).ok())
            .unwrap_or_default()
    }

    fn release(&self) {
        // `applied` tells the controller if this did not work.
        let _ =
            bridge::call(|env, class| env.call_static_method(class, "release", "()V", &[])?.v());
    }
}

fn system(error: impl std::fmt::Display) -> HostFailure {
    HostFailure::System(error.to_string())
}

/// What a Kotlin method without arguments says, `None` for null.
fn text(method: &str) -> Result<Option<String>, BridgeError> {
    bridge::call(|env, class| {
        let text = env
            .call_static_method(class, method, "()Ljava/lang/String;", &[])?
            .l()?;
        bridge::text(env, text)
    })
}

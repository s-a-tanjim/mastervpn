//! Android's own IKEv2 client (`SystemVpn.kt`) as the controller's
//! [`SystemIkev2`].
use super::bridge;
use mastervpn_core::model::UnavailableReason;
use mastervpn_service::mobile::{
    HostFailure, Ikev2Settings, SystemIkev2, SystemSession, SystemVpn,
};

/// On an older version MasterVPN does not use it (`SystemVpn.kt`).
const ANDROID: u32 = 14;

pub(super) struct AndroidIkev2;

impl AndroidIkev2 {
    pub(super) fn on_this_device() -> Result<&'static dyn SystemIkev2, UnavailableReason> {
        let support = bridge::call(|env, class| {
            env.call_static_method(class, "ikev2Support", "()I", &[])?
                .i()
        });
        match support {
            Ok(0) => Ok(&Self),
            Ok(1) => Err(UnavailableReason::NeedsSystemVersion { version: ANDROID }),
            _ => Err(UnavailableReason::NotOnThisDevice),
        }
    }
}

impl SystemIkev2 for AndroidIkev2 {
    /// Kotlin wipes the secret's array. The words of a failure are not taken
    /// over: they could hold what was given.
    fn start(&self, session: &SystemSession, settings: &Ikev2Settings) -> Result<(), HostFailure> {
        let session = serde_json::to_string(session)
            .map_err(|_| HostFailure::System("The session has no words".into()))?;
        let given = settings.to_json()?;
        let answer = bridge::call(|env, class| {
            let session = env.new_string(session)?;
            let given = env.new_string(given)?;
            let secret = env.byte_array_from_slice(settings.secret().as_bytes())?;
            env.call_static_method(
                class,
                "startIkev2",
                "(Ljava/lang/String;Ljava/lang/String;[B)I",
                &[(&session).into(), (&given).into(), (&secret).into()],
            )?
            .i()
        });
        match answer {
            Ok(0) => Ok(()),
            Ok(1) => Err(HostFailure::NotPermitted),
            Ok(2) => Err(HostFailure::AlwaysOn),
            Ok(4) => Err(HostFailure::AddedAuthorities),
            _ => Err(HostFailure::System(
                "Android did not take the profile".into(),
            )),
        }
    }

    fn state(&self) -> Result<SystemVpn, HostFailure> {
        let state = bridge::text_of("ikev2State").ok().flatten();
        state
            .and_then(|state| serde_json::from_str(&state).ok())
            .ok_or_else(|| HostFailure::System("Android does not tell".into()))
    }

    fn stop(&self) -> Result<(), HostFailure> {
        bridge::call(|env, class| env.call_static_method(class, "stopIkev2", "()V", &[])?.v())
            .map_err(|_| HostFailure::System("Android did not end it".into()))
    }

    fn left_behind(&self) -> Result<Option<SystemSession>, HostFailure> {
        let silent = || HostFailure::System("Android does not tell what it left behind".into());
        let session = bridge::text_of("ikev2LeftBehind").map_err(|_| silent())?;
        session
            .map(|session| serde_json::from_str(&session).map_err(|_| silent()))
            .transpose()
    }
}

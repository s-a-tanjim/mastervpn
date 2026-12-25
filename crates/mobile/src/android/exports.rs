//! What `NativeBridge` calls. A panic must not unwind into Java.
use super::{ACTIVITY_LISTENER, ACTIVITY_VISIBLE, bridge, system_start};
use crate::controller;
use jni::{JNIEnv, objects::JClass};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{PoisonError, atomic::Ordering},
};

fn guarded(work: impl FnOnce()) {
    // The panic's message is already in the log.
    let _ = catch_unwind(AssertUnwindSafe(work));
}

/// The first call, from a thread and a class of the app's own. An exception it
/// leaves is thrown in Kotlin.
#[unsafe(no_mangle)]
extern "system" fn Java_app_mastervpn_vpn_NativeBridge_attach(mut env: JNIEnv, class: JClass) {
    guarded(|| {
        let _ = bridge::attach(&mut env, &class);
    });
}

/// The user turned the VPN off, or another app's took over.
#[unsafe(no_mangle)]
extern "system" fn Java_app_mastervpn_vpn_NativeBridge_vpnRevoked(_: JNIEnv, _: JClass) {
    guarded(|| {
        if let Some(controller) = controller::running() {
            controller.vpn_revoked();
        }
    });
}

#[unsafe(no_mangle)]
extern "system" fn Java_app_mastervpn_vpn_NativeBridge_networkChanged(_: JNIEnv, _: JClass) {
    guarded(|| {
        if let Some(controller) = controller::running() {
            controller.network_changed();
        }
        system_start::network_changed();
    });
}

/// Android let go of a start of its own.
#[unsafe(no_mangle)]
extern "system" fn Java_app_mastervpn_vpn_NativeBridge_systemStartEnded(_: JNIEnv, _: JClass) {
    guarded(system_start::wake);
}

#[unsafe(no_mangle)]
extern "system" fn Java_app_mastervpn_vpn_NativeBridge_activityStarted(_: JNIEnv, _: JClass) {
    guarded(|| {
        ACTIVITY_VISIBLE.store(true, Ordering::Relaxed);
        let listener = ACTIVITY_LISTENER
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(listener) = listener.as_ref() {
            listener();
        }
    });
}

/// No activity is visible. Android stops an activity before it destroys it.
#[unsafe(no_mangle)]
extern "system" fn Java_app_mastervpn_vpn_NativeBridge_activitiesHidden(_: JNIEnv, _: JClass) {
    guarded(|| ACTIVITY_VISIBLE.store(false, Ordering::Relaxed));
}

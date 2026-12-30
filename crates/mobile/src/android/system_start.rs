//! A start of the VPN service by Android, which goes on until Android lets go
//! of it (`SystemStart` in Kotlin).
use super::bridge;
use mastervpn_service::mobile::TunnelHost;
use std::sync::{
    Mutex, PoisonError,
    atomic::{AtomicU32, Ordering},
};
use tokio::sync::Notify;

static NETWORK_CHANGES: AtomicU32 = AtomicU32::new(0);
/// The session that the user disconnected last.
static USER_DISCONNECTED: Mutex<Option<String>> = Mutex::new(None);
static CHANGED: Notify = Notify::const_new();

/// The start, the session, the network or what to connect with changed.
pub fn wake() {
    CHANGED.notify_one();
}

pub(super) fn network_changed() {
    NETWORK_CHANGES.fetch_add(1, Ordering::Relaxed);
    wake();
}

/// How often the network changed since Rust was loaded.
pub fn network_changes() -> u32 {
    NETWORK_CHANGES.load(Ordering::Relaxed)
}

/// Before the controller hears of it, so that no start takes the end of the
/// session for its own.
pub fn user_disconnects(session_id: &str) {
    let mut last = USER_DISCONNECTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    *last = Some(session_id.to_owned());
    drop(last);
    wake();
}

pub fn user_disconnected(session_id: &str) -> bool {
    let last = USER_DISCONNECTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    last.as_deref() == Some(session_id)
}

/// Returns after a [`wake`], also one since the last call. For one waiter.
pub async fn changed() {
    CHANGED.notified().await;
}

/// Whether Android still wants a VPN of the start with this number.
pub fn is_held(start: i32) -> bool {
    bridge::call(|env, class| {
        env.call_static_method(class, "isHeld", "(I)Z", &[start.into()])?
            .z()
    })
    .unwrap_or(false)
}

/// Whether a network is there to reach a server over.
pub fn is_online() -> bool {
    super::AndroidHost
        .underlying()
        .is_ok_and(|networks| networks.online)
}

/// Android's "Block connections without VPN", while the service runs.
pub fn is_blocking() -> bool {
    bridge::call(|env, class| env.call_static_method(class, "isBlocking", "()Z", &[])?.z())
        .unwrap_or(false)
}

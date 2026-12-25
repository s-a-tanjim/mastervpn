//! Android's side, over JNI. Every call goes to one Kotlin class,
//! `app.mastervpn.vpn.NativeBridge`, and every call from Java arrives in
//! [`exports`]. The tunnel's settings, which cross as JSON, hold no key.
mod bridge;
mod exports;
mod host;
pub mod vault;

pub use bridge::BridgeError;
pub use host::AndroidHost;

use std::sync::{
    Mutex, PoisonError,
    atomic::{AtomicBool, Ordering},
};

type Listener = Box<dyn Fn() + Send>;

static ACTIVITY_LISTENER: Mutex<Option<Listener>> = Mutex::new(None);
/// The first activity starts before Rust is loaded.
static ACTIVITY_VISIBLE: AtomicBool = AtomicBool::new(true);

/// Calls `listener` on Java's main thread each time an activity of the app
/// becomes visible, in place of an earlier listener.
pub fn on_activity_start(listener: impl Fn() + Send + 'static) {
    *ACTIVITY_LISTENER
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(listener));
}

/// Whether the app's window can be seen. wry can end the process over a script
/// for a window whose activity is destroyed (docs/android.md, "Known gaps"), and
/// Android stops an activity before it destroys it.
pub fn is_visible() -> bool {
    ACTIVITY_VISIBLE.load(Ordering::Relaxed)
}

/// Whether the app has an activity that is not destroyed.
pub fn has_activity() -> bool {
    bridge::call(|env, class| {
        env.call_static_method(class, "hasActivity", "()Z", &[])?
            .z()
    })
    .unwrap_or(false)
}

/// Opens an `https` address in the browser; Kotlin refuses any other.
pub fn open_in_browser(url: &str) -> Result<(), BridgeError> {
    let opened = bridge::call(|env, class| {
        let url = env.new_string(url)?;
        env.call_static_method(
            class,
            "openInBrowser",
            "(Ljava/lang/String;)Z",
            &[(&url).into()],
        )?
        .z()
    })?;
    if opened {
        Ok(())
    } else {
        Err(BridgeError::Refused)
    }
}

/// What the VPN's notification says: "Connected", or "Connecting". Nothing
/// happens without a VPN.
pub fn show_connected(connected: bool) -> Result<(), BridgeError> {
    bridge::call(|env, class| {
        env.call_static_method(class, "showConnected", "(Z)V", &[connected.into()])?
            .v()
    })
}

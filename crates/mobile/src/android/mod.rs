//! Android's side, over JNI. Every call goes to one Kotlin class,
//! `app.pyxis.vpn.NativeBridge`, and every call from Java arrives in
//! [`exports`]. The tunnel's settings, which cross as JSON, hold no key.
mod bridge;
mod exports;
mod host;
mod ikev2;
pub mod system_start;
pub mod vault;

pub use bridge::BridgeError;
pub use host::AndroidHost;

use jni::objects::JByteArray;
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

/// Whether the app's window can be seen. A hidden one needs no events: it reads
/// everything again when it is shown, or is destroyed without that.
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

/// An app that the user can start.
#[derive(serde::Deserialize)]
pub struct LauncherApp {
    /// Its package.
    pub id: String,
    /// What its author calls it.
    pub name: String,
}

/// All that the launcher shows but this app. It takes a while: Android reads
/// each name from the app's own package.
pub fn launcher_apps() -> Result<Vec<LauncherApp>, BridgeError> {
    let apps = bridge::text_of("launcherApps")?;
    apps.and_then(|apps| serde_json::from_str(&apps).ok())
        .ok_or(BridgeError::Refused)
}

/// The icon of a package as a PNG, `None` for one that Android does not show
/// to this app. It is drawn anew each time.
pub fn app_icon(package: &str) -> Result<Option<Vec<u8>>, BridgeError> {
    bridge::call(|env, class| {
        let package = env.new_string(package)?;
        let image = env
            .call_static_method(
                class,
                "appIcon",
                "(Ljava/lang/String;)[B",
                &[(&package).into()],
            )?
            .l()?;
        if image.is_null() {
            return Ok(None);
        }
        env.convert_byte_array(JByteArray::from(image)).map(Some)
    })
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

/// What the VPN's notification says, by the number of a `Notice` in Kotlin.
/// Nothing happens without a VPN.
pub fn show(notice: i32) -> Result<(), BridgeError> {
    bridge::call(|env, class| {
        env.call_static_method(class, "show", "(I)V", &[notice.into()])?
            .v()
    })
}

//! What a phone's system does for MasterVPN, without Tauri: a tunnel outlives
//! the window, and on Android the window can come back to a running one.
//! UNVERIFIED on a device.
//!
//! [`controller`] keeps the one controller of the process. [`android`] reaches
//! Android's `VpnService`, Keystore and browser over JNI; its other side is
//! the Kotlin in `crates/mobile-plugin/android`. A desktop build is empty.
#[cfg(target_os = "android")]
pub mod android;
#[cfg(any(target_os = "android", target_os = "ios"))]
pub mod controller;

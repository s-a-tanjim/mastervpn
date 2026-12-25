//! What a phone's system does for MasterVPN, without Tauri: a tunnel outlives
//! the window, and on Android the window can come back to a running one.
//! UNVERIFIED on a device.
//!
//! [`controller`] keeps the one controller of the process. [`android`] reaches
//! Android's `VpnService`, Keystore and browser over JNI; its other side is
//! the Kotlin in `crates/mobile-plugin/android`. [`ios`] is the C interface of
//! the tunnel extension in `native/ios`, in whose process the controller runs
//! there. A desktop build is empty.
#[cfg(target_os = "android")]
pub mod android;
#[cfg(any(target_os = "android", target_os = "ios"))]
pub mod controller;
#[cfg(target_os = "ios")]
pub mod ios;

// The parts of `ios` that need no iOS, tested on every system.
#[cfg(any(target_os = "ios", test))]
mod bytes;
#[cfg(any(target_os = "ios", test))]
mod envelope;
#[cfg(test)]
mod header_tests;
#[cfg(any(target_os = "ios", test))]
mod lifetime;
#[cfg(any(target_os = "ios", test))]
mod on_demand;

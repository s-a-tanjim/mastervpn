//! The errors that depend on where the controller runs: a service on a desktop,
//! the app itself on Android, the app's tunnel extension on iOS.

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod system {
    pub const NOT_RUNNING: &str =
        "The VPN controller is not running. Start the MasterVPN service, or reinstall the app.";
    pub const PERMISSION_DENIED: &str = "You don't have permission to change VPN connections. Users signed in at this computer can connect; otherwise ask an administrator to allow your account.";
    pub const UNTRUSTED_CONTROLLER: &str =
        "The controller is not the installed MasterVPN service. The connection was rejected.";
    pub const INCOMPATIBLE_VERSION: &str =
        "Desktop and controller protocol versions differ. Install matching versions.";
    pub const INVALID_RESPONSE: &str = "The controller connection was rejected or interrupted. Check that the app and controller versions match and that your account may use MasterVPN.";
    pub const UNSUPPORTED_PLATFORM: &str =
        "The native controller for this operating system is not implemented yet.";
    pub const RECOVERY_REQUIRED: &str = "Restore the saved session before connecting.";
}

#[cfg(target_os = "android")]
mod system {
    pub const NOT_RUNNING: &str = "The VPN controller is not running.";
    pub const PERMISSION_DENIED: &str =
        "MasterVPN is not allowed to set up a VPN on this device. Connect again to allow it.";
    pub const UNTRUSTED_CONTROLLER: &str = "The VPN controller is not MasterVPN's.";
    pub const INCOMPATIBLE_VERSION: &str =
        "The app and its VPN controller have different versions.";
    pub const INVALID_RESPONSE: &str = "The VPN controller gave no valid answer. Try again.";
    /// The app has no controller: it starts one with its process, once.
    pub const UNSUPPORTED_PLATFORM: &str =
        "The VPN controller did not start. Force-stop MasterVPN, then open it again.";
    pub const RECOVERY_REQUIRED: &str = "Clear the failed session before connecting.";
}

#[cfg(target_os = "ios")]
mod system {
    pub const NOT_RUNNING: &str = "The VPN extension is not running.";
    pub const PERMISSION_DENIED: &str =
        "MasterVPN is not allowed to set up a VPN on this device. Connect again to allow it.";
    pub const UNTRUSTED_CONTROLLER: &str = "The VPN extension is not MasterVPN's.";
    /// The two are installed together, so the extension was running before.
    pub const INCOMPATIBLE_VERSION: &str = "An earlier version of MasterVPN still runs the VPN. Turn it off in Settings, then connect again.";
    /// Also when iOS did not start the extension.
    pub const INVALID_RESPONSE: &str =
        "The VPN extension did not start or gave no valid answer. Try again.";
    pub const UNSUPPORTED_PLATFORM: &str = "The VPN extension cannot be reached.";
    pub const RECOVERY_REQUIRED: &str = "Clear the failed session before connecting.";
}

pub use system::*;

//! With `openvpn-native`, MASTERVPN_OPENVPN_LIB_DIR names the directory holding
//! libmastervpn_openvpn.so (the CMake build of experiments/openvpn). The ABI
//! experiments leave it unset and pass their own test transport library instead.
//! MASTERVPN_OPENVPN_RPATH overrides the runtime search path, for example
//! `$ORIGIN` when the library is installed beside the controller.
use std::env;

fn main() {
    // `desktop`: a system service that programs reach over a socket or pipe.
    // `mobile`: a controller inside a phone app (src/mobile); the feature adds
    // it to Linux and macOS for its tests.
    // `networked`: either, for what they share (executor, session state).
    println!("cargo:rustc-check-cfg=cfg(desktop, mobile, networked)");
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let desktop = matches!(os.as_str(), "linux" | "windows" | "macos");
    let mobile = matches!(os.as_str(), "android" | "ios")
        || matches!(os.as_str(), "linux" | "macos")
            && env::var_os("CARGO_FEATURE_MOBILE").is_some();
    for (name, set) in [
        ("desktop", desktop),
        ("mobile", mobile),
        ("networked", desktop || mobile),
    ] {
        if set {
            println!("cargo:rustc-cfg={name}");
        }
    }
    println!("cargo:rerun-if-env-changed=MASTERVPN_OPENVPN_LIB_DIR");
    println!("cargo:rerun-if-env-changed=MASTERVPN_OPENVPN_RPATH");
    if env::var_os("CARGO_FEATURE_OPENVPN_NATIVE").is_none() {
        return;
    }
    let Ok(directory) = env::var("MASTERVPN_OPENVPN_LIB_DIR") else {
        return;
    };
    println!("cargo:rerun-if-changed={directory}/libmastervpn_openvpn.so");
    println!("cargo:rustc-link-search=native={directory}");
    println!("cargo:rustc-link-lib=dylib=mastervpn_openvpn");
    let rpath = env::var("MASTERVPN_OPENVPN_RPATH").unwrap_or(directory);
    println!("cargo:rustc-link-arg-bins=-Wl,-rpath,{rpath}");
}

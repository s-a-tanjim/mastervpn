//! With `openvpn-native`, PYXIS_OPENVPN_LIB_DIR names the directory holding
//! libpyxis_openvpn.so (the CMake build of experiments/openvpn). The ABI
//! experiments leave it unset and pass their own test transport library instead.
//! PYXIS_OPENVPN_RPATH overrides the runtime search path, for example
//! `$ORIGIN` when the library is installed beside the controller.
//!
//! With the same feature a phone app is linked with the static engine, from
//! where packaging/mobile/build-openvpn.sh leaves it or a variable per target,
//! such as PYXIS_OPENVPN_LIB_DIR_aarch64_linux_android, says: one build of an
//! app can be for several. `phone_openvpn` is then set. On Linux that variable,
//! with the feature `mobile`, links a build of the adapter for phones for its
//! tests.
use std::{env, path::Path};

fn main() {
    // `desktop`: a system service that programs reach over a socket or pipe.
    // `mobile`: a controller inside a phone app (src/mobile); the feature adds
    // it to Linux and macOS for its tests.
    // `networked`: either, for what they share (executor, session state).
    println!("cargo:rustc-check-cfg=cfg(desktop, mobile, networked, phone_openvpn)");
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
    if mobile {
        link_phone_engine(&os);
    }
    println!("cargo:rerun-if-env-changed=PYXIS_OPENVPN_LIB_DIR");
    println!("cargo:rerun-if-env-changed=PYXIS_OPENVPN_RPATH");
    if !desktop || env::var_os("CARGO_FEATURE_OPENVPN_NATIVE").is_none() {
        return;
    }
    let Ok(directory) = env::var("PYXIS_OPENVPN_LIB_DIR") else {
        return;
    };
    println!("cargo:rerun-if-changed={directory}/libpyxis_openvpn.so");
    println!("cargo:rustc-link-search=native={directory}");
    println!("cargo:rustc-link-lib=dylib=pyxis_openvpn");
    let rpath = env::var("PYXIS_OPENVPN_RPATH").unwrap_or(directory);
    println!("cargo:rustc-link-arg-bins=-Wl,-rpath,{rpath}");
}

fn link_phone_engine(os: &str) {
    let target = env::var("TARGET").unwrap_or_default();
    let variable = format!("PYXIS_OPENVPN_LIB_DIR_{}", target.replace('-', "_"));
    println!("cargo:rerun-if-env-changed={variable}");
    let phone = matches!(os, "android" | "ios");
    let named = env::var(&variable).ok();
    let directory = if phone {
        if env::var_os("CARGO_FEATURE_OPENVPN_NATIVE").is_none() {
            return;
        }
        named.unwrap_or_else(|| built_engine(&target))
    } else {
        match named {
            Some(directory) if os == "linux" => directory,
            _ => return,
        }
    };
    println!("cargo:rustc-cfg=phone_openvpn");
    println!("cargo:rerun-if-changed={directory}");
    println!("cargo:rustc-link-search=native={directory}");
    println!("cargo:rustc-link-lib=static=pyxis_openvpn");
    // Linux has these from its distribution.
    let kind = if phone { "static" } else { "dylib" };
    for library in ["ssl", "crypto", "lz4"] {
        println!("cargo:rustc-link-lib={kind}={library}");
    }
    // After what needs it. The names of Android's static runtime, which only the
    // linker finds: its shared one would have to ship beside the app's library.
    let runtime: &[&str] = match os {
        "android" => &["c++_static", "c++abi"],
        "ios" => &["c++"],
        _ => &["stdc++"],
    };
    for library in runtime {
        println!("cargo:rustc-link-lib={library}");
    }
}

/// An app asked to have OpenVPN must not silently come without it.
fn built_engine(target: &str) -> String {
    let name = match target {
        "aarch64-linux-android" => "android-arm64",
        "armv7-linux-androideabi" => "android-arm",
        "x86_64-linux-android" => "android-x64",
        "aarch64-apple-ios" => "ios",
        "aarch64-apple-ios-sim" => "ios-sim",
        _ => panic!("there is no OpenVPN engine for {target}"),
    };
    let workspace = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let directory = format!("{workspace}/target/openvpn-mobile/{name}/lib");
    assert!(
        Path::new(&directory).is_dir(),
        "packaging/mobile/build-openvpn.sh {name} has to run first"
    );
    directory
}

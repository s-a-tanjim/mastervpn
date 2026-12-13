fn main() {
    // Test executables are not given the application manifest, and without
    // Common Controls v6 they fail to load on Windows (STATUS_ENTRYPOINT_NOT_FOUND).
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        let manifest = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("windows-test.manifest");
        println!("cargo:rerun-if-changed={}", manifest.display());
        println!("cargo:rustc-link-arg-tests=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-tests=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "take_tray_action",
            "request_desktop_quit",
            "pending_desktop_quit",
            "cancel_desktop_quit",
            "confirm_desktop_quit",
            "preview_import",
            "complete_import",
            "complete_import_files",
            "discard_import",
            "save_import",
            "list_profiles",
            "delete_profile",
            "rename_profile",
            "runtime_status",
            "direct_network",
            "direct_statistics",
            "controller_logs",
            "connect_profile",
            "wireguard_connection_options",
            "openvpn_connection_options",
            "connect_openvpn_profile",
            "disconnect_session",
            "authentication_prompt",
            "answer_authentication",
            "diagnostics_report",
            "profile_settings",
            "preview_profile_edit",
            "save_profile_edit",
            "profile_storage_status",
            "cleanup_profile_credentials",
        ]),
    ))
    .expect("failed to build desktop permissions");
}

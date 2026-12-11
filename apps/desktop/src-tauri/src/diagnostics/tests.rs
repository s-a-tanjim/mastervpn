use super::*;
use mastervpn_core::connection::model::{SessionIdentity, TrafficStatistics};
use std::{fs, path::PathBuf};

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("mastervpn-support-test-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn status() -> ControllerStatus {
    ControllerStatus {
        version: "0.1.0".into(),
        tunnel_available: true,
        supported_protocols: vec![mastervpn_core::model::Protocol::WireGuard],
        checks: vec![],
        connection: ConnectionSnapshot::default(),
    }
}

#[test]
fn export_is_an_allowlist_even_when_every_free_text_field_contains_secrets() {
    let secret = "alice 10.8.0.2 vpn.private.example SECRET_KEY_TOKEN";
    let mut status = status();
    status.version = secret.into();
    status.checks = vec![
        ReadinessCheck {
            id: "controller-startup".into(),
            label: secret.into(),
            detail: secret.into(),
            state: CheckState::Blocked,
        },
        ReadinessCheck {
            id: "wireguard-tools".into(),
            label: secret.into(),
            detail: secret.into(),
            state: CheckState::Detected,
        },
        ReadinessCheck {
            id: secret.into(),
            label: secret.into(),
            detail: secret.into(),
            state: CheckState::Denied,
        },
    ];
    status.connection.session = Some(SessionIdentity {
        id: secret.into(),
        profile_id: secret.into(),
        profile_revision: 172937,
    });
    status.connection.sequence = secret.into();
    status.connection.routing = Some(mastervpn_core::connection::model::SessionRouting {
        mode: mastervpn_core::model::RoutingMode::Split,
        destination_count: 172939,
        local_networks_excluded: false,
        domains: None,
    });
    status.connection.statistics = Some(TrafficStatistics {
        sequence: secret.into(),
        elapsed_millis: secret.into(),
        connected_millis: secret.into(),
        received_bytes: "999999999999999".into(),
        sent_bytes: secret.into(),
        download_bytes_per_second: Some(secret.into()),
        upload_bytes_per_second: Some(secret.into()),
        current: true,
        totals_complete: true,
        handshake: None,
        latency: None,
    });
    let event = ConnectionTransition {
        sequence: "1".into(),
        elapsed_millis: "50".into(),
        phase: ConnectionPhase::Failed,
        protection: ProtectionState::Degraded,
        cleanup_required: true,
        retry_count: 2,
        failure: Some(FailureCode::ProtectionLost),
    };
    status.connection.history.events = vec![
        event.clone(),
        ConnectionTransition {
            sequence: secret.into(),
            ..event
        },
    ];
    let content = report(Ok(status)).unwrap();
    for canary in [
        "alice",
        "10.8.0.2",
        "vpn.private.example",
        "SECRET_KEY_TOKEN",
        "999999999999999",
        "172937",
        "172939",
    ] {
        assert!(!content.contains(canary), "report leaked {canary}");
    }
    let value: serde_json::Value = serde_json::from_str(&content).unwrap();
    assert!(value["controllerVersion"].is_null());
    assert_eq!(
        value["checks"],
        serde_json::json!([
            { "id": "controller-startup", "state": "blocked" },
            { "id": "wireguard-tools", "state": "detected" }
        ])
    );
    assert_eq!(value["history"]["events"].as_array().unwrap().len(), 1);
    assert_eq!(value["history"]["events"][0]["failure"], "protectionLost");
    assert_eq!(value["history"]["truncated"], true);
    assert!(value.get("profiles").is_none());
    assert!(value["connection"].get("session").is_none());
    assert!(value["connection"].get("statistics").is_none());
    assert!(value["connection"].get("routing").is_none());
}

#[test]
fn unavailable_controller_does_not_fabricate_connection_or_history() {
    for (error, access) in [
        (ClientError::NotRunning, "notRunning"),
        (ClientError::UntrustedController, "denied"),
        (ClientError::IncompatibleVersion, "incompatibleVersion"),
        (ClientError::Timeout, "unavailable"),
        (ClientError::UnsupportedPlatform, "unsupportedPlatform"),
    ] {
        let value: serde_json::Value = serde_json::from_str(&report(Err(error)).unwrap()).unwrap();
        assert_eq!(value["controllerAccess"], access);
        assert!(value["connection"].is_null());
        assert_eq!(value["history"]["events"], serde_json::json!([]));
    }
}

#[test]
fn history_and_report_remain_bounded_even_if_controller_supplies_more_events() {
    let mut status = status();
    status.connection.history.events = (0..1000)
        .map(|n| ConnectionTransition {
            sequence: n.to_string(),
            elapsed_millis: u64::MAX.to_string(),
            phase: ConnectionPhase::Reconnecting,
            protection: ProtectionState::Degraded,
            cleanup_required: true,
            retry_count: u32::MAX,
            failure: Some(FailureCode::UnsupportedConfiguration),
        })
        .collect();
    let content = report(Ok(status)).unwrap();
    assert!(content.len() < MAX_REPORT_BYTES);
    let value: serde_json::Value = serde_json::from_str(&content).unwrap();
    let events = value["history"]["events"].as_array().unwrap();
    assert_eq!(events.len(), MAX_TRANSITIONS);
    assert_eq!(events.first().unwrap()["sequence"], "968");
    assert_eq!(value["history"]["truncated"], true);
    assert_eq!(value["controllerVersion"], "0.1.0");
}

#[test]
fn writes_exactly_the_preview_once_and_requires_a_fresh_unexpired_token() {
    let directory = Directory::new();
    let mut exports = Exports::default();
    let first = exports.prepare(Ok(status())).unwrap();
    let second = exports.prepare(Err(ClientError::NotRunning)).unwrap();
    assert!(exports.save(&first.token, &directory.0).is_err());
    exports.discard(&first.token); // A late close cannot invalidate a newer preview.
    assert!(exports.save(&second.token, Path::new("relative")).is_err());
    let name = exports.save(&second.token, &directory.0).unwrap();
    assert!(name.starts_with("mastervpn-support-") && name.ends_with(".json"));
    assert_eq!(
        fs::read_to_string(directory.0.join(&name)).unwrap(),
        second.content
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(directory.0.join(&name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    assert!(exports.save(&second.token, &directory.0).is_err());
    let expired = exports.prepare(Ok(status())).unwrap();
    exports.pending.as_mut().unwrap().created =
        Instant::now() - PREVIEW_LIFETIME - Duration::from_secs(1);
    assert!(exports.save(&expired.token, &directory.0).is_err());
    assert!(exports.pending.is_none());
    let discarded = exports.prepare(Ok(status())).unwrap();
    exports.discard(&discarded.token);
    assert!(exports.save(&discarded.token, &directory.0).is_err());
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn existing_files_and_symlinks_are_never_overwritten_or_followed() {
    let directory = Directory::new();
    let original = directory.0.join("existing.json");
    fs::write(&original, "keep me").unwrap();
    assert!(save_new(&original, b"new report").is_err());
    assert_eq!(fs::read_to_string(&original).unwrap(), "keep me");
    #[cfg(unix)]
    {
        let link = directory.0.join("link.json");
        std::os::unix::fs::symlink(&original, &link).unwrap();
        assert!(save_new(&link, b"new report").is_err());
        assert_eq!(fs::read_to_string(&original).unwrap(), "keep me");
    }
}

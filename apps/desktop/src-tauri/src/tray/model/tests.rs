use super::*;
use mastervpn_core::{
    connection::model::{ConnectionSnapshot, SessionIdentity},
    model::{ProfileSummary, RoutingMode, StorageMode},
};

fn profile(id: u128, protocol: Protocol) -> ProfileRecord {
    ProfileRecord {
        id: uuid::Uuid::from_u128(id).to_string(),
        name: format!("Office {id}"),
        revision: 1,
        storage: StorageMode::Session,
        summary: ProfileSummary {
            protocol,
            addresses: vec![],
            endpoints: vec!["must-not-appear.example".into()],
            dns_servers: vec![],
            routes: vec![],
            peer_count: 1,
            routing: RoutingMode::Full,
            warnings: vec![],
            legacy_crypto: false,
            proxy: None,
            web_sign_in: None,
            shared_key: false,
            random_server: false,
        },
    }
}
fn runtime() -> RuntimeStatus {
    RuntimeStatus {
        platform: "test".into(),
        version: "test".into(),
        controller_available: true,
        controller_reachable: true,
        supported_protocols: vec![Protocol::WireGuard],
        unavailable_protocols: Vec::new(),
        supported_features: Vec::new(),
        checks: vec![],
        message: "unused".into(),
        connection: Some(ConnectionSnapshot::default()),
        lockdown: None,
        app_rules: None,
    }
}
fn session(
    status: &mut RuntimeStatus,
    id: u128,
    profile: &ProfileRecord,
    phase: Phase,
    protection: Protection,
) {
    let snapshot = status.connection.as_mut().unwrap();
    snapshot.session = Some(SessionIdentity {
        id: uuid::Uuid::from_u128(id).to_string(),
        profile_id: profile.id.clone(),
        profile_revision: profile.revision,
    });
    snapshot.phase = phase;
    snapshot.protection = protection;
}
fn publish(model: &mut Model, layout: Layout, now: Instant) {
    model.layout = Some(layout);
    model.updated = Some(now);
}

#[test]
fn profile_actions_require_idle_authorized_capabilities_and_bind_revisions() {
    let records = vec![
        profile(1, Protocol::WireGuard),
        profile(2, Protocol::OpenVPN),
    ];
    let mut status = runtime();
    let mut model = Model::default();
    let layout = model.layout(Some(&status), Some(&records));
    assert!(matches!(
        layout.entries[0].action,
        Some(TrayAction::Connect {
            profile_revision: 1,
            ..
        })
    ));
    assert!(layout.entries[1].action.is_none());
    assert!(!format!("{layout:?}").contains("must-not-appear.example"));
    let old_id = layout.entries[0].id.clone();
    let now = Instant::now();
    publish(&mut model, layout, now);
    let mut edited = records.clone();
    edited[0].revision = 2;
    let layout = model.layout(Some(&status), Some(&edited));
    publish(&mut model, layout, now);
    assert!(!model.select(&old_id, now));
    for (reachable, available, protection, cleanup) in [
        (false, true, Protection::Off, false),
        (true, false, Protection::Off, false),
        (true, true, Protection::Blocking, false),
        (true, true, Protection::Off, true),
    ] {
        status.controller_reachable = reachable;
        status.controller_available = available;
        status.connection.as_mut().unwrap().protection = protection;
        status.connection.as_mut().unwrap().cleanup_required = cleanup;
        let layout = model.layout(Some(&status), Some(&records));
        assert!(layout.entries.iter().all(|e| e.action.is_none()));
    }
    let unknown = model.layout(None, Some(&records));
    assert_eq!(unknown.connection, "Controller unavailable");
    assert_eq!(unknown.protection, None);
    status.controller_reachable = true;
    status.connection.as_mut().unwrap().protection = Protection::Blocking;
    let blocking = model.layout(Some(&status), Some(&records));
    assert_eq!(blocking.protection, Some("Blocking traffic"));
}

#[test]
fn cleanup_and_authentication_use_the_owned_session_even_after_profile_deletion() {
    let profile = profile(1, Protocol::OpenVPN);
    let mut status = runtime();
    status.supported_protocols = vec![Protocol::OpenVPN];
    session(
        &mut status,
        10,
        &profile,
        Phase::AwaitingAuthentication,
        Protection::Blocking,
    );
    let mut model = Model::default();
    let layout = model.layout(Some(&status), Some(&[]));
    assert_eq!(layout.entries.len(), 2);
    assert!(
        matches!(&layout.entries[0].action, Some(TrayAction::Authentication { session_id }) if session_id == &uuid::Uuid::from_u128(10).to_string())
    );
    assert_eq!(layout.entries[1].label, "Cancel connection");
    status.connection.as_mut().unwrap().cleanup_required = true;
    assert!(
        model.layout(Some(&status), None).entries[0]
            .action
            .is_none()
    );
    for (phase, protection, label) in [
        (Phase::Connected, Protection::Enforcing, "Disconnect"),
        (Phase::Failed, Protection::Blocking, "Restore networking"),
        (Phase::Failed, Protection::Off, "Clear failed attempt"),
    ] {
        session(&mut status, 10, &profile, phase, protection);
        status.connection.as_mut().unwrap().cleanup_required = false;
        let layout = model.layout(Some(&status), Some(&[]));
        assert_eq!(layout.entries[0].label, label);
        assert!(matches!(
            layout.entries[0].action,
            Some(TrayAction::Disconnect { .. })
        ));
    }
    status.connection.as_mut().unwrap().phase = Phase::Disconnecting;
    assert!(
        model.layout(Some(&status), None).entries[0]
            .action
            .is_none()
    );
}

#[test]
fn menu_clicks_are_fresh_single_use_bounded_and_never_retarget_replaced_rows() {
    let mut status = runtime();
    let records = vec![profile(1, Protocol::WireGuard)];
    let mut model = Model::default();
    let now = Instant::now();
    let layout = model.layout(Some(&status), Some(&records));
    let id = layout.entries[0].id.clone();
    publish(&mut model, layout, now);
    assert!(!model.select(&id, now + FRESH + Duration::from_millis(1)));
    assert!(model.select(&id, now));
    assert!(!model.select(&id, now));
    assert!(model.take(now).is_some());
    assert!(model.take(now).is_none());
    assert!(model.select(&id, now));
    assert!(model.take(now + PENDING_LIFETIME).is_none());
    session(
        &mut status,
        10,
        &records[0],
        Phase::Connected,
        Protection::Enforcing,
    );
    let layout = model.layout(Some(&status), Some(&records));
    let disconnect = layout.entries[0].id.clone();
    publish(&mut model, layout, now);
    session(
        &mut status,
        11,
        &records[0],
        Phase::Connected,
        Protection::Enforcing,
    );
    let layout = model.layout(Some(&status), Some(&records));
    publish(&mut model, layout, now);
    assert!(!model.select(&disconnect, now));
    assert!(!model.select(&id, now));
}

#[test]
fn recent_entries_are_bounded_sanitized_and_survive_temporary_metadata_unavailability() {
    let mut records: Vec<_> = (1..=12)
        .map(|id| profile(id, Protocol::WireGuard))
        .collect();
    records[3].name = "Remote & <Office>\n\u{202e}spoof".into();
    let mut status = runtime();
    let mut model = Model::default();
    for (i, profile) in records[..4].iter().enumerate() {
        session(
            &mut status,
            i as u128 + 100,
            profile,
            Phase::Connected,
            Protection::Enforcing,
        );
        model.layout(Some(&status), Some(&records));
    }
    assert_eq!(model.recent.len(), 3);
    model.layout(Some(&status), None);
    assert_eq!(model.recent.len(), 3);
    status.connection = Some(ConnectionSnapshot::default());
    let layout = model.layout(Some(&status), Some(&records));
    assert_eq!(layout.entries.len(), 8);
    assert_eq!(
        layout.entries[0].label,
        "Connect recent: Remote && <Office>spoof…"
    );
    assert_eq!(
        layout
            .entries
            .iter()
            .filter(|e| e.label.starts_with("Connect recent:"))
            .count(),
        3
    );
    assert!(menu_name(&"é".repeat(90)).chars().count() <= 60);
    model.layout(Some(&status), Some(&[]));
    assert!(model.recent.is_empty());
}

#[test]
fn lockdown_offers_a_pause_after_the_profiles_and_names_its_state() {
    use mastervpn_core::model::LockdownStatus;
    let office = profile(1, Protocol::WireGuard);
    let mut status = runtime();
    status.lockdown = Some(LockdownStatus {
        enabled: true,
        allow_lan: true,
        paused_seconds: None,
        enforced: true,
        setting_lost: false,
    });
    let mut model = Model::default();
    let layout = model.layout(Some(&status), Some(std::slice::from_ref(&office)));
    assert_eq!(layout.protection, Some("Blocking traffic"));
    let last = layout.entries.last().unwrap();
    assert_eq!(last.label, "Allow traffic for 5 minutes…");
    assert_eq!(
        last.action,
        Some(TrayAction::PauseLockdown { seconds: 300 })
    );
    // Connecting is still offered first.
    assert!(matches!(
        layout.entries[0].action,
        Some(TrayAction::Connect { .. })
    ));

    status.lockdown.as_mut().unwrap().paused_seconds = Some(120);
    let layout = model.layout(Some(&status), Some(std::slice::from_ref(&office)));
    assert_eq!(layout.protection, Some("Blocking paused"));
    assert_eq!(
        layout.entries.last().unwrap().action,
        Some(TrayAction::PauseLockdown { seconds: 0 })
    );

    status.lockdown.as_mut().unwrap().paused_seconds = None;
    status.lockdown.as_mut().unwrap().enforced = false;
    let layout = model.layout(Some(&status), Some(std::slice::from_ref(&office)));
    assert_eq!(layout.protection, Some("Protection needs attention"));

    // A session's own guard decides while it exists: no pause is offered.
    session(
        &mut status,
        9,
        &office,
        Phase::Connected,
        Protection::Enforcing,
    );
    let layout = model.layout(Some(&status), Some(std::slice::from_ref(&office)));
    assert_eq!(layout.protection, Some("Protection on"));
    assert!(
        !layout
            .entries
            .iter()
            .any(|entry| matches!(entry.action, Some(TrayAction::PauseLockdown { .. })))
    );

    status.lockdown = None;
    status.connection = Some(ConnectionSnapshot::default());
    let layout = model.layout(Some(&status), Some(std::slice::from_ref(&office)));
    assert_eq!(layout.protection, Some("Protection off"));
}

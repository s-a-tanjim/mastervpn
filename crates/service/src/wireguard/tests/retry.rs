use super::*;

#[tokio::test]
async fn staged_setup_requires_a_verified_guard_before_creating_the_link() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    let config = config();
    let routes = RoutePlan::compile(&config, RouteSelection::Full).unwrap();
    device
        .prepare(&config, &endpoints(), Some(&routes), false)
        .await
        .unwrap();
    assert!(device.journal.record().is_some());
    assert!(device.backend.link.is_none());
    assert!(device.backend.guard_state.is_none());
    assert_eq!(
        device.start_prepared().await,
        Err(EngineError::FirewallVerification)
    );
    device.arm().await.unwrap();
    assert_eq!(device.backend.guard_state, Some(None));
    device.backend.guard_state = None;
    assert_eq!(
        device.start_prepared().await,
        Err(EngineError::FirewallVerification)
    );
    assert!(!device.backend.history.contains(&"create"));
    device.stop().await.unwrap();
    assert!(device.prepared.is_none());
    assert!(device.journal.record().is_none());
}

#[tokio::test]
async fn retry_rotates_the_interface_without_releasing_or_recreating_the_guard() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    let config = config();
    let routes = RoutePlan::compile(&config, RouteSelection::Full).unwrap();
    device
        .start(&config, &endpoints(), Some(&routes))
        .await
        .unwrap();
    let id = device.id;
    let old_name = device.name.clone();
    let old_alias = device.alias.clone();
    let history_start = device.backend.history.len();
    device.reconcile(false).await.unwrap();
    assert!(device.backend.link.is_none());
    assert!(device.backend.dns.is_none());
    assert!(!device.backend.owned_routes && !device.backend.owned_rules);
    assert_eq!(device.backend.guard_state, Some(None));
    device
        .prepare(&config, &endpoints(), Some(&routes), true)
        .await
        .unwrap();
    assert_eq!(device.id, id);
    assert_ne!(device.name, old_name);
    assert_ne!(device.alias, old_alias);
    let record = device.journal.record().unwrap();
    assert!(record.interface_id.is_some());
    assert!(record.interface_index.is_none());
    assert_eq!(record.device_id, id);
    assert_eq!(serde_json::to_value(record).unwrap()["version"], 5);
    device.arm().await.unwrap();
    device.start_prepared().await.unwrap();
    assert_eq!(device.backend.guard_state, Some(Some(42)));
    assert_eq!(device.backend.link.as_ref().unwrap().name, device.name);
    assert!(!device.backend.history[history_start..].contains(&"release_guard"));
    assert!(!device.backend.history[history_start..].contains(&"arm_guard"));
    device.stop().await.unwrap();
    assert!(device.journal.record().is_none());
    assert!(device.backend.guard_state.is_none());
}

#[tokio::test]
async fn retry_requires_complete_cleanup_unchanged_policy_and_the_retained_guard() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    let config = config();
    let routes = RoutePlan::compile(&config, RouteSelection::Full).unwrap();
    device
        .start(&config, &endpoints(), Some(&routes))
        .await
        .unwrap();
    assert_eq!(
        device
            .prepare(&config, &endpoints(), Some(&routes), true)
            .await,
        Err(EngineError::CleanupIncomplete)
    );
    device.backend.fail_at = Some("verify_routes_removed");
    assert!(device.reconcile(false).await.is_err());
    assert_eq!(
        device
            .prepare(&config, &endpoints(), Some(&routes), true)
            .await,
        Err(EngineError::CleanupIncomplete)
    );
    device.backend.fail_at = None;
    device.reconcile(false).await.unwrap();
    assert_eq!(
        device
            .prepare(
                &config,
                &["192.0.2.99:51820".parse().unwrap()],
                Some(&routes),
                true
            )
            .await,
        Err(EngineError::InvalidConfiguration)
    );
    device.backend.guard_state = None;
    assert_eq!(
        device
            .prepare(&config, &endpoints(), Some(&routes), true)
            .await,
        Err(EngineError::FirewallVerification)
    );
    device.stop().await.unwrap();
}

#[tokio::test]
async fn uncertain_dns_cannot_be_cleared_by_automatic_retry() {
    let directory = Directory::new();
    let mut device = Device::new(
        FakeBackend {
            uncertain_dns: true,
            ..Default::default()
        },
        directory.open(),
    );
    let config = config();
    let routes = RoutePlan::compile(&config, RouteSelection::Full).unwrap();
    assert_eq!(
        device.start(&config, &endpoints(), Some(&routes)).await,
        Err(EngineError::DnsUncertain)
    );
    assert_eq!(
        device.reconcile(false).await,
        Err(EngineError::DnsUncertain)
    );
    assert_eq!(
        device
            .prepare(&config, &endpoints(), Some(&routes), true)
            .await,
        Err(EngineError::CleanupIncomplete)
    );
    assert!(device.backend.link.is_some());
    assert_eq!(device.backend.guard_state, Some(None));
    device.stop().await.unwrap();
}

#[tokio::test]
async fn uncertain_dns_revert_also_requires_explicit_recovery() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    let config = config();
    let routes = RoutePlan::compile(&config, RouteSelection::Full).unwrap();
    device
        .start(&config, &endpoints(), Some(&routes))
        .await
        .unwrap();
    device.backend.fail_at = Some("uncertain_clear_dns");
    assert_eq!(
        device.reconcile(false).await,
        Err(EngineError::DnsUncertain)
    );
    assert!(device.backend.link.is_some());
    let steps = device.backend.history.len();
    device.backend.fail_at = None;
    assert_eq!(
        device.reconcile(false).await,
        Err(EngineError::DnsUncertain)
    );
    assert_eq!(device.backend.history.len(), steps);
    device.stop().await.unwrap();
    assert!(device.journal.record().is_none());
}

#[tokio::test]
async fn reopened_retry_records_recover_the_new_identity_but_cannot_resume_automatically() {
    for create_link in [false, true] {
        let directory = Directory::new();
        let mut device = Device::new(FakeBackend::default(), directory.open());
        let config = config();
        let routes = RoutePlan::compile(&config, RouteSelection::Full).unwrap();
        device
            .start(&config, &endpoints(), Some(&routes))
            .await
            .unwrap();
        device.reconcile(false).await.unwrap();
        device
            .prepare(&config, &endpoints(), Some(&routes), true)
            .await
            .unwrap();
        if create_link {
            device.arm().await.unwrap();
            device.start_prepared().await.unwrap();
        }
        let expected_name = device.name.clone();
        let Device {
            backend, journal, ..
        } = device;
        drop(journal);
        let mut recovered = Device::new(backend, directory.open());
        assert_eq!(recovered.name, expected_name);
        assert_eq!(
            recovered
                .prepare(&config, &endpoints(), Some(&routes), true)
                .await,
            Err(EngineError::CleanupIncomplete)
        );
        recovered.stop().await.unwrap();
        assert!(recovered.journal.record().is_none());
        assert!(recovered.backend.link.is_none());
        assert!(recovered.backend.guard_state.is_none());
    }
}

#[tokio::test]
async fn failed_retry_journal_commit_cannot_create_a_replacement_link() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    let config = config();
    let routes = RoutePlan::compile(&config, RouteSelection::Full).unwrap();
    device
        .start(&config, &endpoints(), Some(&routes))
        .await
        .unwrap();
    device.reconcile(false).await.unwrap();
    let history_start = device.backend.history.len();
    let pending = directory.path.join("device.pending");
    fs::create_dir(&pending).unwrap();
    assert!(
        device
            .prepare(&config, &endpoints(), Some(&routes), true)
            .await
            .is_err()
    );
    assert!(device.start_prepared().await.is_err());
    assert!(!device.backend.history[history_start..].contains(&"create"));
    assert_eq!(device.backend.guard_state, Some(None));
    fs::remove_dir(pending).unwrap();
    let Device {
        backend, journal, ..
    } = device;
    drop(journal);
    let mut recovered = Device::new(backend, directory.open());
    recovered.stop().await.unwrap();
    assert!(recovered.journal.record().is_none());
}

#[tokio::test]
async fn retry_keeps_the_domain_forwarder_address_of_the_retained_guard() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    let config = config();
    let routes = RoutePlan::compile(&config, RouteSelection::Full).unwrap();
    let rules =
        mastervpn_core::domain::DomainRules::compile(&[], &["video.test".into()], &[]).unwrap();
    device.set_domains(Some(super::super::domains::DomainState::new(
        rules,
        routes.clone(),
        None,
    )));
    device
        .start(&config, &endpoints(), Some(&routes))
        .await
        .unwrap();
    let listen = device.guard.as_ref().unwrap().domains().unwrap().listen();
    device.reconcile(false).await.unwrap();
    // Each fresh session draws a new address; a retry must not.
    device
        .prepare(&config, &endpoints(), Some(&routes), true)
        .await
        .unwrap();
    assert_eq!(
        device.guard.as_ref().unwrap().domains().unwrap().listen(),
        listen
    );
    device.arm().await.unwrap();
    device.start_prepared().await.unwrap();
    device.stop().await.unwrap();
    assert!(device.journal.record().is_none());
}

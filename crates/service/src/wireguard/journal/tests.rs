use super::*;
use std::{
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
};

pub(crate) struct Directory {
    pub path: PathBuf,
}

impl Directory {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(format!("mastervpn-journal-{}", Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self { path }
    }
    pub fn open(&self) -> Journal {
        Journal::open(&self.path).unwrap()
    }
    fn write(&self, name: &str, bytes: &[u8]) {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(self.path.join(name))
            .unwrap();
        file.write_all(bytes).unwrap();
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn schema_seven_retains_exact_transport_policy_and_rejects_wireguard_recovery() {
    use mastervpn_core::{openvpn::profile::OpenVpnProfile, policy::RoutePlan};
    let directory = Directory::new();
    let profile = OpenVpnProfile::parse(
        include_str!("../../../../../experiments/openvpn/fixture.ovpn")
            .replace("proto udp", "proto tcp-client")
            .into(),
    )
    .unwrap();
    let routes =
        RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
            .unwrap();
    let guard =
        GuardPolicy::openvpn(&routes, &profile.remotes()[0].numeric_target().unwrap()).unwrap();
    let mut journal = Journal::open_transport(&directory.path).unwrap();
    assert_eq!(
        journal.prepare_transport(Uuid::new_v4(), guard.clone()),
        Err(EngineError::JournalInvalid)
    );
    journal
        .session(
            SessionOwner::new(
                1000,
                Uuid::new_v4(),
                &ProfileRef::new(&Uuid::new_v4().to_string(), 1).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    journal
        .prepare_transport(Uuid::new_v4(), guard.clone())
        .unwrap();
    assert_eq!(journal.record_index(42), Err(EngineError::JournalInvalid));
    assert_eq!(
        journal.prepare_retry(Uuid::new_v4()),
        Err(EngineError::JournalInvalid)
    );
    let original = fs::read(directory.path.join("device.json")).unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(parsed["version"], 7);
    assert_eq!(parsed["guard"]["transport"], "tcp");
    drop(journal);
    assert!(matches!(
        Journal::open(&directory.path),
        Err(EngineError::JournalInvalid)
    ));
    let journal = Journal::open_transport(&directory.path).unwrap();
    assert_eq!(journal.record().unwrap().guard.as_ref(), Some(&guard));
    journal.verify_scope().unwrap();
    drop(journal);
    for change in 0..8 {
        let mut value = parsed.clone();
        match change {
            0 => value["guard"]
                .as_object_mut()
                .unwrap()
                .remove("transport")
                .map(|_| ())
                .unwrap(),
            1 => value["guard"]["transport"] = serde_json::json!("sctp"),
            2 => value["routing"] = serde_json::json!(true),
            3 => value["interfaceIndex"] = serde_json::json!(42),
            4 => value["interfaceId"] = serde_json::json!(Uuid::new_v4()),
            5 => value["session"] = serde_json::Value::Null,
            6 => value["version"] = serde_json::json!(6),
            _ => {
                value["guard"]["endpoints"] =
                    serde_json::json!(["198.51.100.1:1194", "198.51.100.2:1194"])
            }
        }
        directory.write("device.json", &serde_json::to_vec(&value).unwrap());
        assert!(
            matches!(
                Journal::open_transport(&directory.path),
                Err(EngineError::JournalInvalid)
            ),
            "mutation {change}"
        );
    }
    directory.write("device.json", &original);
    Journal::open_transport(&directory.path)
        .unwrap()
        .clear()
        .unwrap();
}

#[test]
fn schema_eight_records_tun_intent_before_index_and_requires_valid_dns_and_owner() {
    let directory = Directory::new();
    let profile = mastervpn_core::openvpn::profile::OpenVpnProfile::parse(
        include_str!("../../../../../experiments/openvpn/fixture.ovpn")
            .to_owned()
            .into(),
    )
    .unwrap();
    let routes = mastervpn_core::policy::RoutePlan::from_destinations(&[
        "0.0.0.0/0".parse().unwrap(),
        "::/0".parse().unwrap(),
    ])
    .unwrap();
    let guard =
        GuardPolicy::openvpn(&routes, &profile.remotes()[0].numeric_target().unwrap()).unwrap();
    let dns: mastervpn_core::policy::DnsPlan =
        serde_json::from_value(serde_json::json!({"servers": ["10.8.0.1"]})).unwrap();
    let mut journal = Journal::open_transport(&directory.path).unwrap();
    let addresses = ["10.8.0.2/24".parse().unwrap()];
    assert!(
        journal
            .prepare_tun(dns.clone(), &addresses, &routes)
            .is_err()
    );
    journal
        .session(
            SessionOwner::new(
                1000,
                Uuid::new_v4(),
                &ProfileRef::new(&Uuid::new_v4().to_string(), 1).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    journal.prepare_transport(Uuid::new_v4(), guard).unwrap();
    journal
        .prepare_tun(dns.clone(), &addresses, &routes)
        .unwrap();
    assert!(journal.prepare_tun(dns, &addresses, &routes).is_err());
    let intent = journal.record().unwrap().clone();
    assert_eq!(intent.version, 8);
    assert_eq!(intent.interface_index, None);
    drop(journal);
    let mut journal = Journal::open_transport(&directory.path).unwrap();
    assert_eq!(journal.record(), Some(&intent));
    journal.record_index(42).unwrap();
    assert_eq!(
        journal.prepare_retry(Uuid::new_v4()),
        Err(EngineError::JournalInvalid)
    );
    let original = fs::read(directory.path.join("device.json")).unwrap();
    drop(journal);
    assert!(matches!(
        Journal::open(&directory.path),
        Err(EngineError::JournalInvalid)
    ));
    let mut journal = Journal::open_transport(&directory.path).unwrap();
    assert_eq!(journal.record().unwrap().interface_index.unwrap().get(), 42);
    journal.clear().unwrap();
    drop(journal);
    for change in 0..7 {
        let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
        match change {
            0 => value["guard"]["dns"] = serde_json::Value::Null,
            1 => value["guard"]["dns"] = serde_json::json!({"servers": []}),
            2 => value["guard"]["transport"] = serde_json::Value::Null,
            3 => value["session"] = serde_json::Value::Null,
            4 => value["routing"] = serde_json::json!(false),
            5 => value["interfaceId"] = serde_json::json!(Uuid::new_v4()),
            _ => value["interfaceIndex"] = serde_json::json!(0),
        }
        directory.write("device.json", &serde_json::to_vec(&value).unwrap());
        assert!(
            matches!(
                Journal::open_transport(&directory.path),
                Err(EngineError::JournalInvalid)
            ),
            "{change}"
        );
    }
}

#[test]
fn schema_six_binds_owner_and_session_through_retry_and_recovery() {
    use mastervpn_core::{
        config::parse_profile,
        policy::{DnsPlan, RoutePlan, RouteSelection},
    };
    let directory = Directory::new();
    let config = parse_profile(zeroize::Zeroizing::new(
        include_str!("../../../../../tests/fixtures/wireguard-test.conf").into(),
    ))
    .unwrap();
    let routes = RoutePlan::compile(&config.wireguard, RouteSelection::Full).unwrap();
    let guard = GuardPolicy::compile(&routes, &["192.0.2.2:51820".parse().unwrap()])
        .unwrap()
        .with_dns(DnsPlan::compile(&config.wireguard, &routes).unwrap())
        .unwrap();
    let profile = ProfileRef::new(&Uuid::new_v4().to_string(), 3).unwrap();
    let owner = SessionOwner::new(1000, Uuid::new_v4(), &profile).unwrap();
    let mut journal = directory.open();
    journal.session(owner.clone()).unwrap();
    journal.prepare_guarded(Uuid::new_v4(), guard).unwrap();
    drop(journal);
    let mut journal = directory.open();
    assert_eq!(journal.record().unwrap().session.as_ref(), Some(&owner));
    assert_eq!(journal.record().unwrap().version, 6);
    assert!(journal.record().unwrap().interface_id.is_none());
    assert!(
        journal
            .session(SessionOwner::new(1001, owner.session_id, &profile).unwrap())
            .is_err()
    );
    assert!(
        journal
            .session(SessionOwner::new(1000, Uuid::new_v4(), &profile).unwrap())
            .is_err()
    );
    journal.session(owner.clone()).unwrap();
    journal.prepare_retry(Uuid::new_v4()).unwrap();
    let original = serde_json::to_value(journal.record().unwrap()).unwrap();
    drop(journal);
    assert_eq!(
        directory.open().record().unwrap().session.as_ref(),
        Some(&owner)
    );
    for variant in 0..8 {
        let mut value = original.clone();
        match variant {
            0 => value["session"]["uid"] = serde_json::json!(0),
            1 => value["session"]["uid"] = serde_json::json!(u32::MAX),
            2 => value["session"]["sessionId"] = serde_json::json!(Uuid::nil()),
            3 => value["session"]["profileId"] = serde_json::json!(Uuid::nil()),
            4 => value["session"]["profileRevision"] = serde_json::json!(0),
            5 => value["version"] = serde_json::json!(5),
            6 => {
                value.as_object_mut().unwrap().remove("session");
            }
            _ => {
                value["guard"].as_object_mut().unwrap().remove("dns");
            }
        }
        directory.write("device.json", &serde_json::to_vec(&value).unwrap());
        assert_eq!(
            Journal::open(&directory.path).err(),
            Some(EngineError::JournalInvalid)
        );
    }
    directory.write("device.json", &serde_json::to_vec(&original).unwrap());
    let mut journal = directory.open();
    journal.clear().unwrap();
    assert!(journal.pending_session.is_none());
    assert!(journal.record().is_none());
}

#[test]
fn persists_intent_and_index_across_reopen_then_clears_after_reconciliation() {
    let directory = Directory::new();
    let id = Uuid::new_v4();
    let mut journal = directory.open();
    journal.prepare(id, false).unwrap();
    drop(journal);
    let mut journal = directory.open();
    assert_eq!(journal.record().unwrap().device_id, id);
    assert_eq!(journal.record().unwrap().interface_index, None);
    journal.record_index(42).unwrap();
    drop(journal);
    let mut journal = directory.open();
    assert_eq!(journal.record().unwrap().interface_index.unwrap().get(), 42);
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(directory.path.join("device.json")).unwrap()).unwrap();
    let mut fields: Vec<_> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort();
    assert_eq!(
        fields,
        ["deviceId", "interfaceIndex", "routing", "scope", "version"]
    );
    journal.clear().unwrap();
    drop(journal);
    assert!(directory.open().record().is_none());
    assert!(!directory.path.join("device.json").exists());
}

#[test]
fn reads_legacy_device_records_but_requires_routing_intent_in_schema_two() {
    let directory = Directory::new();
    let mut journal = directory.open();
    journal.prepare(Uuid::new_v4(), true).unwrap();
    let mut value = serde_json::to_value(journal.record().unwrap()).unwrap();
    drop(journal);
    value.as_object_mut().unwrap().remove("routing");
    directory.write("device.json", &serde_json::to_vec(&value).unwrap());
    assert_eq!(
        Journal::open(&directory.path).err(),
        Some(EngineError::JournalInvalid)
    );
    value["version"] = serde_json::json!(1);
    directory.write("device.json", &serde_json::to_vec(&value).unwrap());
    let journal = directory.open();
    assert_eq!(journal.record().unwrap().routing, None);
}

#[test]
fn schema_three_preserves_validated_guard_policy_without_credentials() {
    use mastervpn_core::{
        config::parse_profile,
        policy::{RoutePlan, RouteSelection},
    };
    let directory = Directory::new();
    let config = parse_profile(zeroize::Zeroizing::new(
        include_str!("../../../../../tests/fixtures/wireguard-test.conf").into(),
    ))
    .unwrap();
    let routes = RoutePlan::compile(&config.wireguard, RouteSelection::Full).unwrap();
    let guard = GuardPolicy::compile(&routes, &["192.0.2.2:51820".parse().unwrap()]).unwrap();
    let mut journal = directory.open();
    journal
        .prepare_guarded(Uuid::new_v4(), guard.clone())
        .unwrap();
    drop(journal);
    let journal = directory.open();
    assert_eq!(journal.record().unwrap().guard.as_ref(), Some(&guard));
    assert_eq!(journal.record().unwrap().version, 3);
    let mut value = serde_json::to_value(journal.record().unwrap()).unwrap();
    drop(journal);
    assert!(!value.to_string().contains("PrivateKey"));
    for field in ["destinations", "endpoints"] {
        let mut invalid = value.clone();
        invalid["guard"][field] = serde_json::json!([]);
        directory.write("device.json", &serde_json::to_vec(&invalid).unwrap());
        assert_eq!(
            Journal::open(&directory.path).err(),
            Some(EngineError::JournalInvalid)
        );
    }
    value["routing"] = serde_json::json!(false);
    directory.write("device.json", &serde_json::to_vec(&value).unwrap());
    assert_eq!(
        Journal::open(&directory.path).err(),
        Some(EngineError::JournalInvalid)
    );
}

#[test]
fn schema_four_requires_consistent_dns_intent_and_preserves_legacy_guards() {
    use mastervpn_core::{
        config::parse_profile,
        policy::{DnsPlan, RoutePlan, RouteSelection},
    };
    let directory = Directory::new();
    let profile = parse_profile(zeroize::Zeroizing::new(
        include_str!("../../../../../tests/fixtures/wireguard-test.conf").into(),
    ))
    .unwrap();
    let routes = RoutePlan::compile(&profile.wireguard, RouteSelection::Full).unwrap();
    let dns = DnsPlan::compile(&profile.wireguard, &routes).unwrap();
    let guard = GuardPolicy::compile(&routes, &["192.0.2.2:51820".parse().unwrap()])
        .unwrap()
        .with_dns(dns.clone())
        .unwrap();
    let mut journal = directory.open();
    journal.prepare_guarded(Uuid::new_v4(), guard).unwrap();
    let original = serde_json::to_value(journal.record().unwrap()).unwrap();
    assert_eq!(original["version"], 4);
    drop(journal);
    assert_eq!(
        directory
            .open()
            .record()
            .unwrap()
            .guard
            .as_ref()
            .unwrap()
            .dns(),
        Some(&dns)
    );
    let mut retry = directory.open();
    let next_id = Uuid::new_v4();
    retry.prepare_retry(next_id).unwrap();
    drop(retry);
    let current = directory.open();
    assert_eq!(current.record().unwrap().interface_id, Some(next_id));
    assert!(current.record().unwrap().interface_index.is_none());
    let retry_record = serde_json::to_value(current.record().unwrap()).unwrap();
    drop(current);
    for variant in 0..5 {
        let mut value = retry_record.clone();
        match variant {
            0 => value["version"] = serde_json::json!(4),
            1 => {
                value.as_object_mut().unwrap().remove("interfaceId");
            }
            2 => value["interfaceId"] = serde_json::json!(Uuid::nil()),
            3 => value["interfaceId"] = value["deviceId"].clone(),
            _ => {
                value["guard"].as_object_mut().unwrap().remove("dns");
            }
        }
        directory.write("device.json", &serde_json::to_vec(&value).unwrap());
        assert_eq!(
            Journal::open(&directory.path).err(),
            Some(EngineError::JournalInvalid)
        );
    }
    for variant in 0..3 {
        let mut value = original.clone();
        match variant {
            0 => value["version"] = serde_json::json!(3),
            1 => {
                value["guard"].as_object_mut().unwrap().remove("dns");
            }
            _ => value["guard"]["dns"]["servers"] = serde_json::json!(["127.0.0.53"]),
        }
        directory.write("device.json", &serde_json::to_vec(&value).unwrap());
        assert_eq!(
            Journal::open(&directory.path).err(),
            Some(EngineError::JournalInvalid)
        );
    }
    let mut legacy = original;
    legacy["version"] = serde_json::json!(3);
    legacy["guard"].as_object_mut().unwrap().remove("dns");
    directory.write("device.json", &serde_json::to_vec(&legacy).unwrap());
    assert!(
        directory
            .open()
            .record()
            .unwrap()
            .guard
            .as_ref()
            .unwrap()
            .dns()
            .is_none()
    );
}

#[test]
fn a_record_with_the_most_domain_patterns_of_the_longest_names_round_trips() {
    use mastervpn_core::{
        config::parse_profile,
        domain::{DomainRules, MAX_PATTERNS},
        policy::{DnsPlan, RoutePlan, RouteSelection},
    };
    let directory = Directory::new();
    let profile = parse_profile(zeroize::Zeroizing::new(
        include_str!("../../../../../tests/fixtures/wireguard-test.conf").into(),
    ))
    .unwrap();
    let routes = RoutePlan::compile(&profile.wireguard, RouteSelection::Full).unwrap();
    let dns = DnsPlan::compile(&profile.wireguard, &routes).unwrap();
    // `*.` and a 253-byte name: three 63-byte labels, then 56 bytes and `.test`.
    let pattern = |index: usize| {
        format!(
            "*.{index:05}{}.{}.{}.{}.test",
            "a".repeat(58),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(56)
        )
    };
    let tunnel: Vec<String> = (0..MAX_PATTERNS / 2).map(pattern).collect();
    let direct: Vec<String> = (MAX_PATTERNS / 2..MAX_PATTERNS).map(pattern).collect();
    assert_eq!(tunnel[0].len(), 255);
    let rules = DomainRules::compile(&tunnel, &direct, &[]).unwrap();
    let guard = GuardPolicy::compile(&routes, &["192.0.2.2:51820".parse().unwrap()])
        .unwrap()
        .with_dns(dns)
        .unwrap()
        .with_domains(rules.clone(), "127.77.4.9".parse().unwrap())
        .unwrap();
    let mut journal = directory.open();
    journal
        .prepare_guarded(Uuid::new_v4(), guard.clone())
        .unwrap();
    drop(journal);
    let size = fs::metadata(directory.path.join("device.json"))
        .unwrap()
        .len();
    assert!(size > mastervpn_ipc::frame::MAX_MESSAGE_BYTES as u64 && size < MAX_RECORD_BYTES);
    let reopened = directory.open();
    let saved = reopened.record().unwrap().guard.as_ref().unwrap();
    assert_eq!(saved, &guard);
    assert_eq!(saved.domains().unwrap().rules(), &rules);
}

#[test]
fn locks_against_other_openers_and_preserves_unfinished_work() {
    let directory = Directory::new();
    let mut journal = directory.open();
    journal.prepare(Uuid::new_v4(), false).unwrap();
    assert!(matches!(
        Journal::open(&directory.path),
        Err(EngineError::JournalInUse)
    ));
    assert_eq!(
        journal.prepare(Uuid::new_v4(), false),
        Err(EngineError::CleanupIncomplete)
    );
    drop(journal);
    assert!(directory.open().record().is_some());
}

#[test]
fn releases_lock_even_while_a_helper_retains_the_open_file_description() {
    let directory = Directory::new();
    let journal = directory.open();
    // dup and fork share the same open file description. Keep that reference
    // alive to reproduce the close-before-helper-exec race deterministically.
    let inherited = journal._lock.0.try_clone().unwrap();
    drop(journal);
    let reopened = directory.open();
    drop(inherited);
    assert_eq!(
        Journal::open(&directory.path).err(),
        Some(EngineError::JournalInUse)
    );
    drop(reopened);
    assert!(directory.open().record().is_none());
}

#[test]
fn rejects_corrupt_oversized_and_unknown_records_without_removing_evidence() {
    let directory = Directory::new();
    let mut journal = directory.open();
    journal.prepare(Uuid::new_v4(), false).unwrap();
    let valid = serde_json::to_value(journal.record().unwrap()).unwrap();
    drop(journal);
    let mut invalid = vec![
        b"{unfinished".to_vec(),
        vec![b' '; MAX_RECORD_BYTES as usize + 1],
    ];
    for (field, replacement) in [
        ("version", serde_json::json!(3)),
        ("unknown", serde_json::json!(true)),
        ("interfaceIndex", serde_json::json!(0)),
        ("deviceId", serde_json::json!(Uuid::nil())),
    ] {
        let mut changed = valid.clone();
        changed[field] = replacement;
        invalid.push(serde_json::to_vec(&changed).unwrap());
    }
    for (index, bytes) in invalid.into_iter().enumerate() {
        directory.write("device.json", &bytes);
        assert_eq!(
            Journal::open(&directory.path).err(),
            Some(EngineError::JournalInvalid),
            "invalid case {index}"
        );
        assert_eq!(fs::read(directory.path.join("device.json")).unwrap(), bytes);
    }
}

#[test]
fn refuses_records_from_other_boots_or_namespaces() {
    let directory = Directory::new();
    let mut journal = directory.open();
    journal.prepare(Uuid::new_v4(), false).unwrap();
    let record = journal.record().unwrap().clone();
    drop(journal);
    for field in ["boot", "device", "inode"] {
        let mut changed = record.clone();
        match field {
            "boot" => changed.scope.boot_id = Uuid::new_v4(),
            "device" => changed.scope.namespace_device += 1,
            _ => changed.scope.namespace_inode += 1,
        }
        directory.write("device.json", &serde_json::to_vec(&changed).unwrap());
        assert!(matches!(
            Journal::open(&directory.path),
            Err(EngineError::JournalScopeMismatch)
        ));
        assert!(directory.path.join("device.json").exists());
    }
}

#[test]
fn rejects_symlinks_hard_links_and_non_private_paths() {
    let directory = Directory::new();
    let target = Directory::new();
    target.write("victim", b"leave this alone");
    for name in ["device.lock", "device.json", "device.pending"] {
        symlink(target.path.join("victim"), directory.path.join(name)).unwrap();
        assert!(Journal::open(&directory.path).is_err());
        fs::remove_file(directory.path.join(name)).unwrap();
    }
    fs::hard_link(
        target.path.join("victim"),
        directory.path.join("device.json"),
    )
    .unwrap();
    assert!(matches!(
        Journal::open(&directory.path),
        Err(EngineError::JournalInvalid)
    ));
    assert_eq!(
        fs::read(target.path.join("victim")).unwrap(),
        b"leave this alone"
    );
    fs::remove_file(directory.path.join("device.json")).unwrap();
    fs::set_permissions(&directory.path, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        Journal::open(&directory.path),
        Err(EngineError::JournalInvalid)
    ));
    fs::set_permissions(&directory.path, fs::Permissions::from_mode(0o700)).unwrap();
    let link = directory.path.join("linked");
    symlink(&target.path, &link).unwrap();
    assert!(matches!(
        Journal::open(&link),
        Err(EngineError::JournalInvalid)
    ));
}

#[test]
fn a_write_that_fails_leaves_nothing_in_the_way_of_the_next() {
    let directory = Directory::new();
    let mut journal = directory.open();
    journal.prepare(Uuid::new_v4(), true).unwrap();
    let before = fs::read(directory.path.join("device.json")).unwrap();
    // Begun and then failed: the record cannot take the place of a directory.
    fs::rename(
        directory.path.join("device.json"),
        directory.path.join("aside"),
    )
    .unwrap();
    fs::create_dir(directory.path.join("device.json")).unwrap();
    assert_eq!(journal.record_index(7), Err(EngineError::JournalIo));
    assert!(!directory.path.join("device.pending").exists());
    fs::remove_dir(directory.path.join("device.json")).unwrap();
    fs::rename(
        directory.path.join("aside"),
        directory.path.join("device.json"),
    )
    .unwrap();
    assert_eq!(
        fs::read(directory.path.join("device.json")).unwrap(),
        before
    );
    journal.record_index(7).unwrap();
    drop(journal);
    let record = directory.open().record().unwrap().clone();
    assert_eq!(record.interface_index, NonZeroU32::new(7));
}

#[test]
fn discards_only_uncommitted_pending_data_and_keeps_the_previous_record() {
    let directory = Directory::new();
    directory.write("device.pending", b"interrupted first write");
    let mut journal = directory.open();
    assert!(journal.record().is_none());
    assert!(!directory.path.join("device.pending").exists());
    let id = Uuid::new_v4();
    journal.prepare(id, false).unwrap();
    drop(journal);
    directory.write("device.pending", b"interrupted index update");
    let journal = directory.open();
    assert_eq!(journal.record().unwrap().device_id, id);
    assert_eq!(journal.record().unwrap().interface_index, None);
    assert!(!directory.path.join("device.pending").exists());
}

#[test]
fn keeps_writes_relative_to_the_opened_directory_descriptor() {
    let directory = Directory::new();
    let path = directory.path.join("journal");
    let moved = directory.path.join("moved");
    let mut journal = Journal::open(&path).unwrap();
    fs::rename(&path, &moved).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("device.json"), b"unrelated replacement directory").unwrap();
    journal.prepare(Uuid::new_v4(), false).unwrap();
    journal.clear().unwrap();
    assert_eq!(
        fs::read(path.join("device.json")).unwrap(),
        b"unrelated replacement directory"
    );
    assert!(!moved.join("device.json").exists());
}

#[test]
fn schemas_nine_and_ten_track_remote_access_links_helpers_and_dns() {
    use super::super::firewall::{GuardRemote, HelperTransport};
    use mastervpn_core::{model::Protocol, policy::RoutePlan};
    let directory = Directory::new();
    let routes = RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap()]).unwrap();
    let guard = GuardPolicy::remote_access(
        &routes,
        &["203.0.113.10:500".parse().unwrap()],
        GuardRemote {
            link: "mvpp0123456789a".into(),
            reqid: Some(9),
            helpers: vec![HelperTransport::L2tp("203.0.113.10:1701".parse().unwrap())],
        },
    )
    .unwrap();
    let remote = RemoteRecord {
        protocol: Protocol::L2TP,
        if_id: None,
        children: Vec::new(),
    };
    let owner = SessionOwner::new(
        1000,
        Uuid::new_v4(),
        &ProfileRef::new(&Uuid::new_v4().to_string(), 1).unwrap(),
    )
    .unwrap();
    // Other kinds of journal refuse the schema, and it needs an owner.
    let mut wireguard = Directory::new().open();
    assert!(
        wireguard
            .prepare_guarded(Uuid::new_v4(), guard.clone())
            .is_err()
    );
    let mut journal = Journal::open_remote(&directory.path).unwrap();
    assert_eq!(
        journal.prepare_remote(Uuid::new_v4(), guard.clone(), remote.clone()),
        Err(EngineError::JournalInvalid)
    );
    journal.session(owner).unwrap();
    journal
        .prepare_remote(Uuid::new_v4(), guard.clone(), remote.clone())
        .unwrap();
    assert_eq!(journal.record_index(7), Err(EngineError::JournalInvalid));
    let child = ChildRecord {
        pid: 4242,
        start_time: 99,
        program_device: 1,
        program_inode: 2,
    };
    journal.record_child(child).unwrap();
    drop(journal);
    assert!(matches!(
        Journal::open_transport(&directory.path),
        Err(EngineError::JournalInvalid)
    ));
    let mut journal = Journal::open_remote(&directory.path).unwrap();
    let record = journal.record().unwrap();
    assert_eq!(record.version, 9);
    assert_eq!(record.remote.as_ref().unwrap().children, vec![child]);
    // A retry needs every helper gone first.
    assert_eq!(
        journal.prepare_remote_retry(),
        Err(EngineError::JournalInvalid)
    );
    let dns = serde_json::from_value(serde_json::json!({"servers": ["198.51.100.53"]})).unwrap();
    let linked = journal
        .prepare_link(dns, &["10.8.0.2/32".parse().unwrap()], &routes)
        .unwrap();
    assert!(linked.dns().is_some());
    journal.record_index(7).unwrap();
    let saved = fs::read(directory.path.join("device.json")).unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(parsed["version"], 10);
    assert_eq!(parsed["remote"]["protocol"], "L2TP");
    drop(journal);
    for change in 0..5 {
        let mut value = parsed.clone();
        match change {
            0 => value
                .as_object_mut()
                .unwrap()
                .remove("remote")
                .map(|_| ())
                .unwrap(),
            1 => value["remote"]["protocol"] = serde_json::json!("OpenVPN"),
            2 => value["remote"]["children"] = serde_json::json!([{"pid": 1, "startTime": 5}]),
            3 => value["guard"]
                .as_object_mut()
                .unwrap()
                .remove("remote")
                .map(|_| ())
                .unwrap(),
            _ => value["version"] = serde_json::json!(8),
        }
        directory.write("device.json", &serde_json::to_vec(&value).unwrap());
        assert!(
            matches!(
                Journal::open_remote(&directory.path),
                Err(EngineError::JournalInvalid)
            ),
            "mutation {change}"
        );
    }
    directory.write("device.json", &saved);
    let mut journal = Journal::open_remote(&directory.path).unwrap();
    journal.clear_children().unwrap();
    let retained = journal.prepare_remote_retry().unwrap();
    assert!(retained.dns().is_none());
    assert_eq!(journal.record().unwrap().interface_index, None);
    journal.clear().unwrap();
}

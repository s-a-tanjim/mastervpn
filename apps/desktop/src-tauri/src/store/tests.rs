use super::*;
use crate::saved_settings::SavedSettings;
use mastervpn_core::{
    config::{ValidatedProfile, parse_profile},
    import::parse_import,
};
use std::sync::{Arc, Mutex};

#[derive(Default, Clone)]
pub(super) struct Vault {
    secrets: Arc<Mutex<BTreeMap<String, String>>>,
    logins: Arc<Mutex<BTreeMap<String, String>>>,
    fail: bool,
    fail_delete: bool,
    fail_after_save: bool,
}
/// A keyring without a password would damage anything else on a restart.
fn assert_one_line(secret: &str) {
    assert!(
        secret.bytes().all(|byte| byte.is_ascii_graphic()),
        "a secret reached the credential store unencoded"
    );
}
impl CredentialStore for Vault {
    fn load(&self, id: &str) -> Result<Option<Zeroizing<String>>, String> {
        if self.fail {
            return Err("locked".into());
        }
        Ok(self
            .secrets
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .map(Zeroizing::new))
    }
    fn save(&self, id: &str, secret: &str) -> Result<(), String> {
        assert_one_line(secret);
        if self.fail {
            return Err("locked".into());
        }
        self.secrets
            .lock()
            .unwrap()
            .insert(id.into(), secret.into());
        if self.fail_after_save {
            return Err("write acknowledgement lost".into());
        }
        Ok(())
    }
    fn delete(&self, id: &str) -> Result<(), String> {
        if self.fail || self.fail_delete {
            return Err("locked".into());
        }
        self.secrets.lock().unwrap().remove(id);
        Ok(())
    }
    fn load_login(&self, id: &str) -> Result<Option<Zeroizing<String>>, String> {
        if self.fail {
            return Err("locked".into());
        }
        Ok(self
            .logins
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .map(Zeroizing::new))
    }
    fn save_login(&self, id: &str, secret: &str) -> Result<(), String> {
        assert_one_line(secret);
        if self.fail {
            return Err("locked".into());
        }
        self.logins.lock().unwrap().insert(id.into(), secret.into());
        Ok(())
    }
    fn delete_login(&self, id: &str) -> Result<(), String> {
        if self.fail {
            return Err("locked".into());
        }
        self.logins.lock().unwrap().remove(id);
        Ok(())
    }
}
fn fixture() -> ValidatedProfile {
    parse_profile(Zeroizing::new(
        include_str!("../../../../../tests/fixtures/wireguard-test.conf").into(),
    ))
    .unwrap()
}

/// A WireGuard profile whose server is `host`.
pub(super) fn wireguard(host: &str) -> ValidatedProfile {
    let source = fixture().source;
    let line = source
        .lines()
        .find(|line| line.starts_with("Endpoint"))
        .unwrap();
    parse_profile(Zeroizing::new(
        source.replace(line, &format!("Endpoint = {host}:51820")),
    ))
    .unwrap()
}

fn edited() -> ValidatedProfile {
    parse_profile(Zeroizing::new(
        fixture().source.replace("10.8.0.1", "10.8.0.53"),
    ))
    .unwrap()
}

struct Directory(std::path::PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("mastervpn-profile-test-{}", Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn migration_backs_up_metadata_preserves_legacy_credentials_and_locks_the_store() {
    let directory = Directory::new();
    let id = Uuid::new_v4().to_string();
    let vault = Vault::default();
    vault
        .secrets
        .lock()
        .unwrap()
        .insert(id.clone(), fixture().source.to_string());
    let db = Connection::open(directory.0.join("profiles.db")).unwrap();
    db.execute_batch("CREATE TABLE profiles (id TEXT PRIMARY KEY, name TEXT NOT NULL, summary TEXT NOT NULL); PRAGMA user_version = 1;").unwrap();
    db.execute(
        "INSERT INTO profiles VALUES (?1, 'Office', ?2)",
        params![id, serde_json::to_string(&fixture().summary).unwrap()],
    )
    .unwrap();
    drop(db);
    let mut store = ProfileStore::open(
        &directory.0,
        Vault {
            fail: true,
            ..vault.clone()
        },
    )
    .unwrap();
    assert_eq!(store.list().unwrap()[0].revision, 1); // Migration does not unlock the vault.
    store.vault.fail = false;
    assert_eq!(
        store.load(&id).unwrap().profile.source().as_str(),
        fixture().source.as_str()
    );
    // Read intact once, the old value takes the one-line form where a restart
    // of the keyring could damage it, and stays as it was elsewhere.
    let stored = vault.secrets.lock().unwrap()[&id].clone();
    assert_eq!(
        secret_text::decode(&stored).is_some(),
        cfg!(target_os = "linux")
    );
    assert_eq!(
        store.load(&id).unwrap().profile.source().as_str(),
        fixture().source.as_str()
    );
    assert!(!store.cleanup_required().unwrap());
    assert!(
        ProfileStore::open(&directory.0, vault.clone())
            .err()
            .unwrap()
            .contains("Another MasterVPN")
    );
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "store::tests::profile_store_lock_child"])
        .env("MASTERVPN_PROFILE_LOCK_TEST", &directory.0)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
    let backups = std::fs::read_dir(&directory.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("profiles-v1-backup-")
        })
        .collect::<Vec<_>>();
    assert_eq!(backups.len(), 1);
    let backup = Connection::open(&backups[0]).unwrap();
    assert_eq!(
        backup
            .pragma_query_value::<u32, _>(None, "user_version", |r| r.get(0))
            .unwrap(),
        1
    );
    assert_eq!(
        backup
            .query_row::<String, _, _>("SELECT id FROM profiles", [], |r| r.get(0))
            .unwrap(),
        id
    );
    drop(backup);
    assert!(
        !std::fs::read(&backups[0])
            .unwrap()
            .windows(5)
            .any(|w| w == b"AQEBA")
    );
    drop(store);
    let reopened = ProfileStore::open(&directory.0, vault).unwrap();
    assert_eq!(reopened.record(&id).unwrap().revision, 1);
}

#[test]
fn profile_store_lock_child() {
    let Some(directory) = std::env::var_os("MASTERVPN_PROFILE_LOCK_TEST") else {
        return;
    };
    assert!(ProfileStore::open(std::path::Path::new(&directory), Vault::default()).is_err());
}

#[cfg(unix)]
#[test]
fn closing_store_releases_lock_even_while_a_forked_descriptor_survives() {
    let directory = Directory::new();
    let store = ProfileStore::open(&directory.0, Vault::default()).unwrap();
    // A concurrent fork can retain this open-file description until the child execs.
    let inherited = store._lock.as_ref().unwrap().0.try_clone().unwrap();
    assert!(ProfileStore::open(&directory.0, Vault::default()).is_err());
    drop(store);
    let reopened = ProfileStore::open(&directory.0, Vault::default()).unwrap();
    assert!(ProfileStore::open(&directory.0, Vault::default()).is_err());
    drop(inherited);
    assert!(ProfileStore::open(&directory.0, Vault::default()).is_err());
    drop(reopened);
    assert!(ProfileStore::open(&directory.0, Vault::default()).is_ok());
}

#[test]
fn edits_use_new_credentials_preserve_active_values_and_reject_stale_revisions() {
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), Vault::default()).unwrap();
    for remember in [false, true] {
        let initial = store.save("Office", &fixture(), remember).unwrap();
        let pinned = store.load(&initial.id).unwrap();
        store.rename(&initial.id, "Renamed").unwrap();
        let updated = store.update(&initial.id, 1, &edited()).unwrap();
        assert_eq!(updated.id, initial.id);
        assert_eq!(updated.revision, 2);
        assert_eq!(updated.name, "Renamed");
        assert_eq!(pinned.record.revision, 1);
        assert_eq!(pinned.profile.source().as_str(), fixture().source.as_str());
        assert_eq!(
            store.load(&initial.id).unwrap().profile.source().as_str(),
            edited().source.as_str()
        );
        assert!(
            store
                .update(&initial.id, 1, &fixture())
                .unwrap_err()
                .contains("changed")
        );
        assert_eq!(store.record(&initial.id).unwrap().revision, 2);
        if remember {
            assert_eq!(store.vault.secrets.lock().unwrap().len(), 1);
        }
        store.delete(&initial.id).unwrap();
    }
}

#[test]
fn failed_or_interrupted_writes_leave_recoverable_slots_and_do_not_replace_current_credentials() {
    let directory = Directory::new();
    let vault = Vault::default();
    let mut store = ProfileStore::open(&directory.0, vault.clone()).unwrap();
    let initial = store.save("Office", &fixture(), true).unwrap();
    store.db.execute_batch("CREATE TRIGGER reject_edit BEFORE UPDATE ON profiles BEGIN SELECT RAISE(FAIL, 'simulated'); END;").unwrap();
    assert!(store.update(&initial.id, 1, &edited()).is_err());
    assert_eq!(store.record(&initial.id).unwrap().revision, 1);
    assert_eq!(
        store.load(&initial.id).unwrap().profile.source().as_str(),
        fixture().source.as_str()
    );
    assert!(store.cleanup_required().unwrap());
    assert_eq!(vault.secrets.lock().unwrap().len(), 2);
    store.db.execute_batch("DROP TRIGGER reject_edit;").unwrap();
    drop(store); // Reopen at the durable boundary between keychain write and metadata commit.
    let mut store = ProfileStore::open(&directory.0, vault.clone()).unwrap();
    store.cleanup().unwrap();
    assert_eq!(vault.secrets.lock().unwrap().len(), 1);
    assert_eq!(
        store.load(&initial.id).unwrap().profile.source().as_str(),
        fixture().source.as_str()
    );
    store.vault.fail_after_save = true;
    assert!(store.update(&initial.id, 1, &edited()).is_err());
    store.vault.fail_after_save = false;
    assert_eq!(store.record(&initial.id).unwrap().revision, 1);
    assert!(store.cleanup_required().unwrap());
    store.cleanup().unwrap();
    assert_eq!(vault.secrets.lock().unwrap().len(), 1);
    let absent = Uuid::new_v4().to_string();
    store
        .db
        .execute("INSERT INTO credential_slots VALUES (?1)", [absent])
        .unwrap();
    store.cleanup().unwrap(); // Intent committed before a keychain write is also recoverable.
    assert!(!store.cleanup_required().unwrap());
}

#[test]
fn committed_edits_and_deletions_expose_failed_cleanup_without_losing_current_keys() {
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), Vault::default()).unwrap();
    let initial = store.save("Office", &fixture(), true).unwrap();
    store.vault.fail_delete = true;
    assert_eq!(store.update(&initial.id, 1, &edited()).unwrap().revision, 2);
    assert!(store.cleanup_required().unwrap());
    assert_eq!(
        store.load(&initial.id).unwrap().profile.source().as_str(),
        edited().source.as_str()
    );
    assert!(store.update(&initial.id, 2, &fixture()).is_err()); // No unbounded accumulation while locked.
    assert_eq!(store.vault.secrets.lock().unwrap().len(), 2);
    store.vault.fail_delete = false;
    store.cleanup().unwrap();
    assert_eq!(store.vault.secrets.lock().unwrap().len(), 1);
    store.vault.fail_delete = true;
    assert!(
        store
            .delete(&initial.id)
            .unwrap_err()
            .contains("local profile was removed")
    );
    assert!(store.list().unwrap().is_empty());
    assert!(store.cleanup_required().unwrap());
    store.vault.fail_delete = false;
    store.cleanup().unwrap();
    assert!(store.vault.secrets.lock().unwrap().is_empty());
    assert!(!store.cleanup_required().unwrap());
}

#[test]
fn persists_metadata_separately_from_secret_and_deletes_both() {
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), Vault::default()).unwrap();
    let record = store.save("Office", &fixture(), true).unwrap();
    let summary: String = store
        .db
        .query_row("SELECT summary FROM profiles", [], |r| r.get(0))
        .unwrap();
    assert!(!summary.contains("AQEBA"));
    assert_eq!(store.vault.secrets.lock().unwrap().len(), 1);
    store.rename(&record.id, "New office").unwrap();
    assert_eq!(store.list().unwrap()[0].name, "New office");
    store.delete(&record.id).unwrap();
    assert!(store.list().unwrap().is_empty());
    assert!(store.vault.secrets.lock().unwrap().is_empty());
}

#[test]
fn keychain_failure_does_not_create_metadata_or_fall_back_to_plaintext() {
    let mut store = ProfileStore::new(
        Connection::open_in_memory().unwrap(),
        Vault {
            fail: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(store.save("Office", &fixture(), true).is_err());
    assert!(store.list().unwrap().is_empty());
    let record = store.save("Temporary", &fixture(), false).unwrap();
    assert_eq!(record.storage, StorageMode::Session);
    let count: u32 = store
        .db
        .query_row("SELECT count(*) FROM profiles", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    store.delete(&record.id).unwrap();
    assert!(store.list().unwrap().is_empty());
}

#[test]
fn connection_input_is_owned_validated_and_available_from_both_storage_modes() {
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), Vault::default()).unwrap();
    for remember in [false, true] {
        let record = store.save("Office", &fixture(), remember).unwrap();
        store.rename(&record.id, "Renamed").unwrap();
        assert_eq!(
            store.load(&record.id).unwrap().profile.source().as_str(),
            fixture().source.as_str()
        );
        if remember {
            store.vault.secrets.lock().unwrap().insert(
                record.id.clone(),
                fixture().source.replace("10.8.0.1", "10.8.0.99"),
            );
            assert!(store.load(&record.id).err().unwrap().contains("changed"));
            store
                .vault
                .secrets
                .lock()
                .unwrap()
                .insert(record.id.clone(), "private-key-sentinel".into());
            assert!(!store.load(&record.id).err().unwrap().contains("sentinel"));
        }
        store.delete(&record.id).unwrap();
        assert!(store.load(&record.id).is_err());
    }
    assert!(store.load("not-an-id").is_err());
    assert!(store.load(&Uuid::nil().to_string()).is_err());
    // A keychain entry alone never authorizes loading an untracked profile.
    let orphan = Uuid::new_v4().to_string();
    store
        .vault
        .secrets
        .lock()
        .unwrap()
        .insert(orphan.clone(), fixture().source.to_string());
    assert!(store.load(&orphan).is_err());
    let remembered = store.save("Remembered", &fixture(), true).unwrap();
    let temporary = store.save("Temporary", &fixture(), false).unwrap();
    store.vault.fail = true;
    assert!(store.load(&remembered.id).is_err());
    assert!(store.load(&temporary.id).is_ok());
}

#[test]
fn refuses_newer_database_versions_and_invalid_names() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("PRAGMA user_version = 99;").unwrap();
    assert!(ProfileStore::new(db, Vault::default()).is_err());
    for name in ["", " \n", "name\0value", "Of\u{202e}fice", "\u{2066}Office"] {
        assert!(valid_name(name).is_err());
    }
}

#[test]
fn a_shared_key_is_tagged_also_in_records_older_than_the_tag() {
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), Vault::default()).unwrap();
    let ipsec = |protocol: &str, section: &str, settings: serde_json::Value| {
        let mut document = serde_json::json!({
            "format": "mastervpn-remote-access", "version": 1,
            "protocol": protocol, "server": "192.0.2.1",
        });
        document[section] = settings;
        parse_import(document.to_string().into()).unwrap()
    };
    let psk = serde_json::json!({ "auth": "psk", "psk": "shared" });
    let ikev2 = ipsec("IKEv2", "ikev2", psk);
    let l2tp = ipsec("L2TP", "l2tp", serde_json::json!({ "psk": "shared" }));
    let password = ipsec(
        "IKEv2",
        "ikev2",
        serde_json::json!({ "auth": "eapMschapv2" }),
    );
    let mut ids = Vec::new();
    for (profile, tagged) in [(ikev2, true), (l2tp, true), (password, false)] {
        let record = store.save("Office", &profile, true).unwrap();
        assert_eq!(record.summary.shared_key, tagged);
        ids.push(record.id);
    }
    store
        .db
        .execute_batch("UPDATE profiles SET summary = json_remove(summary, '$.sharedKey')")
        .unwrap();
    let tags = |store: &ProfileStore<Vault>| {
        let tag = |id: &String| store.record(id).unwrap().summary.shared_key;
        ids.iter().map(tag).collect::<Vec<_>>()
    };
    assert_eq!(tags(&store), [false, true, false]);
    for id in &ids {
        store.load(id).unwrap();
    }
    assert_eq!(tags(&store), [true, true, false]);
}

#[test]
fn a_name_saved_before_the_rule_still_loads_without_what_misleads() {
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), Vault::default()).unwrap();
    let id = store.save("Office", &fixture(), true).unwrap().id;
    for (stored, shown) in [("Of\u{202e}fice", "Office"), ("\u{202e}", "Unnamed")] {
        store
            .db
            .execute("UPDATE profiles SET name = ?1", [stored])
            .unwrap();
        assert_eq!(store.list().unwrap()[0].name, shown);
        assert_eq!(store.load(&id).unwrap().record.name, shown);
    }
    store.rename(&id, "Work").unwrap();
    assert_eq!(store.list().unwrap()[0].name, "Work");
}

#[test]
fn migrating_v4_keeps_auto_connect_and_drops_networks_trusted_without_their_kind() {
    let directory = Directory::new();
    let vault = Vault::default();
    let mut store = ProfileStore::open(&directory.0, vault.clone()).unwrap();
    let id = store.save("Office", &fixture(), true).unwrap().id;
    store
        .db
        .execute_batch(&format!(
            "INSERT INTO auto_connect VALUES (1, '{id}', 'profile', '[]', 1, NULL, 1);
             DROP TABLE known_vpns; DROP TABLE trusted_networks;
             CREATE TABLE trusted_networks (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, network_id TEXT NOT NULL, gateway_mac TEXT NOT NULL, UNIQUE(network_id, gateway_mac));
             INSERT INTO trusted_networks (name, network_id, gateway_mac) VALUES
                ('eth0', 'gateway', '02:00:5e:00:53:01'), ('Home', 'nm:home', '02:00:5e:00:53:01');
             PRAGMA user_version = 4;"
        ))
        .unwrap();
    drop(store);
    let store = ProfileStore::open(&directory.0, vault).unwrap();
    let settings = store.auto_connect().unwrap().unwrap();
    assert_eq!(settings.profile_id, id);
    assert!(settings.stay_off_trusted && settings.known_vpns.is_empty());
    assert!(store.trusted_networks().unwrap().is_empty());
}

#[test]
fn migrates_v2_metadata_with_a_backup_before_accepting_multiple_protocols() {
    let directory = Directory::new();
    let vault = Vault::default();
    let mut store = ProfileStore::open(&directory.0, vault.clone()).unwrap();
    let record = store.save("Existing", &fixture(), true).unwrap();
    store
        .db
        .execute_batch(
            "DROP TABLE auto_connect; DROP TABLE trusted_networks; DROP TABLE known_vpns; PRAGMA user_version = 2;",
        )
        .unwrap();
    drop(store);
    let store = ProfileStore::open(&directory.0, vault).unwrap();
    assert_eq!(
        store
            .db
            .pragma_query_value::<u32, _>(None, "user_version", |row| row.get(0))
            .unwrap(),
        5
    );
    assert_eq!(store.load(&record.id).unwrap().record.revision, 1);
    let backups: Vec<_> = std::fs::read_dir(&directory.0)
        .unwrap()
        .map(|v| v.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("profiles-v2-backup-")
        })
        .collect();
    assert_eq!(backups.len(), 1);
    let backup = Connection::open(&backups[0]).unwrap();
    assert_eq!(
        backup
            .pragma_query_value::<u32, _>(None, "user_version", |row| row.get(0))
            .unwrap(),
        2
    );
    assert_eq!(
        backup
            .query_row::<String, _, _>("SELECT id FROM profiles", [], |row| row.get(0))
            .unwrap(),
        record.id
    );
}

#[test]
fn openvpn_round_trips_through_both_storage_modes_without_public_material_or_protocol_changes() {
    use mastervpn_core::{import::parse_import, model::Protocol};
    let source = include_str!("../../../../../experiments/openvpn/fixture.ovpn");
    for remember in [false, true] {
        let vault = Vault::default();
        let mut store =
            ProfileStore::new(Connection::open_in_memory().unwrap(), vault.clone()).unwrap();
        let parsed = parse_import(source.to_owned().into()).unwrap();
        let saved = store.save("OpenVPN", &parsed, remember).unwrap();
        assert_eq!(saved.summary.protocol, Protocol::OpenVPN);
        let public = serde_json::to_string(&saved).unwrap();
        assert!(!public.contains("MIIBZT") && !public.contains("BEGIN CERTIFICATE"));
        let loaded = store.load(&saved.id).unwrap();
        assert!(loaded.profile.wireguard().is_err());
        assert_eq!(loaded.profile.source(), parsed.source());
        assert!(
            store
                .update(&saved.id, 1, &fixture())
                .unwrap_err()
                .contains("protocol")
        );
        if remember {
            let stored = vault.secrets.lock().unwrap()[&saved.id].clone();
            assert_eq!(secret_text::decode(&stored).unwrap(), *parsed.source());
            let summary: String = store
                .db
                .query_row(
                    "SELECT summary FROM profiles WHERE id = ?1",
                    [&saved.id],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(!summary.contains("MIIBZT"));
        } else {
            assert!(vault.secrets.lock().unwrap().is_empty());
        }
        store.rename(&saved.id, "Renamed").unwrap();
        assert_eq!(store.load(&saved.id).unwrap().record.name, "Renamed");
        store.delete(&saved.id).unwrap();
        assert!(store.load(&saved.id).is_err());
        assert!(vault.secrets.lock().unwrap().is_empty());
    }
}

#[test]
fn openvpn_edits_upgrade_legacy_capability_warnings_and_replace_owned_credentials() {
    use mastervpn_core::model::EditableSettings;
    let vault = Vault::default();
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), vault.clone()).unwrap();
    let source = include_str!("../../../../../experiments/openvpn/fixture.ovpn");
    let original = mastervpn_core::import::parse_import(source.to_owned().into()).unwrap();
    let saved = store.save("Legacy", &original, true).unwrap();
    let mut legacy = saved.summary.clone();
    legacy.warnings.insert(0, "OpenVPN connections and settings editing are not available yet. This profile can be saved for later use.".into());
    store
        .db
        .execute(
            "UPDATE profiles SET summary = ?1 WHERE id = ?2",
            params![serde_json::to_string(&legacy).unwrap(), saved.id],
        )
        .unwrap();
    assert_eq!(store.load(&saved.id).unwrap().record.summary, saved.summary);
    assert_eq!(store.list().unwrap()[0].summary, saved.summary);
    let mut settings = original.settings();
    let EditableSettings::OpenVPN(ref mut edit) = settings else {
        panic!("OpenVPN settings");
    };
    edit.remotes[0].endpoint = "192.0.2.12:443".into();
    edit.remotes[0].transport = "tcp-client".into();
    let updated = original.with_settings(&settings).unwrap();
    let record = store.update(&saved.id, 1, &updated).unwrap();
    assert_eq!(record.revision, 2);
    assert_eq!(store.load(&saved.id).unwrap().profile.settings(), settings);
    assert_eq!(vault.secrets.lock().unwrap().len(), 1);
    assert!(!vault.secrets.lock().unwrap().contains_key(&saved.id));
    assert!(!store.cleanup_required().unwrap());
    // Only the obsolete capability warning is tolerated, not other metadata changes.
    legacy = record.summary;
    legacy.endpoints[0] = "changed.example:1194 (udp)".into();
    store
        .db
        .execute(
            "UPDATE profiles SET summary = ?1 WHERE id = ?2",
            params![serde_json::to_string(&legacy).unwrap(), saved.id],
        )
        .unwrap();
    assert!(store.load(&saved.id).is_err());
}

#[test]
fn expired_openvpn_profiles_can_still_be_loaded_renamed_and_deleted() {
    let source = format!(
        "{}<cert>\n{}</cert>\n<key>\n{}</key>\n",
        include_str!("../../../../../experiments/openvpn/fixture.ovpn"),
        include_str!("../../../../../tests/fixtures/openvpn/expired.crt"),
        include_str!("../../../../../tests/fixtures/openvpn/ed25519.key")
    );
    for remember in [false, true] {
        let vault = Vault::default();
        let mut store =
            ProfileStore::new(Connection::open_in_memory().unwrap(), vault.clone()).unwrap();
        let profile = mastervpn_core::import::parse_import(source.clone().into()).unwrap();
        // Seed an existing record independently of today's import-date gate.
        let record = store.save("Previously valid", &profile, remember).unwrap();
        let loaded = store.load(&record.id).unwrap();
        assert!(
            loaded
                .profile
                .validate_at(std::time::SystemTime::now())
                .is_err()
        );
        store.rename(&record.id, "Renewal needed").unwrap();
        assert_eq!(store.list().unwrap()[0].name, "Renewal needed");
        store.delete(&record.id).unwrap();
        assert!(store.list().unwrap().is_empty());
        assert!(vault.secrets.lock().unwrap().is_empty());
    }
}

#[test]
fn stored_legacy_source_loads_only_with_the_records_consent() {
    use mastervpn_core::import::parse_import_with;
    const LEGACY: Consents = Consents {
        legacy_crypto: true,
        proxy_basic_auth: false,
        web_sign_in: None,
    };
    let fixture = include_str!("../../../../../experiments/openvpn/fixture.ovpn");
    let legacy = format!("cipher AES-256-CBC\n{fixture}");
    let vault = Vault::default();
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), vault.clone()).unwrap();
    let parsed = parse_import_with(legacy.into(), LEGACY).unwrap();
    let saved = store.save("Legacy", &parsed, true).unwrap();
    assert!(saved.summary.legacy_crypto);
    assert!(store.load(&saved.id).is_ok());

    // A record from before the flag existed, or one without consent, refuses
    // the legacy source instead of silently weakening the data channel.
    store
        .db
        .execute(
            "UPDATE profiles SET summary = replace(summary, ',\"legacyCrypto\":true', '') WHERE id = ?1",
            [&saved.id],
        )
        .unwrap();
    assert!(store.load(&saved.id).is_err());

    // A modern record whose stored source gains a legacy cipher is refused too.
    let modern = store
        .save(
            "Modern",
            &parse_import_with(fixture.to_owned().into(), LEGACY).unwrap(),
            true,
        )
        .unwrap();
    let mut secrets = vault.secrets.lock().unwrap();
    let source = secrets.get_mut(&modern.id).unwrap();
    let weakened = format!(
        "cipher AES-256-CBC\n{}",
        secret_text::decode(source).unwrap().as_str()
    );
    *source = secret_text::encode(&weakened).to_string();
    drop(secrets);
    assert!(store.load(&modern.id).is_err());
}

#[test]
fn keychain_profiles_remember_and_forget_a_login_that_deletion_removes() {
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), Vault::default()).unwrap();
    let kept = store.save("Kept", &fixture(), true).unwrap();
    assert!(store.saved_login(&kept.id).unwrap().is_none());
    store
        .remember_login(&kept.id, "synthetic-user", "synthetic \"pass\"\nword")
        .unwrap();
    let login = store.saved_login(&kept.id).unwrap().unwrap();
    assert_eq!(login.username.as_str(), "synthetic-user");
    assert_eq!(login.password.as_str(), "synthetic \"pass\"\nword");
    // The login is apart from the profile source and survives a settings edit.
    store.update(&kept.id, 1, &edited()).unwrap();
    assert!(store.saved_login(&kept.id).unwrap().is_some());
    store.forget_login(&kept.id).unwrap();
    assert!(store.saved_login(&kept.id).unwrap().is_none());

    store.remember_login(&kept.id, "u", "p").unwrap();
    store.vault.fail = true;
    assert!(store.delete(&kept.id).is_err());
    store.vault.fail = false;
    assert_eq!(
        store.list().unwrap().len(),
        1,
        "a failed forget keeps the profile"
    );
    store.delete(&kept.id).unwrap();
    assert!(store.vault.logins.lock().unwrap().is_empty());

    let session = store.save("Session", &fixture(), false).unwrap();
    assert!(store.remember_login(&session.id, "u", "p").is_err());
    assert!(store.saved_login(&session.id).is_err());
    assert!(store.vault.logins.lock().unwrap().is_empty());
}

fn proxied(directives: &str, basic: bool) -> ImportedProfile {
    let source = format!(
        "{directives}\n{}",
        include_str!("../../../../../experiments/openvpn/fixture.ovpn")
            .replace("proto udp", "proto tcp")
    );
    let consents = Consents {
        legacy_crypto: false,
        proxy_basic_auth: basic,
        web_sign_in: None,
    };
    parse_import_with(source.into(), consents).unwrap()
}

#[test]
fn a_proxy_login_is_apart_from_the_servers_and_serves_only_the_proxy_it_was_saved_for() {
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), Vault::default()).unwrap();
    let proxy = |host: &str| proxied(&format!("http-proxy {host} 3128 auto-nct"), false);
    let id = store.save("Proxied", &proxy("192.0.2.8"), true).unwrap().id;
    let (first, second) = ("192.0.2.8:3128", "192.0.2.9:3128");
    store.remember_login(&id, "vpn-user", "vpn-pass").unwrap();
    assert!(store.saved_proxy_login(&id, first).unwrap().is_none());
    store
        .remember_proxy_login(&id, first, "proxy-user", "proxy-pass")
        .unwrap();
    let saved = store.saved_proxy_login(&id, first).unwrap().unwrap();
    assert_eq!(saved.username.as_str(), "proxy-user");
    assert_eq!(saved.password.as_str(), "proxy-pass");
    assert_eq!(
        store.saved_login(&id).unwrap().unwrap().username.as_str(),
        "vpn-user"
    );
    assert!(store.saved_proxy_login(&id, second).unwrap().is_none());

    // Editing the proxy's address drops it; going back does not restore it.
    store.update(&id, 1, &proxy("192.0.2.9")).unwrap();
    store.update(&id, 2, &proxy("192.0.2.8")).unwrap();
    assert!(store.saved_proxy_login(&id, first).unwrap().is_none());
    assert!(store.saved_login(&id).unwrap().is_some());

    store
        .remember_proxy_login(&id, first, "proxy-user", "proxy-pass")
        .unwrap();
    store.forget_proxy_login(&id).unwrap();
    assert_eq!(store.vault.logins.lock().unwrap().len(), 1);
    store
        .remember_proxy_login(&id, first, "proxy-user", "proxy-pass")
        .unwrap();
    store.delete(&id).unwrap();
    assert!(store.vault.logins.lock().unwrap().is_empty());
}

#[test]
fn a_stored_basic_proxy_loads_only_with_the_records_consent() {
    let vault = Vault::default();
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), vault.clone()).unwrap();
    let basic = proxied("http-proxy 192.0.2.8 3128 auto", true);
    let saved = store.save("Basic", &basic, true).unwrap();
    assert!(saved.summary.proxy.as_ref().unwrap().basic_auth);
    assert!(store.load(&saved.id).is_ok());
    store
        .db
        .execute(
            "UPDATE profiles SET summary = replace(summary, '\"basicAuth\":true', '\"basicAuth\":false') WHERE id = ?1",
            [&saved.id],
        )
        .unwrap();
    assert!(store.load(&saved.id).is_err());
}

#[test]
fn logins_stored_as_plain_json_still_load_and_take_the_one_line_form() {
    let vault = Vault::default();
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), vault.clone()).unwrap();
    let id = store.save("Kept", &fixture(), true).unwrap().id;
    let stored = || vault.logins.lock().unwrap()[&id].clone();
    let old = r#"{"username":"mvpn1:","password":"synthetic pass"}"#;
    vault.logins.lock().unwrap().insert(id.clone(), old.into());
    for _ in 0..2 {
        let login = store.saved_login(&id).unwrap().unwrap();
        assert_eq!(login.username.as_str(), "mvpn1:");
        assert_eq!(login.password.as_str(), "synthetic pass");
    }
    assert_eq!(
        secret_text::decode(&stored()).is_some(),
        cfg!(target_os = "linux")
    );

    // Written again, any older value is replaced.
    vault.logins.lock().unwrap().insert(id.clone(), old.into());
    store.remember_login(&id, "user", "pässword\r\n").unwrap();
    assert!(secret_text::decode(&stored()).is_some());
    let login = store.saved_login(&id).unwrap().unwrap();
    assert_eq!(login.password.as_str(), "pässword\r\n");
}

#[test]
fn a_profile_cut_short_by_the_keyring_is_damaged_and_left_as_it_is() {
    let vault = Vault::default();
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), vault.clone()).unwrap();
    let id = store.save("Office", &fixture(), true).unwrap().id;
    let whole = vault.secrets.lock().unwrap()[&id].clone();
    for left in ["[Interface]", "", &whole[..whole.len() / 8 * 4]] {
        vault
            .secrets
            .lock()
            .unwrap()
            .insert(id.clone(), left.into());
        let Err(LoadError::Damaged(message)) = store.try_load(&id) else {
            panic!("{left} was accepted");
        };
        assert_eq!(
            message,
            "Stored profile settings are invalid. Import the profile again."
        );
        assert_eq!(vault.secrets.lock().unwrap()[&id], left);
    }
    vault.secrets.lock().unwrap().remove(&id);
    assert!(matches!(store.try_load(&id), Err(LoadError::Damaged(_))));
    store.vault.fail = true;
    assert!(matches!(
        store.try_load(&id),
        Err(LoadError::Unavailable(_))
    ));
}

/// Uses the real Credential Manager, under ids of its own.
#[cfg(windows)]
#[test]
fn windows_logins_of_any_script_fit_wherever_they_fitted_as_utf16() {
    use super::keychain::{read_login, write_login};
    let id = Uuid::new_v4().to_string();
    let entry = keyring::Entry::new(LOGINS, &id).unwrap();
    // 1280 UTF-16 units are the 2560 bytes a credential holds.
    for secret in ["a".repeat(1280), "密".repeat(1280)] {
        entry.set_password(&secret).unwrap();
        assert_eq!(read_login(&entry).unwrap(), secret);
        write_login(&entry, &secret_text::encode(&secret)).unwrap();
        let stored = read_login(&entry).unwrap();
        let decoded = secret_text::decode(&stored);
        assert_eq!(decoded.map_or(stored, |text| text.to_string()), secret);
    }
    entry.delete_credential().unwrap();
}

#[test]
fn an_approved_sign_in_site_joins_a_stored_profile_that_allows_web_sign_in() {
    use mastervpn_core::{
        import::parse_import_with, model::OpenVpnWebSignIn, openvpn::web_sign_in::covers,
    };
    let mut store =
        ProfileStore::new(Connection::open_in_memory().unwrap(), Vault::default()).unwrap();
    let source = include_str!("../../../../../experiments/openvpn/fixture.ovpn");
    let consents = |sites: Option<&[&str]>| Consents {
        web_sign_in: sites.map(|sites| OpenVpnWebSignIn {
            sites: sites.iter().map(ToString::to_string).collect(),
        }),
        ..Consents::default()
    };
    let parse = |sites| parse_import_with(source.to_owned().into(), consents(sites)).unwrap();
    let on = store.save("On", &parse(Some(&[])), true).unwrap();
    for host in ["login.example.com", "a.example.com", "login.example.com"] {
        store.approve_sign_in(&on.id, host).unwrap();
    }
    let loaded = store.load(&on.id).unwrap().record;
    assert_eq!(loaded.revision, on.revision);
    let sites = loaded.summary.web_sign_in.unwrap().sites;
    assert_eq!(sites, ["a.example.com", "login.example.com"]);
    // An approval, also one stored before, is for that host alone.
    let sites = mastervpn_core::openvpn::web_sign_in::providers(&sites).unwrap();
    let covered = |name| sites.iter().any(|site| covers(site, name));
    assert!(covered("login.example.com") && !covered("evil.login.example.com"));
    assert!(store.approve_sign_in(&on.id, "192.0.2.1").is_err());

    let off = store.save("Off", &parse(None), true).unwrap();
    assert!(store.approve_sign_in(&off.id, "login.example.com").is_err());
    let names: Vec<String> = (0..16).map(|n| format!("n{n}.example.com")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let full = store.save("Full", &parse(Some(&names)), true).unwrap();
    assert!(store.approve_sign_in(&full.id, "more.example.com").is_err());
    assert!(store.load(&full.id).is_ok());
}

fn settings(revision: u32, values: &[(&str, &str)]) -> SavedSettings {
    SavedSettings {
        revision,
        values: values
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect(),
    }
}

#[test]
fn the_copy_of_the_settings_survives_a_restart_and_is_replaced_whole() {
    let directory = Directory::new();
    let mut store = ProfileStore::open(&directory.0, Vault::default()).unwrap();
    assert_eq!(store.saved_settings().unwrap(), None);
    let first = settings(
        1,
        &[("mastervpn-theme", "dark"), ("mastervpn.allowLan", "{}")],
    );
    store.save_settings(&first).unwrap();
    drop(store);

    let mut store = ProfileStore::open(&directory.0, Vault::default()).unwrap();
    assert_eq!(store.saved_settings().unwrap(), Some(first));
    let second = settings(2, &[("mastervpn-theme", "light")]);
    store.save_settings(&second).unwrap();
    assert_eq!(store.saved_settings().unwrap(), Some(second));
}

#[test]
fn only_the_windows_own_settings_are_kept_and_within_a_limit() {
    let directory = Directory::new();
    let mut store = ProfileStore::open(&directory.0, Vault::default()).unwrap();
    let kept = settings(1, &[("mastervpn-theme", "dark")]);
    store.save_settings(&kept).unwrap();
    let long = "x".repeat(saved_settings::MAX_BYTES + 1);
    for refused in [
        settings(0, &[]),
        settings(2, &[("mastervpn.autoSignIns", "{}")]),
        settings(2, &[("mastervpn-routing-map", &long)]),
    ] {
        assert!(store.save_settings(&refused).is_err());
    }
    assert_eq!(store.saved_settings().unwrap(), Some(kept));
}

#[test]
fn the_window_and_the_store_name_the_same_settings() {
    let source = include_str!("../../../src/saved-settings.ts");
    let list = source.split_once("COPIED_KEYS = [").unwrap().1;
    let list = list.split_once(']').unwrap().0;
    let keys: Vec<&str> = list
        .lines()
        .filter_map(|line| line.trim().strip_prefix('"')?.strip_suffix("\","))
        .collect();
    assert_eq!(keys, saved_settings::KEYS);
}

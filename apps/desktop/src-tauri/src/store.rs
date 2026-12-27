use mastervpn_core::{
    import::{ImportedProfile, ProfileSource, parse_import_with},
    model::{ProfileRecord, ProfileSummary, Protocol, ProxySummary, StorageMode},
    openvpn::{profile::Consents, web_sign_in},
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    path::Path,
};
use uuid::Uuid;
use zeroize::Zeroizing;

mod auto_connect;
mod secret_text;

/// Holds each secret as [`ProfileStore`] encodes it: one line of printable
/// ASCII (see [`secret_text`]). Loading returns what is stored, which can be
/// an older value as it was. `None`: nothing is stored.
pub trait CredentialStore: Send {
    fn save(&self, id: &str, secret: &str) -> Result<(), String>;
    fn load(&self, id: &str) -> Result<Option<Zeroizing<String>>, String>;
    fn delete(&self, id: &str) -> Result<(), String>;
    /// A profile's remembered sign-in, kept apart from its settings.
    fn load_login(&self, id: &str) -> Result<Option<Zeroizing<String>>, String>;
    fn save_login(&self, id: &str, secret: &str) -> Result<(), String>;
    fn delete_login(&self, id: &str) -> Result<(), String>;
}
/// Profiles go to the platform keychain. On Windows, Credential Manager holds
/// at most 2560 bytes per credential, too little for an OpenVPN profile with
/// inline certificates, so profiles are DPAPI-encrypted files in `vault`
/// instead (see [`windows_vault`]); logins stay in Credential Manager.
pub struct SystemKeychain {
    #[cfg(windows)]
    vault: std::path::PathBuf,
}
const PROFILES: &str = "app.mastervpn.profiles";
const LOGINS: &str = "app.mastervpn.logins";
const LOAD_FAILED: &str = "Could not read this profile from your system keychain. Unlock it and retry, or import the profile again.";
const SAVE_FAILED: &str =
    "Could not save to your system keychain. Unlock it and retry, or choose session-only storage.";
const DELETE_FAILED: &str = "Could not remove unused profile credentials. Unlock your keychain and retry credential cleanup.";

impl SystemKeychain {
    /// `directory` is the app data directory; only Windows uses it.
    pub fn new(directory: &Path) -> Self {
        #[cfg(not(windows))]
        let _ = directory;
        Self {
            #[cfg(windows)]
            vault: directory.join("vault"),
        }
    }

    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self::new(&std::env::temp_dir().join("mastervpn-test-data"))
    }

    fn delete_keyring_profile(id: &str) -> Result<(), String> {
        match keyring::Entry::new(PROFILES, id).and_then(|e| e.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(DELETE_FAILED.into()),
        }
    }
}

impl CredentialStore for SystemKeychain {
    fn load(&self, id: &str) -> Result<Option<Zeroizing<String>>, String> {
        #[cfg(windows)]
        match windows_vault::load(&self.vault, id) {
            Ok(Some(secret)) => return Ok(Some(secret)),
            // Profiles saved before the vault existed are in Credential Manager.
            Ok(None) => {}
            Err(_) => return Err(LOAD_FAILED.into()),
        }
        match keyring::Entry::new(PROFILES, id).and_then(|e| e.get_password()) {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(LOAD_FAILED.into()),
        }
    }
    fn save(&self, id: &str, secret: &str) -> Result<(), String> {
        #[cfg(windows)]
        let saved = windows_vault::save(&self.vault, id, secret).is_ok();
        #[cfg(not(windows))]
        let saved = keyring::Entry::new(PROFILES, id)
            .and_then(|e| e.set_password(secret))
            .is_ok();
        if saved {
            Ok(())
        } else {
            Err(SAVE_FAILED.into())
        }
    }
    fn delete(&self, id: &str) -> Result<(), String> {
        #[cfg(windows)]
        windows_vault::delete(&self.vault, id).map_err(|_| DELETE_FAILED.to_owned())?;
        Self::delete_keyring_profile(id)
    }
    fn load_login(&self, id: &str) -> Result<Option<Zeroizing<String>>, String> {
        match keyring::Entry::new(LOGINS, id).and_then(|e| read_login(&e)) {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => {
                Err("Could not read the saved password. Unlock your keychain and retry.".into())
            }
        }
    }
    fn save_login(&self, id: &str, secret: &str) -> Result<(), String> {
        keyring::Entry::new(LOGINS, id).and_then(|e| write_login(&e, secret))
            .map_err(|_| "Could not save the password to your system keychain. Unlock it and retry, or turn off Remember.".into())
    }
    fn delete_login(&self, id: &str) -> Result<(), String> {
        match keyring::Entry::new(LOGINS, id).and_then(|e| e.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => {
                Err("Could not remove the saved password. Unlock your keychain and retry.".into())
            }
        }
    }
}

#[cfg(not(windows))]
fn write_login(entry: &keyring::Entry, secret: &str) -> keyring::Result<()> {
    entry.set_password(secret)
}
#[cfg(not(windows))]
fn read_login(entry: &keyring::Entry) -> keyring::Result<String> {
    entry.get_password()
}

/// As bytes: `set_password` stores UTF-16, twice the size of this ASCII text,
/// and a credential holds at most 2560 bytes. A long sign-in outside ASCII can
/// be shorter in UTF-16 than encoded; Credential Manager keeps any text intact.
#[cfg(windows)]
fn write_login(entry: &keyring::Entry, secret: &str) -> keyring::Result<()> {
    match (
        entry.set_secret(secret.as_bytes()),
        secret_text::decode(secret),
    ) {
        (Err(keyring::Error::TooLong(..)), Some(plain)) => entry.set_password(&plain),
        (result, _) => result,
    }
}
/// UTF-16 are the sign-ins too long for the one-line form or older than it.
#[cfg(windows)]
fn read_login(entry: &keyring::Entry) -> keyring::Result<String> {
    let bytes = Zeroizing::new(entry.get_secret()?);
    match std::str::from_utf8(&bytes) {
        Ok(text) if text.starts_with(secret_text::PREFIX) => Ok(text.to_owned()),
        _ => entry.get_password(),
    }
}

/// Profile secrets on Windows: one file per credential slot, encrypted with
/// DPAPI for the signed-in user. Credential Manager is DPAPI-protected per user
/// too, so this keeps its trust boundary without its size limit.
#[cfg(windows)]
pub(crate) mod windows_vault {
    use std::{
        fs, io,
        io::Write,
        path::{Path, PathBuf},
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    };
    use zeroize::{Zeroize, Zeroizing};

    fn path(vault: &Path, id: &str) -> io::Result<PathBuf> {
        let id = super::credential_id(id).map_err(io::Error::other)?;
        Ok(vault.join(format!("{id}.bin")))
    }

    /// Binds a blob to its slot, so a file copied to another id fails to decrypt.
    fn entropy(id: &str) -> Vec<u8> {
        let mut entropy = b"app.mastervpn.profiles\0".to_vec();
        entropy.extend_from_slice(id.as_bytes());
        entropy
    }

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr().cast_mut(),
        }
    }

    /// Copies a DPAPI output buffer, wipes it and frees it.
    fn take(output: CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
        // SAFETY: DPAPI allocated `cbData` bytes at `pbData` with LocalAlloc.
        unsafe {
            let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
            let copy = Zeroizing::new(bytes.to_vec());
            bytes.zeroize();
            LocalFree(output.pbData.cast());
            copy
        }
    }

    fn protect(id: &str, secret: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        let entropy = entropy(id);
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: the input blobs borrow live slices; DPAPI only reads them.
        let ok = unsafe {
            CryptProtectData(
                &blob(secret),
                ptr::null(),
                &blob(&entropy),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(take(output))
    }

    fn unprotect(id: &str, data: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        let entropy = entropy(id);
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: as in `protect`; no description is requested.
        let ok = unsafe {
            CryptUnprotectData(
                &blob(data),
                ptr::null_mut(),
                &blob(&entropy),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(take(output))
    }

    /// Durable before it returns: the profile row that references this slot
    /// is committed right after.
    pub fn save(vault: &Path, id: &str, secret: &str) -> io::Result<()> {
        let target = path(vault, id)?;
        fs::create_dir_all(vault)?;
        let sealed = protect(id, secret.as_bytes())?;
        let temporary = target.with_extension("tmp");
        let mut file = fs::File::create(&temporary)?;
        file.write_all(&sealed)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, &target)
    }

    /// `None` when this slot has no vault file.
    pub fn load(vault: &Path, id: &str) -> io::Result<Option<Zeroizing<String>>> {
        let sealed = match fs::read(path(vault, id)?) {
            Ok(sealed) => sealed,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut plain = unprotect(id, &sealed)?;
        match String::from_utf8(std::mem::take(&mut *plain)) {
            Ok(text) => Ok(Some(Zeroizing::new(text))),
            Err(error) => {
                error.into_bytes().zeroize();
                Err(io::ErrorKind::InvalidData.into())
            }
        }
    }

    pub fn delete(vault: &Path, id: &str) -> io::Result<()> {
        let target = path(vault, id)?;
        let _ = fs::remove_file(target.with_extension("tmp"));
        match fs::remove_file(target) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

/// A username and password remembered for one keychain profile.
pub struct SavedLogin {
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
}

impl From<StoredLogin> for SavedLogin {
    fn from(stored: StoredLogin) -> Self {
        Self {
            username: stored.username,
            password: stored.password,
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StoredLogin {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    /// The `host:port` of the HTTP proxy this sign-in is for; absent for a VPN
    /// server's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proxy: Option<String>,
}

/// The login slot of a profile's HTTP proxy, beside the profile's own.
fn proxy_slot(id: &str) -> String {
    format!("{id}.proxy")
}

pub struct LoadedProfile {
    pub record: ProfileRecord,
    pub profile: ImportedProfile,
}

/// Why a stored profile or sign-in could not be loaded, with the text to show.
#[derive(Debug)]
pub enum LoadError {
    /// The keychain is locked or unreachable, or the request is wrong.
    Unavailable(String),
    /// What the keychain holds is not what was saved.
    Damaged(String),
}
impl From<String> for LoadError {
    fn from(message: String) -> Self {
        Self::Unavailable(message)
    }
}
impl From<LoadError> for String {
    fn from(error: LoadError) -> Self {
        let (LoadError::Unavailable(message) | LoadError::Damaged(message)) = error;
        message
    }
}

/// Rewrites an older value in the one-line form as soon as it was read
/// intact, before a restart of the keyring can damage it. Only on Linux: no
/// other keychain has the problem, and macOS may ask before an item changes.
const REWRITE_ON_READ: bool = cfg!(target_os = "linux");

pub struct ProfileStore<V: CredentialStore> {
    db: Connection,
    vault: V,
    session: BTreeMap<String, (ProfileRecord, Zeroizing<String>)>,
    // Held until the database closes: no second app may collect an in-flight credential slot.
    _lock: Option<ProfileLock>,
}

struct ProfileLock(File);
impl Drop for ProfileLock {
    fn drop(&mut self) {
        // A concurrent fork may retain a descriptor until exec. Closing ours alone
        // would leave its shared lock held after this store has finished using it.
        let _ = self.0.unlock();
    }
}
const STALE: &str = "This profile changed while you were editing. Reopen its settings and review the latest revision.";
fn database_error(_: rusqlite::Error) -> String {
    "Profile database could not be read or updated. Check the app's data directory and refresh the profile list before retrying.".into()
}
fn valid_id(id: &str) -> Result<String, String> {
    Uuid::parse_str(id)
        .ok()
        .filter(|id| !id.is_nil())
        .map(|id| id.to_string())
        .ok_or_else(|| "Select a saved profile before continuing.".into())
}
fn valid_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
        return Err("Use a profile name of 1–80 characters, without control characters.".into());
    }
    Ok(name.into())
}

fn credential_id(id: &str) -> Result<String, String> {
    let canonical = valid_id(id)?;
    if canonical != id {
        return Err(
            "Stored credential references are damaged. Restore the profile metadata backup.".into(),
        );
    }
    Ok(canonical)
}

/// A stored row's name, summary JSON, revision and credential slot.
type StoredRow = (String, String, u32, String);

fn decode(id: &str, row: StoredRow) -> Result<(ProfileRecord, String), String> {
    let (name, summary, revision, credential) = row;
    let mut summary: ProfileSummary = serde_json::from_str(&summary).map_err(
        |_| "Stored profile metadata is damaged. Restore a backup or remove the affected profile.",
    )?;
    // Older schema-3 summaries persisted a build capability as a profile warning.
    // Remove only that known obsolete message; settings integrity stays strict.
    if summary.protocol == Protocol::OpenVPN {
        summary.warnings.retain(|warning| warning != "OpenVPN connections and settings editing are not available yet. This profile can be saved for later use.");
    }
    if revision == 0 {
        return Err("Stored profile revision is invalid.".into());
    }
    Ok((
        ProfileRecord {
            id: id.into(),
            name,
            summary,
            storage: StorageMode::Keychain,
            revision,
        },
        credential_id(&credential)?,
    ))
}

fn parse_stored(
    record: ProfileRecord,
    source: Zeroizing<String>,
) -> Result<LoadedProfile, LoadError> {
    // Consent comes from the record; the summary comparison below then
    // refuses a stored source that names legacy algorithms without it.
    let profile = parse_import_with(source, Consents::from(&record.summary)).map_err(|_| {
        LoadError::Damaged("Stored profile settings are invalid. Import the profile again.".into())
    })?;
    if *profile.summary() != record.summary {
        return Err(LoadError::Damaged(
            "Stored profile settings have changed. Import the profile again to review them.".into(),
        ));
    }
    Ok(LoadedProfile { record, profile })
}

impl<V: CredentialStore> ProfileStore<V> {
    pub fn open(directory: &Path, vault: V) -> Result<Self, String> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(directory.join("profiles.lock"))
            .map_err(|_| "Could not open the profile-store lock.")?;
        if !lock
            .metadata()
            .map_err(|_| "Could not inspect the profile-store lock.")?
            .is_file()
        {
            return Err("The profile-store lock must be a regular file.".into());
        }
        lock.try_lock().map_err(|_| "Another MasterVPN instance may be using these profiles, or file locking is unavailable. Close the other instance and retry.")?;
        let lock = ProfileLock(lock);
        let db = Connection::open(directory.join("profiles.db")).map_err(database_error)?;
        let version: u32 = db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(database_error)?;
        if matches!(version, 1..=4) {
            let backup =
                directory.join(format!("profiles-v{version}-backup-{}.db", Uuid::new_v4()));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = options.open(&backup).map_err(
                |_| "Could not create a profile metadata backup. Migration was not started.",
            )?;
            db.backup("main", &backup, rusqlite::backup::NO_PROGRESS)
                .map_err(|_| "Could not back up profile metadata. Migration was not started.")?;
            file.sync_all().map_err(
                |_| "Could not synchronize the profile backup. Migration was not started.",
            )?;
        }
        let mut store = Self::initialize(db, vault)?;
        store._lock = Some(lock);
        Ok(store)
    }

    #[cfg(test)]
    pub fn new(db: Connection, vault: V) -> Result<Self, String> {
        Self::initialize(db, vault)
    }

    fn initialize(mut db: Connection, vault: V) -> Result<Self, String> {
        db.busy_timeout(std::time::Duration::from_secs(3))
            .map_err(database_error)?;
        db.execute_batch("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;")
            .map_err(database_error)?;
        let version: u32 = db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(database_error)?;
        match version {
            0 | 1 => {
                let tx = db.transaction().map_err(database_error)?;
                tx.execute_batch("CREATE TABLE profiles_v2 (id TEXT PRIMARY KEY, name TEXT NOT NULL, summary TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 4294967295), credential_id TEXT NOT NULL UNIQUE REFERENCES credential_slots(id)); CREATE TABLE credential_slots (id TEXT PRIMARY KEY);").map_err(database_error)?;
                if version == 1 {
                    tx.execute_batch("INSERT INTO credential_slots SELECT id FROM profiles; INSERT INTO profiles_v2 SELECT id, name, summary, 1, id FROM profiles; DROP TABLE profiles;").map_err(database_error)?;
                }
                tx.execute_batch("ALTER TABLE profiles_v2 RENAME TO profiles;").map_err(database_error)?;
                auto_connect::create_tables(&tx)?;
                auto_connect::create_later_tables(&tx)?;
                tx.commit().map_err(database_error)?;
            }
            2 | 3 => {
                let tx = db.transaction().map_err(database_error)?;
                auto_connect::create_tables(&tx)?;
                auto_connect::create_later_tables(&tx)?;
                tx.commit().map_err(database_error)?;
            }
            4 => {
                let tx = db.transaction().map_err(database_error)?;
                auto_connect::create_later_tables(&tx)?;
                tx.commit().map_err(database_error)?;
            }
            5 => {},
            _ => return Err("This profile database belongs to a newer version of MasterVPN. Update the app to open it.".into()),
        }
        Ok(Self {
            db,
            vault,
            session: BTreeMap::new(),
            _lock: None,
        })
    }

    fn metadata(&self, id: &str) -> Result<(ProfileRecord, String), String> {
        let row = self
            .db
            .query_row(
                "SELECT name, summary, revision, credential_id FROM profiles WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(database_error)?
            .ok_or("This profile no longer exists. Refresh the profile list.")?;
        decode(id, row)
    }

    pub fn record(&self, id: &str) -> Result<ProfileRecord, String> {
        let id = valid_id(id)?;
        if let Some((record, _)) = self.session.get(&id) {
            return Ok(record.clone());
        }
        self.metadata(&id).map(|(record, _)| record)
    }

    pub fn list(&self) -> Result<Vec<ProfileRecord>, String> {
        // One query for every stored row; the tray reads this list every few seconds.
        let mut statement = self
            .db
            .prepare_cached("SELECT id, name, summary, revision, credential_id FROM profiles")
            .map_err(database_error)?;
        let rows = statement
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    (r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?),
                ))
            })
            .map_err(database_error)?;
        let mut records = Vec::new();
        for row in rows {
            let (id, row) = row.map_err(database_error)?;
            // Keep `record`'s identity check: only canonical stored IDs are readable.
            if valid_id(&id)? != id {
                return Err("This profile no longer exists. Refresh the profile list.".into());
            }
            records.push(match self.session.get(&id) {
                Some((record, _)) => record.clone(),
                None => decode(&id, row)?.0,
            });
        }
        records.extend(self.session.values().map(|(record, _)| record.clone()));
        records.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then(a.id.cmp(&b.id))
        });
        Ok(records)
    }

    pub fn cleanup_required(&self) -> Result<bool, String> {
        self.db.query_row("SELECT EXISTS(SELECT 1 FROM credential_slots s WHERE NOT EXISTS (SELECT 1 FROM profiles p WHERE p.credential_id = s.id))", [], |r| r.get(0)).map_err(database_error)
    }

    pub fn cleanup(&mut self) -> Result<(), String> {
        let ids = self.db.prepare("SELECT id FROM credential_slots s WHERE NOT EXISTS (SELECT 1 FROM profiles p WHERE p.credential_id = s.id)").map_err(database_error)?
            .query_map([], |r| r.get::<_, String>(0)).map_err(database_error)?.collect::<Result<Vec<_>, _>>().map_err(database_error)?;
        for id in ids {
            let id = credential_id(&id)?;
            self.vault.delete(&id)?;
            self.db
                .execute("DELETE FROM credential_slots WHERE id = ?1", [id])
                .map_err(database_error)?;
        }
        Ok(())
    }

    fn stage_credential(&mut self, id: &str, source: &str) -> Result<(), String> {
        self.cleanup()?;
        // Commit ownership before entering the nontransactional keychain. A crash
        // leaves a tracked unreferenced slot, never an untracked replacement key.
        self.db
            .execute("INSERT INTO credential_slots (id) VALUES (?1)", [id])
            .map_err(database_error)?;
        self.vault.save(id, &secret_text::encode(source))
    }

    pub fn save(
        &mut self,
        name: &str,
        profile: &impl ProfileSource,
        remember: bool,
    ) -> Result<ProfileRecord, String> {
        let record = ProfileRecord {
            id: Uuid::new_v4().to_string(),
            name: valid_name(name)?,
            summary: profile.summary().clone(),
            revision: 1,
            storage: if remember {
                StorageMode::Keychain
            } else {
                StorageMode::Session
            },
        };
        if remember {
            let summary = serde_json::to_string(&record.summary)
                .map_err(|_| "Could not encode profile metadata.")?;
            self.stage_credential(&record.id, profile.source())?;
            self.db.execute("INSERT INTO profiles (id, name, summary, revision, credential_id) VALUES (?1, ?2, ?3, 1, ?1)", params![record.id, record.name, summary]).map_err(database_error)?;
        } else {
            self.session.insert(
                record.id.clone(),
                (record.clone(), profile.source().clone()),
            );
        }
        Ok(record)
    }

    pub fn update(
        &mut self,
        id: &str,
        expected_revision: u32,
        profile: &impl ProfileSource,
    ) -> Result<ProfileRecord, String> {
        let mut record = self.record(id)?;
        let old_proxy = record.summary.proxy.take();
        if record.revision != expected_revision {
            return Err(STALE.into());
        }
        if record.summary.protocol != profile.summary().protocol {
            return Err("Import a new profile to change its VPN protocol.".into());
        }
        record.revision = record
            .revision
            .checked_add(1)
            .ok_or("This profile reached its revision limit. Import a new profile.")?;
        record.summary = profile.summary().clone();
        if record.storage == StorageMode::Session {
            self.session.insert(
                record.id.clone(),
                (record.clone(), profile.source().clone()),
            );
        } else {
            let credential = Uuid::new_v4().to_string();
            let summary = serde_json::to_string(&record.summary)
                .map_err(|_| "Could not encode profile metadata.")?;
            self.stage_credential(&credential, profile.source())?;
            let tx = self.db.transaction().map_err(database_error)?;
            let count = tx.execute("UPDATE profiles SET summary = ?1, revision = ?2, credential_id = ?3 WHERE id = ?4 AND revision = ?5", params![summary, record.revision, credential, record.id, expected_revision]).map_err(database_error)?;
            if count != 1 {
                return Err(STALE.into());
            }
            auto_connect::drop_changed_approval(&tx, &record.id, &record.summary)?;
            tx.commit().map_err(database_error)?;
            // The edit is committed. Cleanup failures remain visible through storage status.
            let _ = self.cleanup();
            let endpoint = |proxy: Option<ProxySummary>| proxy.map(|proxy| proxy.endpoint);
            if endpoint(old_proxy) != endpoint(record.summary.proxy.clone()) {
                // It names the old proxy, so it stays unused if this fails.
                let _ = self.vault.delete_login(&proxy_slot(&record.id));
            }
        }
        Ok(record)
    }

    /// Adds the host of a sign-in page the user opened to the profile's sites.
    /// Nothing the profile connects with changes, so its revision stays.
    pub fn approve_sign_in(&mut self, id: &str, host: &str) -> Result<(), String> {
        let mut record = self.record(id)?;
        let web = record.summary.web_sign_in.as_mut();
        let web = web.ok_or("Web sign-in is off for this profile.")?;
        web.sites.push(host.to_owned());
        let sites = web_sign_in::providers(&web.sites).map_err(|error| error.to_string())?;
        web.sites = sites.iter().map(ToString::to_string).collect();
        if let Some((stored, _)) = self.session.get_mut(&record.id) {
            *stored = record;
            return Ok(());
        }
        let summary = serde_json::to_string(&record.summary)
            .map_err(|_| "Could not encode profile metadata.")?;
        self.db
            .execute(
                "UPDATE profiles SET summary = ?1 WHERE id = ?2 AND revision = ?3",
                params![summary, record.id, record.revision],
            )
            .map_err(database_error)?;
        Ok(())
    }

    pub fn rename(&mut self, id: &str, name: &str) -> Result<(), String> {
        let id = valid_id(id)?;
        let name = valid_name(name)?;
        if let Some((record, _)) = self.session.get_mut(&id) {
            record.name = name;
            return Ok(());
        }
        if self
            .db
            .execute(
                "UPDATE profiles SET name = ?1 WHERE id = ?2",
                params![name, id],
            )
            .map_err(database_error)?
            == 0
        {
            return Err("This profile no longer exists. Refresh the profile list.".into());
        }
        Ok(())
    }

    pub fn load(&self, id: &str) -> Result<LoadedProfile, String> {
        self.try_load(id).map_err(String::from)
    }

    pub fn try_load(&self, id: &str) -> Result<LoadedProfile, LoadError> {
        let id = valid_id(id)?;
        if let Some((record, source)) = self.session.get(&id) {
            return parse_stored(record.clone(), source.clone());
        }
        let (record, credential) = self.metadata(&id)?;
        let stored = self
            .vault
            .load(&credential)?
            .ok_or_else(|| LoadError::Damaged(LOAD_FAILED.into()))?;
        let Some(source) = secret_text::decode(&stored) else {
            let loaded = parse_stored(record, stored)?;
            if REWRITE_ON_READ {
                // The old value stays when this fails; the next read retries.
                let _ = self
                    .vault
                    .save(&credential, &secret_text::encode(loaded.profile.source()));
            }
            return Ok(loaded);
        };
        parse_stored(record, source)
    }

    /// Only profiles kept in the keychain can remember a sign-in.
    fn kept(&self, id: &str) -> Result<String, String> {
        let id = valid_id(id)?;
        if self.session.contains_key(&id) {
            return Err(
                "Keep this profile in your system keychain to remember its password.".into(),
            );
        }
        self.metadata(&id)?;
        Ok(id)
    }

    pub fn saved_login(&self, id: &str) -> Result<Option<SavedLogin>, LoadError> {
        let id = self.kept(id)?;
        Ok(self
            .stored_login(&id)?
            .filter(|stored| stored.proxy.is_none())
            .map(SavedLogin::from))
    }

    /// The sign-in saved for the profile's proxy at `endpoint`. One saved for
    /// a proxy the profile no longer names is not returned.
    pub fn saved_proxy_login(
        &self,
        id: &str,
        endpoint: &str,
    ) -> Result<Option<SavedLogin>, LoadError> {
        let id = self.kept(id)?;
        Ok(self
            .stored_login(&proxy_slot(&id))?
            .filter(|stored| stored.proxy.as_deref() == Some(endpoint))
            .map(SavedLogin::from))
    }

    fn stored_login(&self, slot: &str) -> Result<Option<StoredLogin>, LoadError> {
        let Some(value) = self.vault.load_login(slot)? else {
            return Ok(None);
        };
        let decoded = secret_text::decode(&value);
        let secret = decoded.as_ref().unwrap_or(&value);
        let stored: StoredLogin = serde_json::from_str(secret).map_err(|_| {
            LoadError::Damaged("The saved password is damaged. Enter it again.".into())
        })?;
        if REWRITE_ON_READ && decoded.is_none() {
            // As for profiles in `try_load`.
            let _ = self.vault.save_login(slot, &secret_text::encode(secret));
        }
        Ok(Some(stored))
    }

    pub fn remember_login(
        &mut self,
        id: &str,
        username: &str,
        password: &str,
    ) -> Result<(), String> {
        let id = self.kept(id)?;
        self.store_login(&id, username, password, None)
    }

    pub fn remember_proxy_login(
        &mut self,
        id: &str,
        endpoint: &str,
        username: &str,
        password: &str,
    ) -> Result<(), String> {
        let id = self.kept(id)?;
        self.store_login(&proxy_slot(&id), username, password, Some(endpoint))
    }

    fn store_login(
        &self,
        slot: &str,
        username: &str,
        password: &str,
        proxy: Option<&str>,
    ) -> Result<(), String> {
        let secret = Zeroizing::new(
            serde_json::to_string(&StoredLogin {
                username: username.to_owned().into(),
                password: password.to_owned().into(),
                proxy: proxy.map(str::to_owned),
            })
            .map_err(|_| "Could not encode the password.")?,
        );
        self.vault.save_login(slot, &secret_text::encode(&secret))
    }

    pub fn forget_login(&mut self, id: &str) -> Result<(), String> {
        let id = self.kept(id)?;
        self.vault.delete_login(&id)
    }

    pub fn forget_proxy_login(&mut self, id: &str) -> Result<(), String> {
        let id = self.kept(id)?;
        self.vault.delete_login(&proxy_slot(&id))
    }

    pub fn delete(&mut self, id: &str) -> Result<(), String> {
        let id = valid_id(id)?;
        if self.session.remove(&id).is_some() {
            return Ok(());
        }
        // Forget the sign-ins first: a failure leaves the profile, so retrying finds them.
        self.vault.delete_login(&proxy_slot(&id))?;
        self.vault.delete_login(&id)?;
        // Removing the pointer first makes interrupted deletion recoverable from the registry.
        self.db
            .execute("DELETE FROM profiles WHERE id = ?1", [&id])
            .map_err(database_error)?;
        self.cleanup().map_err(|_| "The local profile was removed, but unused keychain entries remain. Unlock your keychain and retry credential cleanup.".into())
    }
}

#[cfg(test)]
mod tests;

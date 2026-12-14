//! The service's private data directory and its session journal. UNVERIFIED:
//! see the module root.
//!
//! `%ProgramData%\MasterVPN` holds the session journal and the service log. It
//! is created with a protected DACL that grants only LocalSystem and
//! Administrators, and on every start the service refuses a directory that
//! somebody else owns (any user may create folders under `%ProgramData%`) and
//! re-applies that DACL.
//!
//! The journal is the Windows counterpart of the Linux ownership journal, but
//! much smaller: the WFP filters are the retained state, and the journal only
//! remembers which session they belong to, so a restarted service can offer
//! the same session ID to the desktop's Disconnect. It holds no secrets.
use mastervpn_core::connection::{ConnectionManager, ProfileRef};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
    ptr,
};
use uuid::Uuid;
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, GetLastError, LocalFree, NO_ERROR},
    Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW},
    Security::{
        ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetSecurityDescriptorDacl,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SECURITY_ATTRIBUTES, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
    },
    Storage::FileSystem::CreateDirectoryW,
    System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD, REG_OPTION_VOLATILE, RegCloseKey,
        RegCreateKeyExW, RegDeleteValueW, RegSetValueExW,
    },
};

/// Full control for LocalSystem and Administrators, inherited, nothing else.
const DIRECTORY_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const JOURNAL_FILE: &str = "session.json";
/// A record is a few hundred bytes; anything larger is not ours.
const MAX_RECORD_BYTES: u64 = 4096;

fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// Where the service keeps its files: `%ProgramData%\MasterVPN`.
pub fn directory_path() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("MasterVPN")
}

fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Vec<u8>> {
    let mut size = 0u32;
    // SAFETY: a null buffer asks for the required size.
    unsafe { CreateWellKnownSid(kind, ptr::null_mut(), ptr::null_mut(), &mut size) };
    let mut sid = vec![0u8; size as usize];
    // SAFETY: `sid` holds `size` bytes.
    if unsafe { CreateWellKnownSid(kind, ptr::null_mut(), sid.as_mut_ptr().cast(), &mut size) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(sid)
}

/// Creates the directory if needed and returns its path. Fails when it exists
/// but is owned by anyone other than LocalSystem or Administrators.
pub fn ensure_directory() -> io::Result<PathBuf> {
    let path = directory_path();
    let name = wide(&path);
    let descriptor = super::pipe::Descriptor::from_sddl(DIRECTORY_SDDL)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.raw(),
        bInheritHandle: 0,
    };
    // SAFETY: `name` is NUL-terminated and the attributes outlive the call.
    if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } == 0
        && unsafe { GetLastError() } != ERROR_ALREADY_EXISTS
    {
        return Err(io::Error::last_os_error());
    }
    let mut owner: PSID = ptr::null_mut();
    let mut found: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the OS allocates the descriptor that `owner` points into.
    let code = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut found,
        )
    };
    if code != NO_ERROR {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let trusted = [WinLocalSystemSid, WinBuiltinAdministratorsSid]
        .into_iter()
        .any(|kind| {
            well_known(kind)
                .is_ok_and(|mut sid| unsafe { EqualSid(owner, sid.as_mut_ptr().cast()) } != 0)
        });
    // SAFETY: allocated by GetNamedSecurityInfoW.
    unsafe { LocalFree(found) };
    if !trusted {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The MasterVPN data directory is owned by an untrusted account.",
        ));
    }
    // Re-apply the protected DACL, in case an older install or an administrator
    // loosened it.
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: the descriptor is valid for the lifetime of `descriptor`.
    if unsafe {
        GetSecurityDescriptorDacl(descriptor.raw(), &mut present, &mut dacl, &mut defaulted)
    } == 0
        || present == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dacl` points into `descriptor`, which is still alive.
    let code = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    if code != NO_ERROR {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(path)
}

/// Which session the retained protection belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Record {
    version: u32,
    session_id: Uuid,
    profile_id: Uuid,
    profile_revision: u32,
}

impl Record {
    pub fn new(session_id: Uuid, profile: &ProfileRef) -> io::Result<Self> {
        Ok(Self {
            version: 1,
            session_id,
            profile_id: profile
                .id()
                .parse()
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?,
            profile_revision: profile.revision(),
        })
    }

    /// A record for filters whose journal is gone, so they can still be
    /// released through an ordinary Disconnect.
    pub fn orphan() -> io::Result<Self> {
        Self::new(
            Uuid::new_v4(),
            &ProfileRef::new(&Uuid::new_v4().to_string(), 1)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?,
        )
    }

    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    /// The failed, cleanup-required state a restarted controller shows.
    pub fn manager(&self, owner: u32) -> io::Result<ConnectionManager> {
        let profile = ProfileRef::new(&self.profile_id.to_string(), self.profile_revision)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        ConnectionManager::recover(owner, self.session_id, profile)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
    }
}

/// What a starting service does with the journal and the retained filters.
/// `%ProgramData%` survives a reboot and the filters do not, so a journal with
/// no filters is stale.
#[derive(Debug, PartialEq, Eq)]
pub enum Startup {
    /// Filters and journal: offer the recorded session to Disconnect.
    Recover(Record),
    /// Filters without a usable journal: offer a fresh session to Disconnect.
    Orphan,
    /// No filters: nothing to recover; drop any stale journal.
    Idle,
}

impl Startup {
    pub fn decide(filters_retained: bool, journal: io::Result<Option<Record>>) -> Self {
        match (filters_retained, journal) {
            (true, Ok(Some(record))) => Self::Recover(record),
            (true, _) => Self::Orphan,
            (false, _) => Self::Idle,
        }
    }
}

pub struct Journal {
    path: PathBuf,
}

impl Journal {
    pub fn in_directory(directory: &Path) -> Self {
        Self {
            path: directory.join(JOURNAL_FILE),
        }
    }

    /// `Ok(None)` when no session is recorded.
    pub fn read(&self) -> io::Result<Option<Record>> {
        let file = match fs::File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if file.metadata()?.len() > MAX_RECORD_BYTES {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let record: Record = serde_json::from_reader(io::BufReader::new(file))
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        if record.version != 1 {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        Ok(Some(record))
    }

    /// Replaces the record atomically.
    pub fn write(&self, record: &Record) -> io::Result<()> {
        let temporary = self.path.with_extension("tmp");
        let result = (|| {
            let mut file = fs::File::create(&temporary)?;
            serde_json::to_writer(&mut file, record).map_err(io::Error::from)?;
            file.sync_all()?;
            fs::rename(&temporary, &self.path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    pub fn clear(&self) -> io::Result<()> {
        match fs::remove_file(&self.path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

/// Publishes whether a session (or its retained protection) exists, so the
/// installer can refuse to upgrade over it. The key is volatile: it vanishes
/// at a reboot, exactly when the WFP filters do.
pub fn set_session_flag(active: bool) -> io::Result<()> {
    let key_name: Vec<u16> = r"SOFTWARE\MasterVPN\Runtime"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let value_name: Vec<u16> = "SessionActive".encode_utf16().chain(Some(0)).collect();
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: valid NUL-terminated names and out-pointers; the key is closed below.
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            key_name.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_VOLATILE,
            KEY_SET_VALUE,
            ptr::null(),
            &mut key,
            ptr::null_mut(),
        )
    };
    if code != NO_ERROR {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let code = if active {
        let one = 1u32.to_ne_bytes();
        // SAFETY: `one` holds the four bytes a REG_DWORD needs.
        unsafe { RegSetValueExW(key, value_name.as_ptr(), 0, REG_DWORD, one.as_ptr(), 4) }
    } else {
        // SAFETY: `key` is open with KEY_SET_VALUE.
        match unsafe { RegDeleteValueW(key, value_name.as_ptr()) } {
            ERROR_FILE_NOT_FOUND => NO_ERROR,
            code => code,
        }
    };
    // SAFETY: `key` came from RegCreateKeyExW.
    unsafe { RegCloseKey(key) };
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> PathBuf {
        let directory = std::env::temp_dir().join(format!("mastervpn-journal-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn a_record_survives_a_restart_and_recovers_its_session() {
        let directory = scratch();
        let journal = Journal::in_directory(&directory);
        assert_eq!(journal.read().unwrap(), None);
        let profile = ProfileRef::new(&Uuid::new_v4().to_string(), 7).unwrap();
        let record = Record::new(Uuid::new_v4(), &profile).unwrap();
        journal.write(&record).unwrap();
        journal.write(&record).unwrap();
        let read = Journal::in_directory(&directory).read().unwrap().unwrap();
        assert_eq!(read, record);
        let snapshot = read.manager(crate::SHARED_OWNER).unwrap().snapshot();
        assert!(snapshot.cleanup_required);
        assert_eq!(
            snapshot.session.unwrap().id,
            record.session_id().to_string()
        );
        journal.clear().unwrap();
        journal.clear().unwrap();
        assert_eq!(journal.read().unwrap(), None);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn foreign_or_oversized_files_are_refused() {
        let directory = scratch();
        let journal = Journal::in_directory(&directory);
        for content in [
            "not json".to_owned(),
            r#"{"version":2,"sessionId":"00000000-0000-4000-8000-000000000001","profileId":"00000000-0000-4000-8000-000000000002","profileRevision":1}"#.to_owned(),
            r#"{"version":1,"extra":true}"#.to_owned(),
            "x".repeat(MAX_RECORD_BYTES as usize + 1),
        ] {
            fs::write(directory.join(JOURNAL_FILE), content).unwrap();
            assert!(journal.read().is_err());
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn startup_trusts_the_retained_filters_over_the_journal() {
        let record = Record::orphan().unwrap();
        let bad = || Err(io::Error::from(io::ErrorKind::InvalidData));
        assert_eq!(
            Startup::decide(true, Ok(Some(record.clone()))),
            Startup::Recover(record.clone())
        );
        assert_eq!(Startup::decide(true, Ok(None)), Startup::Orphan);
        assert_eq!(Startup::decide(true, bad()), Startup::Orphan);
        assert_eq!(Startup::decide(false, Ok(Some(record))), Startup::Idle);
        assert_eq!(Startup::decide(false, bad()), Startup::Idle);
    }

    #[test]
    fn an_orphan_record_has_a_fresh_identity() {
        let first = Record::orphan().unwrap();
        assert_ne!(first.session_id(), Record::orphan().unwrap().session_id());
        assert!(first.manager(crate::SHARED_OWNER).is_ok());
    }
}

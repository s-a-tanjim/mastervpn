//! The session journal shared by the Windows and macOS controllers.
//!
//! The retained traffic filters (WFP on Windows, a pf anchor on macOS) are the
//! state that must survive a restart; this journal only remembers which
//! session they belong to, so a restarted service can offer the same session
//! ID to the desktop's Disconnect. It holds no secrets.
#![cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]

use mastervpn_core::{
    connection::{ConnectionManager, ProfileRef},
    model::Protocol,
};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use uuid::Uuid;

const JOURNAL_FILE: &str = "session.json";
/// A record is a few hundred bytes; anything larger is not ours.
const MAX_RECORD_BYTES: u64 = 4096;

/// Which session the retained protection belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Record {
    version: u32,
    session_id: Uuid,
    profile_id: Uuid,
    profile_revision: u32,
    /// Which engine owned the session. Absent for WireGuard, so WireGuard
    /// records stay as they were; releasing filters does not depend on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protocol: Option<Protocol>,
    /// The name a Windows IKEv2 session pinned in the hosts file, until
    /// cleanup removes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hosts_pin: Option<String>,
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
            protocol: None,
            hosts_pin: None,
        })
    }

    /// A record for a session of `protocol`; WireGuard stays unmarked.
    #[cfg(any(windows, target_os = "macos", test))]
    pub fn for_protocol(
        session_id: Uuid,
        profile: &ProfileRef,
        protocol: Protocol,
    ) -> io::Result<Self> {
        let mut record = Self::new(session_id, profile)?;
        if protocol != Protocol::WireGuard {
            record.protocol = Some(protocol);
        }
        Ok(record)
    }

    #[cfg(any(windows, target_os = "macos", test))]
    pub fn protocol(&self) -> Protocol {
        self.protocol.clone().unwrap_or(Protocol::WireGuard)
    }

    #[cfg(any(windows, test))]
    pub fn with_hosts_pin(mut self, name: Option<String>) -> Self {
        self.hosts_pin = name;
        self
    }

    #[cfg(any(windows, test))]
    pub fn hosts_pin(&self) -> Option<&str> {
        self.hosts_pin.as_deref()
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

    /// Replaces the record atomically, and so that it outlives a power loss
    /// where a directory can be synced. Windows has no such call, and an older
    /// record or none does no harm there: the filters do not outlive the loss
    /// either, and a name pinned in the hosts file is known by its marker.
    pub fn write(&self, record: &Record) -> io::Result<()> {
        let temporary = self.path.with_extension("tmp");
        let result = (|| {
            let mut file = fs::File::create(&temporary)?;
            serde_json::to_writer(&mut file, record).map_err(io::Error::from)?;
            file.sync_all()?;
            fs::rename(&temporary, &self.path)?;
            self.sync_directory()
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    #[cfg(unix)]
    fn sync_directory(&self) -> io::Result<()> {
        let directory = self.path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        fs::File::open(directory)?.sync_all()
    }

    #[cfg(not(unix))]
    fn sync_directory(&self) -> io::Result<()> {
        Ok(())
    }

    pub fn clear(&self) -> io::Result<()> {
        match fs::remove_file(&self.path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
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
    fn wireguard_records_are_unchanged_and_openvpn_is_marked() {
        let profile = ProfileRef::new(&Uuid::new_v4().to_string(), 1).unwrap();
        let wireguard =
            Record::for_protocol(Uuid::new_v4(), &profile, Protocol::WireGuard).unwrap();
        let text = serde_json::to_string(&wireguard).unwrap();
        assert!(!text.contains("protocol"));
        assert_eq!(wireguard.protocol(), Protocol::WireGuard);
        let openvpn = Record::for_protocol(Uuid::new_v4(), &profile, Protocol::OpenVPN).unwrap();
        let text = serde_json::to_string(&openvpn).unwrap();
        assert!(text.contains(r#""protocol":"OpenVPN""#));
        let read: Record = serde_json::from_str(&text).unwrap();
        assert_eq!(read.protocol(), Protocol::OpenVPN);
        assert!(!text.contains("hostsPin"));
        let ikev2 = Record::for_protocol(Uuid::new_v4(), &profile, Protocol::IKEv2)
            .unwrap()
            .with_hosts_pin(Some("vpn.example.com".into()));
        let text = serde_json::to_string(&ikev2).unwrap();
        assert!(text.contains(r#""protocol":"IKEv2""#));
        assert!(text.contains(r#""hostsPin":"vpn.example.com""#));
        let read: Record = serde_json::from_str(&text).unwrap();
        assert_eq!(read.hosts_pin(), Some("vpn.example.com"));
        assert_eq!(read.protocol(), Protocol::IKEv2);
    }

    #[test]
    fn an_orphan_record_has_a_fresh_identity() {
        let first = Record::orphan().unwrap();
        assert_ne!(first.session_id(), Record::orphan().unwrap().session_id());
        assert!(first.manager(crate::SHARED_OWNER).is_ok());
    }
}

//! What an edit leaves on disk, under `/var/lib/mastervpn/host-network`: the
//! change that waits to be kept, and each edited connection's settings from
//! before its first edit.
use super::{
    Step,
    fields::{Fields, SavedAddresses, Settings},
};
use crate::private_file;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

const DIRECTORY: &str = "host-network";
const PENDING: &str = "pending.json";
const ORIGINAL: &str = "original.json";
const VERSION: u32 = 1;
/// The controller writes 2: the backup holds the edited connections. Builds that
/// were never released wrote 1, most of them with every connection of the
/// computer. Which of those were edited cannot be told, so all of them count as
/// edited: a restore puts each back that can be edited and names the others.
const BACKUP_VERSIONS: [u32; 2] = [1, 2];
const MAX_BYTES: u64 = 8 * 1024 * 1024;

/// The settings to go back to unless the change is kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Journal {
    version: u32,
    pub(super) id: String,
    /// By connection UUID, exactly the settings that were changed.
    pub(super) before: BTreeMap<String, Fields>,
    /// What the change made of them, to tell its settings from later ones.
    #[serde(default)]
    pub(super) after: BTreeMap<String, Fields>,
}

impl Journal {
    pub(super) fn new(id: String, steps: &[Step]) -> Self {
        let each = |fields: fn(&Step) -> &Fields| {
            steps
                .iter()
                .map(|step| (step.connection.clone(), fields(step).clone()))
                .collect()
        };
        Self {
            version: VERSION,
            id,
            before: each(|step| &step.before),
            after: each(|step| &step.after),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Original {
    pub(super) name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ipv4: Option<SavedAddresses>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ipv6: Option<SavedAddresses>,
    pub(super) fields: Fields,
}

impl Original {
    pub(super) fn of(settings: &Settings) -> Self {
        Self {
            name: settings.name(),
            ipv4: settings.addresses(false),
            ipv6: settings.addresses(true),
            fields: settings.fields(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Backup {
    version: u32,
    /// The edited connections, by UUID; see [`BACKUP_VERSIONS`].
    pub(super) connections: BTreeMap<String, Original>,
    /// Routes and rules when the backup was made, for whoever reads it.
    pub(super) routing: serde_json::Value,
}

impl Backup {
    pub(super) fn new(routing: serde_json::Value) -> Self {
        Self {
            version: BACKUP_VERSIONS[1],
            connections: BTreeMap::new(),
            routing,
        }
    }
}

pub(super) struct Store {
    state: PathBuf,
    directory: PathBuf,
    owner: u32,
}

impl Store {
    /// `state` is the controller's state directory and belongs to `owner`.
    pub(super) fn new(state: &Path, owner: u32) -> Self {
        Self {
            state: state.to_owned(),
            directory: state.join(DIRECTORY),
            owner,
        }
    }

    pub(super) fn journal(&self) -> io::Result<Option<Journal>> {
        let journal: Option<Journal> = self.load(PENDING)?;
        supported(journal, |journal| journal.version == VERSION)
    }

    pub(super) fn save_journal(&self, journal: &Journal) -> io::Result<()> {
        self.save(PENDING, journal)
    }

    pub(super) fn clear_journal(&self) -> io::Result<()> {
        self.clear(PENDING)
    }

    pub(super) fn backup(&self) -> io::Result<Option<Backup>> {
        let backup: Option<Backup> = self.load(ORIGINAL)?;
        supported(backup, |backup| BACKUP_VERSIONS.contains(&backup.version))
    }

    pub(super) fn save_backup(&self, backup: &Backup) -> io::Result<()> {
        self.save(ORIGINAL, backup)
    }

    pub(super) fn clear_backup(&self) -> io::Result<()> {
        self.clear(ORIGINAL)
    }

    fn clear(&self, name: &str) -> io::Result<()> {
        match private_file::remove(&self.directory, name, self.owner) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    fn load<T: DeserializeOwned>(&self, name: &str) -> io::Result<Option<T>> {
        // Both directories may be left over from an earlier installation.
        let contents = private_file::require_private_directory(&self.state, self.owner)
            .and_then(|()| private_file::read(&self.directory, name, self.owner, MAX_BYTES));
        match contents {
            Ok(Some(contents)) => Ok(Some(serde_json::from_slice(&contents)?)),
            Ok(None) => Ok(None),
            // Nothing was ever edited here.
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn save(&self, name: &str, value: &impl Serialize) -> io::Result<()> {
        private_file::require_private_directory(&self.state, self.owner)?;
        match fs::DirBuilder::new().mode(0o700).create(&self.directory) {
            Ok(()) => fs::File::open(&self.state)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let contents = serde_json::to_vec(value)?;
        if contents.len() as u64 > MAX_BYTES {
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        private_file::replace(&self.directory, name, self.owner, &contents)
    }
}

fn supported<T>(value: Option<T>, known: impl Fn(&T) -> bool) -> io::Result<Option<T>> {
    match value {
        Some(value) if !known(&value) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "A saved network change has an unknown version.",
        )),
        value => Ok(value),
    }
}

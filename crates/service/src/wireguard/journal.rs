//! A locked, bounded write-ahead record for a device, routes, and traffic guard.
//! Callers supply a trusted local directory, never a path from IPC or a profile.
use super::EngineError;
use super::firewall::GuardPolicy;
use mastervpn_core::{
    connection::{ConnectionManager, ProfileRef},
    policy::RoutePlan,
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CStr,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    num::NonZeroU32,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
};
use uuid::Uuid;

// Above the 2 MiB IPC frame, so the domain rules of any request the frame
// accepts fit (8192 patterns of the longest name are about 2 MiB).
const MAX_RECORD_BYTES: u64 = 4 * 1024 * 1024;
const RECORD: &CStr = c"device.json";
const PENDING: &CStr = c"device.pending";
const LOCK: &CStr = c"device.lock";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Scope {
    boot_id: Uuid,
    namespace_device: u64,
    namespace_inode: u64,
}

impl Scope {
    fn current() -> Result<Self, EngineError> {
        let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| EngineError::JournalIo)?;
        let namespace =
            fs::metadata("/proc/thread-self/ns/net").map_err(|_| EngineError::JournalIo)?;
        Ok(Self {
            boot_id: boot_id
                .trim()
                .parse()
                .map_err(|_| EngineError::JournalInvalid)?,
            namespace_device: namespace.dev(),
            namespace_inode: namespace.ino(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Record {
    version: u32,
    scope: Scope,
    pub device_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_id: Option<Uuid>,
    pub interface_index: Option<NonZeroU32>,
    pub routing: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<GuardPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionOwner>,
    /// IKEv2, L2TP and PPTP sessions (versions 9 and 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<RemoteRecord>,
}

/// What recovery needs to remove an IKEv2, L2TP or PPTP session's own
/// objects: the link, the IPsec state of its request id, and its helper
/// processes, each identified by PID, start time and program so a reused PID
/// is never signalled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RemoteRecord {
    pub protocol: mastervpn_core::model::Protocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<ChildRecord>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ChildRecord {
    pub pid: u32,
    /// Clock ticks after boot, from /proc/<pid>/stat field 22.
    pub start_time: u64,
    /// The program's file, which keeps its number while it runs, also after
    /// a package replaced it.
    pub program_device: u64,
    pub program_inode: u64,
}

impl RemoteRecord {
    fn valid(&self) -> bool {
        self.protocol.is_remote_access()
            && self.children.len() <= 8
            && self
                .children
                .iter()
                .all(|child| child.pid > 1 && child.start_time > 0)
            && self.if_id.is_none_or(|id| id != 0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    WireGuard,
    OpenVpn,
    Remote,
}

impl Kind {
    fn of(version: u32) -> Self {
        match version {
            7 | 8 => Self::OpenVpn,
            9 | 10 => Self::Remote,
            _ => Self::WireGuard,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SessionOwner {
    pub uid: u32,
    session_id: Uuid,
    profile_id: Uuid,
    profile_revision: u32,
}

impl SessionOwner {
    pub fn new(uid: u32, session_id: Uuid, profile: &ProfileRef) -> Result<Self, EngineError> {
        let value = Self {
            uid,
            session_id,
            profile_id: profile
                .id()
                .parse()
                .map_err(|_| EngineError::JournalInvalid)?,
            profile_revision: profile.revision(),
        };
        value.manager()?;
        Ok(value)
    }
    pub fn manager(&self) -> Result<ConnectionManager, EngineError> {
        let profile = ProfileRef::new(&self.profile_id.to_string(), self.profile_revision)
            .map_err(|_| EngineError::JournalInvalid)?;
        ConnectionManager::recover(self.uid, self.session_id, profile)
            .map_err(|_| EngineError::JournalInvalid)
    }
}

pub(super) struct Journal {
    kind: Kind,
    directory: File,
    _lock: Lock,
    scope: Scope,
    record: Option<Record>,
    pending_session: Option<SessionOwner>,
}

struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // Explicitly release ownership: another thread may have forked a helper
        // that briefly inherits this descriptor before CLOEXEC closes it.
        let _ = self.0.unlock();
    }
}

impl Journal {
    pub fn open(path: &Path) -> Result<Self, EngineError> {
        Self::open_kind(path, Kind::WireGuard)
    }

    pub fn open_transport(path: &Path) -> Result<Self, EngineError> {
        Self::open_kind(path, Kind::OpenVpn)
    }

    pub fn open_remote(path: &Path) -> Result<Self, EngineError> {
        Self::open_kind(path, Kind::Remote)
    }

    fn open_kind(path: &Path, kind: Kind) -> Result<Self, EngineError> {
        match fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {
                // Persist the directory entry as well as later journal entries.
                File::open(path.parent().ok_or(EngineError::JournalInvalid)?)
                    .and_then(|parent| parent.sync_all())
                    .map_err(|_| EngineError::JournalIo)?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(EngineError::JournalIo),
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| EngineError::JournalInvalid)?;
        let metadata = directory.metadata().map_err(|_| EngineError::JournalIo)?;
        if !metadata.is_dir() || !private_owner(&metadata) {
            return Err(EngineError::JournalInvalid);
        }
        let lock = open_file(&directory, LOCK, libc::O_RDWR | libc::O_CREAT)?
            .ok_or(EngineError::JournalIo)?;
        lock.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => EngineError::JournalInUse,
            std::fs::TryLockError::Error(_) => EngineError::JournalIo,
        })?;
        let lock = Lock(lock);
        let mut journal = Self {
            kind,
            directory,
            _lock: lock,
            scope: Scope::current()?,
            record: None,
            pending_session: None,
        };
        journal.record = journal.read_record()?;
        // A pending replacement was never committed. The previous record is
        // authoritative; it already describes any permitted kernel mutation.
        journal.remove_pending()?;
        Ok(journal)
    }

    pub fn record(&self) -> Option<&Record> {
        self.record.as_ref()
    }

    pub fn namespace(&self) -> mastervpn_core::openvpn::transport::NetworkNamespace {
        mastervpn_core::openvpn::transport::NetworkNamespace {
            device: self.scope.namespace_device,
            inode: self.scope.namespace_inode,
        }
    }

    pub fn verify_scope(&self) -> Result<(), EngineError> {
        if Scope::current()? != self.scope {
            return Err(EngineError::JournalScopeMismatch);
        }
        Ok(())
    }

    pub fn session(&mut self, owner: SessionOwner) -> Result<(), EngineError> {
        if self
            .record
            .as_ref()
            .is_some_and(|record| record.session.as_ref() != Some(&owner))
        {
            return Err(EngineError::SessionOwnership);
        }
        self.pending_session = Some(owner);
        Ok(())
    }

    /// Must finish durably before creating the interface.
    pub fn prepare(&mut self, device_id: Uuid, routing: bool) -> Result<(), EngineError> {
        if self.kind != Kind::WireGuard
            || self.record.is_some()
            || device_id.is_nil()
            || self.pending_session.is_some()
        {
            return Err(EngineError::CleanupIncomplete);
        }
        self.record = Some(Record {
            version: 2,
            scope: self.scope.clone(),
            device_id,
            interface_id: None,
            interface_index: None,
            routing: Some(routing),
            guard: None,
            session: None,
            remote: None,
        });
        // Keep the record in memory even if fsync fails: a rename may already
        // have committed. Explicit reconciliation is required before reuse.
        self.persist()
    }

    pub fn prepare_guarded(
        &mut self,
        device_id: Uuid,
        guard: GuardPolicy,
    ) -> Result<(), EngineError> {
        guard.validate()?;
        if self.kind != Kind::WireGuard || guard.is_openvpn() || guard.remote().is_some() {
            return Err(EngineError::JournalInvalid);
        }
        if self.pending_session.is_some() && guard.dns().is_none() {
            return Err(EngineError::JournalInvalid);
        }
        if self.record.is_some() || device_id.is_nil() {
            return Err(EngineError::CleanupIncomplete);
        }
        self.record = Some(Record {
            version: if self.pending_session.is_some() {
                6
            } else if guard.dns().is_some() {
                4
            } else {
                3
            },
            scope: self.scope.clone(),
            device_id,
            interface_id: None,
            interface_index: None,
            routing: Some(true),
            guard: Some(guard),
            session: self.pending_session.clone(),
            remote: None,
        });
        self.persist()
    }

    /// OpenVPN transport-only phase: no interface, routes, or DNS may be mutated.
    pub fn prepare_transport(
        &mut self,
        device_id: Uuid,
        guard: GuardPolicy,
    ) -> Result<(), EngineError> {
        guard.validate()?;
        if self.kind != Kind::OpenVpn
            || !guard.is_openvpn()
            || guard.dns().is_some()
            || self.pending_session.is_none()
        {
            return Err(EngineError::JournalInvalid);
        }
        if self.record.is_some() || device_id.is_nil() {
            return Err(EngineError::CleanupIncomplete);
        }
        self.record = Some(Record {
            version: 7,
            scope: self.scope.clone(),
            device_id,
            interface_id: None,
            interface_index: None,
            routing: Some(false),
            guard: Some(guard),
            session: self.pending_session.clone(),
            remote: None,
        });
        self.persist()
    }

    /// IKEv2, L2TP or PPTP before any process or link exists: the guard
    /// and what recovery must look for.
    pub fn prepare_remote(
        &mut self,
        device_id: Uuid,
        guard: GuardPolicy,
        remote: RemoteRecord,
    ) -> Result<(), EngineError> {
        guard.validate()?;
        if self.kind != Kind::Remote
            || guard.remote().is_none()
            || guard.dns().is_some()
            || !remote.valid()
            || !remote.children.is_empty()
            || self.pending_session.is_none()
        {
            return Err(EngineError::JournalInvalid);
        }
        if self.record.is_some() || device_id.is_nil() {
            return Err(EngineError::CleanupIncomplete);
        }
        self.record = Some(Record {
            version: 9,
            scope: self.scope.clone(),
            device_id,
            interface_id: None,
            interface_index: None,
            routing: Some(false),
            guard: Some(guard),
            session: self.pending_session.clone(),
            remote: Some(remote),
        });
        self.persist()
    }

    /// Records a helper process before it can change anything.
    pub fn record_child(&mut self, child: ChildRecord) -> Result<(), EngineError> {
        let record = self.record.as_mut().ok_or(EngineError::JournalInvalid)?;
        let remote = record.remote.as_mut().ok_or(EngineError::JournalInvalid)?;
        remote.children.push(child);
        if !remote.valid() {
            remote.children.pop();
            return Err(EngineError::JournalInvalid);
        }
        self.persist()
    }

    /// Forgets helper processes that are verified gone.
    pub fn clear_children(&mut self) -> Result<(), EngineError> {
        let record = self.record.as_mut().ok_or(EngineError::JournalInvalid)?;
        let remote = record.remote.as_mut().ok_or(EngineError::JournalInvalid)?;
        if remote.children.is_empty() {
            return Ok(());
        }
        remote.children.clear();
        self.persist()
    }

    /// Durably authorize the remote link's DNS and routes before applying them.
    pub fn prepare_link(
        &mut self,
        dns: mastervpn_core::policy::DnsPlan,
        addresses: &[ipnet::IpNet],
        routes: &RoutePlan,
    ) -> Result<GuardPolicy, EngineError> {
        let record = self.record.as_mut().ok_or(EngineError::JournalInvalid)?;
        if self.kind != Kind::Remote || record.version != 9 {
            return Err(EngineError::JournalInvalid);
        }
        let guard = record
            .guard
            .clone()
            .ok_or(EngineError::JournalInvalid)?
            .with_dns(dns)?
            .with_tunnel_addresses(addresses)?
            .with_uncarried(routes)?;
        record.version = 10;
        record.routing = Some(true);
        record.guard = Some(guard.clone());
        self.persist()?;
        Ok(guard)
    }

    /// Call only after the link, its routes and DNS and every helper are gone
    /// and the retained guard verifies.
    pub fn prepare_remote_retry(&mut self) -> Result<GuardPolicy, EngineError> {
        self.verify_scope()?;
        let record = self.record.as_mut().ok_or(EngineError::JournalInvalid)?;
        let remote = record.remote.as_ref().ok_or(EngineError::JournalInvalid)?;
        if self.kind != Kind::Remote
            || !matches!(record.version, 9 | 10)
            || !remote.children.is_empty()
        {
            return Err(EngineError::JournalInvalid);
        }
        let guard = record
            .guard
            .clone()
            .ok_or(EngineError::JournalInvalid)?
            .transport_only()?;
        record.version = 9;
        record.routing = Some(false);
        record.interface_index = None;
        record.guard = Some(guard.clone());
        self.persist()?;
        Ok(guard)
    }

    /// Durably authorize one nonpersistent TUN and its DNS/routes before creation.
    /// Adding DNS, the addresses and what the tunnel does not carry leaves the
    /// already-armed OpenVPN firewall objects as they are.
    pub fn prepare_tun(
        &mut self,
        dns: mastervpn_core::policy::DnsPlan,
        addresses: &[ipnet::IpNet],
        routes: &RoutePlan,
    ) -> Result<GuardPolicy, EngineError> {
        let record = self.record.as_mut().ok_or(EngineError::JournalInvalid)?;
        if self.kind != Kind::OpenVpn || record.version != 7 {
            return Err(EngineError::JournalInvalid);
        }
        let guard = record
            .guard
            .clone()
            .ok_or(EngineError::JournalInvalid)?
            .with_dns(dns)?
            .with_tunnel_addresses(addresses)?
            .with_uncarried(routes)?;
        record.version = 8;
        record.routing = Some(true);
        record.guard = Some(guard.clone());
        self.persist()?;
        Ok(guard)
    }

    /// Call only after joining Core, closing every owned TUN descriptor, checking
    /// link/routes/DNS absence, and verifying the retained blocking guard.
    pub fn prepare_transport_retry(&mut self) -> Result<GuardPolicy, EngineError> {
        self.verify_scope()?;
        let record = self.record.as_mut().ok_or(EngineError::JournalInvalid)?;
        if self.kind != Kind::OpenVpn || !matches!(record.version, 7 | 8) {
            return Err(EngineError::JournalInvalid);
        }
        let guard = record
            .guard
            .clone()
            .ok_or(EngineError::JournalInvalid)?
            .transport_only()?;
        record.version = 7;
        record.routing = Some(false);
        record.interface_index = None;
        record.guard = Some(guard.clone());
        self.persist()?;
        Ok(guard)
    }

    pub fn record_index(&mut self, index: u32) -> Result<(), EngineError> {
        let version = self.record.as_ref().map(|record| record.version);
        if (self.kind == Kind::OpenVpn && version != Some(8))
            || (self.kind == Kind::Remote && version != Some(10))
        {
            return Err(EngineError::JournalInvalid);
        }
        let index = NonZeroU32::new(index).ok_or(EngineError::JournalInvalid)?;
        self.record
            .as_mut()
            .ok_or(EngineError::JournalInvalid)?
            .interface_index = Some(index);
        self.persist()
    }

    /// Call only after the old link, routes, and DNS are gone and the guard is blocking.
    pub fn prepare_retry(&mut self, interface_id: Uuid) -> Result<(), EngineError> {
        if self.kind != Kind::WireGuard {
            return Err(EngineError::JournalInvalid);
        }
        let record = self.record.as_mut().ok_or(EngineError::JournalInvalid)?;
        if interface_id.is_nil()
            || interface_id == record.device_id
            || interface_id == record.interface_id.unwrap_or(record.device_id)
            || record.guard.as_ref().and_then(GuardPolicy::dns).is_none()
        {
            return Err(EngineError::JournalInvalid);
        }
        record.version = if record.session.is_some() { 6 } else { 5 };
        record.interface_id = Some(interface_id);
        record.interface_index = None;
        self.persist()
    }

    /// Call only after all journaled device, routing, and guard objects are absent.
    pub fn clear(&mut self) -> Result<(), EngineError> {
        if let Some(saved) = self.read_record()? {
            let current = self.record.as_ref().ok_or(EngineError::JournalInvalid)?;
            if saved.device_id != current.device_id || saved.scope != current.scope {
                return Err(EngineError::JournalInvalid);
            }
        }
        self.remove_pending()?;
        unlink(&self.directory, RECORD)?;
        self.directory
            .sync_all()
            .map_err(|_| EngineError::JournalIo)?;
        self.record = None;
        self.pending_session = None;
        Ok(())
    }

    fn read_record(&self) -> Result<Option<Record>, EngineError> {
        let Some(file) = open_file(&self.directory, RECORD, libc::O_RDONLY)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(MAX_RECORD_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| EngineError::JournalIo)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(EngineError::JournalInvalid);
        }
        let record: Record =
            serde_json::from_slice(&bytes).map_err(|_| EngineError::JournalInvalid)?;
        if !matches!(
            (record.version, record.routing, record.guard.as_ref()),
            (1, None, None)
                | (2, Some(_), None)
                | (3..=6, Some(true), Some(_))
                | (7, Some(false), Some(_))
                | (8, Some(true), Some(_))
                | (9, Some(false), Some(_))
                | (10, Some(true), Some(_))
        ) || record.device_id.is_nil()
            || Kind::of(record.version) != self.kind
            || (matches!(record.version, 7 | 9)
                && (record.interface_id.is_some() || record.interface_index.is_some()))
            || ((record.version <= 4 || matches!(record.version, 8 | 10))
                && record.interface_id.is_some())
            || (Kind::of(record.version) == Kind::Remote)
                != record.remote.as_ref().is_some_and(RemoteRecord::valid)
            || (record.version == 5 && record.interface_id.is_none())
            || (record.version >= 6) != record.session.is_some()
            || record
                .interface_id
                .is_some_and(|id| id.is_nil() || id == record.device_id)
            || record.scope.boot_id.is_nil()
            || record.scope.namespace_inode == 0
        {
            return Err(EngineError::JournalInvalid);
        }
        if let Some(guard) = &record.guard {
            guard.validate().map_err(|_| EngineError::JournalInvalid)?;
            if (Kind::of(record.version) == Kind::OpenVpn) != guard.is_openvpn()
                || (Kind::of(record.version) == Kind::Remote) != guard.remote().is_some()
                || (matches!(record.version, 4..=6 | 8 | 10)) != guard.dns().is_some()
            {
                return Err(EngineError::JournalInvalid);
            }
        }
        if let Some(owner) = &record.session {
            owner.manager()?;
        }
        if record.scope != self.scope {
            return Err(EngineError::JournalScopeMismatch);
        }
        Ok(Some(record))
    }

    fn persist(&self) -> Result<(), EngineError> {
        let record = self.record.as_ref().ok_or(EngineError::JournalInvalid)?;
        let bytes = serde_json::to_vec(record).map_err(|_| EngineError::JournalInvalid)?;
        let replaced = self.replace_record(&bytes);
        if replaced.is_err() {
            // On a full disk, say: what is left of it would stop every later
            // write too, also once there is room again.
            let _ = unlink(&self.directory, PENDING);
        }
        replaced
    }

    fn replace_record(&self, bytes: &[u8]) -> Result<(), EngineError> {
        let mut pending = open_file(
            &self.directory,
            PENDING,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )?
        .ok_or(EngineError::JournalIo)?;
        pending
            .write_all(bytes)
            .and_then(|()| pending.sync_all())
            .map_err(|_| EngineError::JournalIo)?;
        // SAFETY: both constant C strings name entries relative to a live
        // directory descriptor; no caller-controlled path enters this syscall.
        if unsafe {
            libc::renameat(
                self.directory.as_raw_fd(),
                PENDING.as_ptr(),
                self.directory.as_raw_fd(),
                RECORD.as_ptr(),
            )
        } != 0
        {
            return Err(EngineError::JournalIo);
        }
        self.directory
            .sync_all()
            .map_err(|_| EngineError::JournalIo)
    }

    fn remove_pending(&self) -> Result<(), EngineError> {
        if open_file(&self.directory, PENDING, libc::O_RDONLY)?.is_some() {
            unlink(&self.directory, PENDING)?;
            self.directory
                .sync_all()
                .map_err(|_| EngineError::JournalIo)?;
        }
        Ok(())
    }
}

fn private_owner(metadata: &fs::Metadata) -> bool {
    // SAFETY: geteuid has no arguments or pointer access. The production lab
    // requires root before opening this journal; ordinary-user tests use theirs.
    metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0
}

fn open_file(directory: &File, name: &CStr, flags: i32) -> Result<Option<File>, EngineError> {
    // SAFETY: the fd is live, name is a constant NUL-terminated entry name, and
    // mode is supplied for O_CREAT. NONBLOCK prevents a malicious FIFO hanging.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0o600,
        )
    };
    if fd < 0 {
        return if io::Error::last_os_error().kind() == io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(EngineError::JournalIo)
        };
    }
    // SAFETY: a successful openat gives this function sole ownership of fd.
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata().map_err(|_| EngineError::JournalIo)?;
    if !metadata.is_file() || !private_owner(&metadata) || metadata.nlink() != 1 {
        return Err(EngineError::JournalInvalid);
    }
    Ok(Some(file))
}

fn unlink(directory: &File, name: &CStr) -> Result<(), EngineError> {
    // SAFETY: constant entry name relative to a live, validated directory fd.
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } == 0
        || io::Error::last_os_error().kind() == io::ErrorKind::NotFound
    {
        Ok(())
    } else {
        Err(EngineError::JournalIo)
    }
}

#[cfg(test)]
pub(super) mod tests;

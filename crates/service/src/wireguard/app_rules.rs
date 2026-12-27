//! Marks the sockets of the apps a session sets apart (`core::app_rules`).
//!
//! A constant program, attached to one slice of the user's own systemd
//! manager, sets the mark on each socket made there and below. Nothing else
//! follows from it: policy rules and the guard say what a mark means, and
//! both go with the session.
//!
//! The program is attached without flags. The slice then holds only that
//! one, a second attach replaces it, and it can be taken off without its
//! descriptor. So it outlasts a crash of this service, which keeps a
//! tunnel-only app from going direct meanwhile; recovery takes it off.
use super::{EngineError, firewall::GuardPolicy};
use mastervpn_core::app_rules::{AppMode, AppRules, AppRulesStatus};
use std::{
    ffi::CString,
    fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};

const CGROUPS: &str = "/sys/fs/cgroup";
/// The slice systemd nests both kinds under.
const PARENT: &str = "mastervpn.slice";

static SUPPORTED: AtomicBool = AtomicBool::new(false);
static ACTIVE: Mutex<Option<Active<Kernel>>> = Mutex::new(None);

/// Why an app cannot be started in its slice, or a connection cannot set
/// apps apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    Unsupported,
    /// The user has no such slice, or it is not theirs.
    SliceMissing,
    /// The session's app rules are another user's.
    OtherUser,
}

/// What attaching needs of the kernel; tests stand in for it.
trait Host {
    type Slice;
    /// Loads the program for one mark; returns it with its ID.
    fn load(&self, mark: u32) -> io::Result<(OwnedFd, u32)>;
    /// The user's slice and its identity, which a slice made anew changes.
    fn slice(&self, user: u32, mode: AppMode) -> io::Result<(Self::Slice, u64)>;
    fn attach(&self, slice: &Self::Slice, program: &OwnedFd) -> io::Result<()>;
    fn detach(&self, slice: &Self::Slice) -> io::Result<()>;
    /// The programs attached to the slice itself.
    fn attached(&self, slice: &Self::Slice) -> io::Result<Vec<u32>>;
}

struct Active<H> {
    host: H,
    rules: AppRules,
    program: OwnedFd,
    program_id: u32,
    /// The slice the program is on, as far as the last look found.
    slice: Option<u64>,
}

impl<H: Host> Active<H> {
    fn new(host: H, rules: AppRules) -> io::Result<Self> {
        let (program, program_id) = host.load(rules.mode.mark())?;
        Ok(Self {
            host,
            rules,
            program,
            program_id,
            slice: None,
        })
    }

    /// Puts the program on the user's slice unless it is there. A slice that
    /// is gone is no error: no app can run in it.
    fn hold(&mut self) {
        let found = self.find();
        match (&found, self.slice) {
            (Ok(slice), Some(before)) if *slice != before => crate::log_warn!(
                "app-rules",
                "The slice of the user's apps was made anew; marking the sockets made in it again."
            ),
            (Err(error), Some(_)) => {
                crate::log_warn!("app-rules", "The slice of the user's apps is gone: {error}");
            }
            _ => {}
        }
        self.slice = found.ok();
    }

    fn find(&self) -> io::Result<u64> {
        let (slice, id) = self.host.slice(self.rules.user, self.rules.mode)?;
        if self.host.attached(&slice)? != [self.program_id] {
            self.host.attach(&slice, &self.program)?;
            if self.host.attached(&slice)? != [self.program_id] {
                return Err(io::Error::other("another program is attached"));
            }
        }
        Ok(id)
    }

    /// Whether the slice there is now is the one that was found last.
    fn attached(&self) -> bool {
        self.slice.is_some()
            && self
                .host
                .slice(self.rules.user, self.rules.mode)
                .is_ok_and(|(_, id)| Some(id) == self.slice)
    }
}

fn active() -> MutexGuard<'static, Option<Active<Kernel>>> {
    ACTIVE.lock().unwrap_or_else(|error| error.into_inner())
}

/// Whether this system can set apps apart, found out once: loads the program
/// and closes it.
pub(crate) fn probe() {
    let loaded = check_cgroups().and_then(|()| Kernel.load(AppMode::Direct.mark()));
    if let Err(error) = &loaded {
        crate::log_info!("app-rules", "Apps cannot have their own exit here: {error}");
    }
    SUPPORTED.store(loaded.is_ok(), Ordering::Relaxed);
}

pub(crate) fn supported() -> bool {
    SUPPORTED.load(Ordering::Relaxed)
}

/// The app rules of a connection that `user` asks for.
pub(crate) fn request(
    mode: AppMode,
    user: u32,
    local: &[ipnet::IpNet],
) -> Result<AppRules, Refused> {
    if !supported() {
        return Err(Refused::Unsupported);
    }
    let rules = AppRules::new(mode, user, local).ok_or(Refused::Unsupported)?;
    Kernel
        .slice(user, mode)
        .map_err(|_| Refused::SliceMissing)?;
    Ok(rules)
}

/// Before a session's guard lets anything through: its apps are marked, or
/// the connection fails. Without the slice there is no app to mark, as when
/// the user signs out while a session retries.
pub(super) fn start(rules: &AppRules) -> Result<(), EngineError> {
    hold(rules)?;
    let marked = status().is_some_and(|status| status.attached);
    let gone = || {
        Kernel
            .slice(rules.user, rules.mode)
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    };
    if marked || gone() {
        Ok(())
    } else {
        Err(EngineError::AppRules)
    }
}

/// Every full check: follows a slice that was made anew. After a restart of
/// this service it replaces the program the last run left.
pub(super) fn hold(rules: &AppRules) -> Result<(), EngineError> {
    let mut active = active();
    if active.as_ref().is_none_or(|active| active.rules != *rules) {
        *active = Some(Active::new(Kernel, rules.clone()).map_err(|error| {
            crate::log_error!("app-rules", "The program could not be loaded: {error}");
            EngineError::AppRules
        })?);
    }
    if let Some(active) = active.as_mut() {
        active.hold();
    }
    Ok(())
}

/// A session an earlier run left, before any request is served: its slice may
/// have been made anew meanwhile, and only one that is followed is reported.
pub(super) fn resume(left: Option<&GuardPolicy>) {
    if let Some(rules) = left.and_then(GuardPolicy::app_rules) {
        // The failure is logged, and the check of the session's guard ends
        // with it again.
        let _ = hold(rules);
    }
}

/// Cleanup, also of a session an earlier run left. A mark that stays behind
/// means nothing without the session's rules, so a failure only shows in the
/// log.
pub(super) fn stop(rules: &AppRules) {
    *active() = None;
    let Ok((slice, _)) = Kernel.slice(rules.user, rules.mode) else {
        return;
    };
    match Kernel.detach(&slice) {
        Err(error) if error.raw_os_error() != Some(libc::ENOENT) => {
            crate::log_warn!("app-rules", "The program could not be taken off: {error}");
        }
        _ => {}
    }
}

/// Before the desktop starts an app: `user`'s slice is marked if a session
/// sets apps apart.
pub(crate) fn ensure(user: u32) -> Result<(), Refused> {
    if !supported() {
        return Err(Refused::Unsupported);
    }
    match active().as_mut() {
        None => Ok(()),
        Some(active) if active.rules.user != user => Err(Refused::OtherUser),
        Some(active) => {
            active.hold();
            match active.slice {
                Some(_) => Ok(()),
                None => Err(Refused::SliceMissing),
            }
        }
    }
}

pub(crate) fn status() -> Option<AppRulesStatus> {
    active().as_ref().map(|active| AppRulesStatus {
        mode: active.rules.mode,
        attached: active.attached(),
    })
}

/// The unified hierarchy, where every process has exactly one cgroup.
fn check_cgroups() -> io::Result<()> {
    on_cgroup2(&fs::File::open(CGROUPS)?)
}

fn on_cgroup2(directory: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: a zeroed statfs is valid, and the descriptor is open.
    let magic = unsafe {
        let mut found: libc::statfs = std::mem::zeroed();
        if libc::fstatfs(directory.as_raw_fd(), &mut found) != 0 {
            return Err(io::Error::last_os_error());
        }
        found.f_type
    };
    if magic == libc::CGROUP2_SUPER_MAGIC {
        Ok(())
    } else {
        Err(io::Error::other("cgroup v2 alone is not in use"))
    }
}

/// `path` below `root`, one directory at a time and never through a link.
fn open_below(root: &str, path: &[&str]) -> io::Result<fs::File> {
    let mut directory = fs::File::open(root)?;
    for name in path {
        let name = CString::new(*name)?;
        // SAFETY: an open directory, a NUL-terminated name and constant flags.
        directory = unsafe {
            let opened = libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            );
            if opened < 0 {
                return Err(io::Error::last_os_error());
            }
            fs::File::from_raw_fd(opened)
        };
    }
    Ok(directory)
}

/// Only `user` can put a process in a directory of theirs; anyone else's
/// is refused.
fn owned_by(directory: &fs::File, user: u32) -> io::Result<u64> {
    let metadata = directory.metadata()?;
    if metadata.uid() == user {
        Ok(metadata.ino())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

struct Kernel;

const PROG_LOAD: libc::c_int = 5;
const PROG_ATTACH: libc::c_int = 8;
const PROG_DETACH: libc::c_int = 9;
const OBJ_GET_INFO_BY_FD: libc::c_int = 15;
const PROG_QUERY: libc::c_int = 16;
/// BPF_PROG_TYPE_CGROUP_SOCK
const CGROUP_SOCK: u32 = 9;
/// BPF_CGROUP_INET_SOCK_CREATE
const SOCK_CREATE: u32 = 2;
/// `offsetof(struct bpf_sock, mark)`
const SOCK_MARK: i16 = 16;

/// `struct bpf_insn`; `registers` is the source in the high half of the byte.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Instruction {
    code: u8,
    registers: u8,
    offset: i16,
    value: i32,
}

/// `sock->mark = mark; return 1;` for every socket.
fn program(mark: u32) -> [Instruction; 4] {
    let instruction = |code, registers, offset, value| Instruction {
        code,
        registers,
        offset,
        value,
    };
    [
        // w2 = mark
        instruction(0xb4, 0x02, 0, mark.cast_signed()),
        // *(u32 *)(r1 + SOCK_MARK) = w2
        instruction(0x63, 0x21, SOCK_MARK, 0),
        // r0 = 1
        instruction(0xb7, 0x00, 0, 1),
        // exit
        instruction(0x95, 0x00, 0, 0),
    ]
}

/// The start of `union bpf_attr` for each command used here.
#[repr(C)]
struct Load {
    kind: u32,
    count: u32,
    instructions: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log: u64,
    kernel_version: u32,
    flags: u32,
    name: [u8; 16],
    interface: u32,
    attach_type: u32,
}

#[repr(C)]
struct Attach {
    target: u32,
    program: u32,
    kind: u32,
    flags: u32,
}

#[repr(C)]
struct Query {
    target: u32,
    kind: u32,
    query_flags: u32,
    attach_flags: u32,
    programs: u64,
    count: u32,
    padding: u32,
}

#[repr(C)]
struct Info {
    descriptor: u32,
    length: u32,
    information: u64,
}

/// `bpf(2)`; the result is a descriptor for some commands.
///
/// # Safety
/// `attributes` must be the part of `union bpf_attr` that `command` reads,
/// and every address in it must be valid for what the kernel does with it.
unsafe fn bpf<T>(command: libc::c_int, attributes: &mut T) -> io::Result<libc::c_int> {
    // SAFETY: the caller's.
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            command,
            std::ptr::from_mut(attributes),
            size_of::<T>(),
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result as libc::c_int)
    }
}

fn address<T>(value: *const T) -> u64 {
    value as usize as u64
}

fn raw(descriptor: &impl AsRawFd) -> u32 {
    descriptor.as_raw_fd().cast_unsigned()
}

impl Host for Kernel {
    type Slice = fs::File;

    fn load(&self, mark: u32) -> io::Result<(OwnedFd, u32)> {
        let code = program(mark);
        let mut name = [0; 16];
        name[..9].copy_from_slice(b"mastervpn");
        let mut load = Load {
            kind: CGROUP_SOCK,
            count: code.len() as u32,
            instructions: address(code.as_ptr()),
            license: address(c"GPL".as_ptr()),
            log_level: 0,
            log_size: 0,
            log: 0,
            kernel_version: 0,
            flags: 0,
            name,
            interface: 0,
            attach_type: SOCK_CREATE,
        };
        // SAFETY: the instructions and the license outlive the call, which
        // only reads them, and a load returns a new descriptor.
        let program = unsafe { OwnedFd::from_raw_fd(bpf(PROG_LOAD, &mut load)?) };
        // `struct bpf_prog_info` starts with the type, the ID and the tag.
        let mut found = [0u32; 4];
        let mut info = Info {
            descriptor: raw(&program),
            length: size_of_val(&found) as u32,
            information: address(found.as_mut_ptr()),
        };
        // SAFETY: the kernel writes at most `length` bytes to `found`.
        unsafe { bpf(OBJ_GET_INFO_BY_FD, &mut info)? };
        Ok((program, found[1]))
    }

    fn slice(&self, user: u32, mode: AppMode) -> io::Result<(fs::File, u64)> {
        let slice = open_below(
            CGROUPS,
            &[
                "user.slice",
                &format!("user-{user}.slice"),
                &format!("user@{user}.service"),
                PARENT,
                mode.slice(),
            ],
        )?;
        on_cgroup2(&slice)?;
        let id = owned_by(&slice, user)?;
        Ok((slice, id))
    }

    fn attach(&self, slice: &fs::File, program: &OwnedFd) -> io::Result<()> {
        let mut attach = Attach {
            target: raw(slice),
            program: raw(program),
            kind: SOCK_CREATE,
            flags: 0,
        };
        // SAFETY: the attributes hold no address.
        unsafe { bpf(PROG_ATTACH, &mut attach).map(|_| ()) }
    }

    fn detach(&self, slice: &fs::File) -> io::Result<()> {
        // An attachment without flags needs no program named.
        let mut detach = Attach {
            target: raw(slice),
            program: u32::MAX,
            kind: SOCK_CREATE,
            flags: 0,
        };
        // SAFETY: the attributes hold no address.
        unsafe { bpf(PROG_DETACH, &mut detach).map(|_| ()) }
    }

    fn attached(&self, slice: &fs::File) -> io::Result<Vec<u32>> {
        // The kernel allows 64 programs on one cgroup.
        let mut programs = [0u32; 64];
        let mut query = Query {
            target: raw(slice),
            kind: SOCK_CREATE,
            query_flags: 0,
            attach_flags: 0,
            programs: address(programs.as_mut_ptr()),
            count: programs.len() as u32,
            padding: 0,
        };
        // SAFETY: the kernel writes at most `count` IDs to `programs`.
        unsafe { bpf(PROG_QUERY, &mut query)? };
        Ok(programs[..programs.len().min(query.count as usize)].to_vec())
    }
}

#[cfg(test)]
mod tests;

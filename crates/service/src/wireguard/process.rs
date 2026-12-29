use super::{EngineError, backend::cancelled};
use std::{io, path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::watch,
};
use zeroize::Zeroizing;

const MAX_OUTPUT: usize = 64 * 1024;
/// For a killed process to be gone. One inside a kernel call that hangs stays.
pub(super) const KILL_WAIT: Duration = Duration::from_secs(5);

/// `AUDIT_ARCH_*` of linux/audit.h: the ELF machine, 64-bit, little endian.
#[cfg(target_arch = "x86_64")]
const NATIVE: u32 = libc::EM_X86_64 as u32 | 0xc000_0000;
#[cfg(target_arch = "aarch64")]
const NATIVE: u32 = libc::EM_AARCH64 as u32 | 0xc000_0000;
/// Set in the number of an x32 call, which x86-64 reports as its own.
const X32: u32 = 0x4000_0000;

const fn load(offset: usize) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k: offset as u32,
    }
}

const fn jump(test: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_K | test) as u16,
        jt,
        jf,
        k,
    }
}

const fn answer(k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k,
    }
}

/// Reading and writing another process, which a helper has no use for: none of
/// them debugs anything. io_uring opens sockets past a filter.
const REFUSED: [libc::c_long; 7] = [
    libc::SYS_bpf,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_pidfd_getfd,
    libc::SYS_kcmp,
    libc::SYS_io_uring_setup,
];
/// What [`Sockets::Internet`] leaves: netlink is how the C library asks for
/// this computer's addresses.
const FAMILIES: [u32; 3] = [
    libc::AF_INET as u32,
    libc::AF_INET6 as u32,
    libc::AF_NETLINK as u32,
];
/// The family's own choice, TCP and UDP. For others, MPTCP (262) and SMC (256)
/// among them, the kernel opens sockets that belong to no user, so the guard
/// could not tell whose packets they send.
const PROTOCOLS: [u32; 3] = [0, libc::IPPROTO_TCP as u32, libc::IPPROTO_UDP as u32];

const FIRST_REFUSED: usize = 4;
const FIRST_ID_CALL: usize = FIRST_REFUSED + REFUSED.len();
/// Where the filter reads a call's ids: from its third, second or first
/// argument on, down to the first.
const THREE_IDS: usize = FIRST_ID_CALL + 11;
const TWO_IDS: usize = THREE_IDS + 3;
const ONE_ID: usize = TWO_IDS + 3;
const GROUPS: usize = ONE_ID + 3;
const LOCAL: usize = GROUPS + 2;
const FAMILY: usize = LOCAL + 2;
const PROTOCOL: usize = FAMILY + 1 + FAMILIES.len();
const OPTION: usize = PROTOCOL + 1 + PROTOCOLS.len();
const ALLOW: usize = OPTION + 4;
const REFUSE: usize = ALLOW + 1;
const LENGTH: usize = REFUSE + 1;

/// The jump at `at` that leads to `yes` if the value is `k`, else to `no`.
/// The kernel counts from the next instruction.
const fn equal(at: usize, k: u32, yes: usize, no: usize) -> libc::sock_filter {
    jump(libc::BPF_JEQ, k, (yes - at - 1) as u8, (no - at - 1) as u8)
}

/// The jump at `at` for the call `nr`.
const fn call(at: usize, nr: libc::c_long, to: usize) -> libc::sock_filter {
    equal(at, nr as u32, to, at + 1)
}

/// The low half of an argument; the kernel's ids have 32 bits.
const fn load_argument(index: usize) -> libc::sock_filter {
    load(std::mem::offset_of!(libc::seccomp_data, args) + 8 * index)
}

/// The id at `at` must be root's, or -1, which leaves it as it is.
const fn id(filter: &mut [libc::sock_filter; LENGTH], at: usize, argument: usize, next: usize) {
    filter[at] = load_argument(argument);
    filter[at + 1] = equal(at + 1, 0, next, at + 2);
    filter[at + 2] = equal(at + 2, u32::MAX, next, REFUSE);
}

/// The argument `index` must be one of `values`.
const fn one_of(
    filter: &mut [libc::sock_filter; LENGTH],
    at: usize,
    index: usize,
    values: &[u32],
    next: usize,
) {
    filter[at] = load_argument(index);
    let mut n = 0;
    while n < values.len() {
        let this = at + 1 + n;
        let no = if n + 1 < values.len() {
            this + 1
        } else {
            REFUSE
        };
        filter[this] = equal(this, values[n], next, no);
        n += 1;
    }
}

/// Which sockets a helper may open. The ones it was given and pairs of its own
/// are not affected.
#[derive(Clone, Copy)]
enum Sockets {
    Any,
    /// None that connects to the programs of this computer, the system bus and
    /// systemd among them.
    NotLocal,
    /// Those of [`FAMILIES`] and [`PROTOCOLS`] alone.
    Internet,
}

/// Refuses the calls in `REFUSED`; a change to a user or group other than
/// root's; every call of another architecture, whose numbers mean something
/// else; and every socket that is not one of `sockets`.
const fn helper_filter(sockets: Sockets) -> [libc::sock_filter; LENGTH] {
    let mut filter = [answer(libc::SECCOMP_RET_ERRNO | libc::EPERM as u32); LENGTH];
    filter[0] = load(std::mem::offset_of!(libc::seccomp_data, arch));
    filter[1] = equal(1, NATIVE, 2, REFUSE);
    filter[2] = load(std::mem::offset_of!(libc::seccomp_data, nr));
    filter[3] = jump(libc::BPF_JSET, X32, (REFUSE - 4) as u8, 0);
    let mut n = 0;
    while n < REFUSED.len() {
        filter[FIRST_REFUSED + n] = call(FIRST_REFUSED + n, REFUSED[n], REFUSE);
        n += 1;
    }
    let calls = [
        (libc::SYS_setresuid, THREE_IDS),
        (libc::SYS_setresgid, THREE_IDS),
        (libc::SYS_setreuid, TWO_IDS),
        (libc::SYS_setregid, TWO_IDS),
        (libc::SYS_setuid, ONE_ID),
        (libc::SYS_setgid, ONE_ID),
        (libc::SYS_setfsuid, ONE_ID),
        (libc::SYS_setfsgid, ONE_ID),
        (libc::SYS_setgroups, GROUPS),
    ];
    let mut n = 0;
    while n < calls.len() {
        filter[FIRST_ID_CALL + n] = call(FIRST_ID_CALL + n, calls[n].0, calls[n].1);
        n += 1;
    }
    let (socket, option) = match sockets {
        Sockets::Any => (ALLOW, ALLOW),
        Sockets::NotLocal => (LOCAL, ALLOW),
        Sockets::Internet => (FAMILY, OPTION),
    };
    let last = FIRST_ID_CALL + calls.len();
    filter[last] = call(last, libc::SYS_socket, socket);
    filter[last + 1] = equal(last + 1, libc::SYS_setsockopt as u32, option, ALLOW);
    id(&mut filter, THREE_IDS, 2, TWO_IDS);
    id(&mut filter, TWO_IDS, 1, ONE_ID);
    id(&mut filter, ONE_ID, 0, ALLOW);
    // How many groups: only a call that drops them all.
    filter[GROUPS] = load_argument(0);
    filter[GROUPS + 1] = equal(GROUPS + 1, 0, ALLOW, REFUSE);
    filter[LOCAL] = load_argument(0);
    filter[LOCAL + 1] = equal(LOCAL + 1, libc::AF_UNIX as u32, REFUSE, ALLOW);
    one_of(&mut filter, FAMILY, 0, &FAMILIES, PROTOCOL);
    one_of(&mut filter, PROTOCOL, 2, &PROTOCOLS, ALLOW);
    // TCP's upper layers: one of them turns a socket into SMC's.
    filter[OPTION] = load_argument(1);
    filter[OPTION + 1] = equal(OPTION + 1, libc::IPPROTO_TCP as u32, OPTION + 2, ALLOW);
    filter[OPTION + 2] = load_argument(2);
    filter[OPTION + 3] = equal(OPTION + 3, libc::TCP_ULP as u32, REFUSE, ALLOW);
    filter[ALLOW] = answer(libc::SECCOMP_RET_ALLOW);
    filter
}

static HELPER_FILTER: [libc::sock_filter; LENGTH] = helper_filter(Sockets::Any);
static SECLUDED_FILTER: [libc::sock_filter; LENGTH] = helper_filter(Sockets::NotLocal);
static INTERNET_FILTER: [libc::sock_filter; LENGTH] = helper_filter(Sockets::Internet);

/// What a program is started for, and so what it is left with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// `nft`, `ip` and `wg`: netlink requests about networking, nothing else.
    Tool,
    /// xl2tpd and the pppd it runs. They reach this computer's other programs
    /// only to log, which may fail.
    Dialer,
    /// charon, which serves its VICI socket, and pppd with pptp, whose two
    /// processes meet on one.
    Daemon,
    /// openconnect and its relay: another user and group, without groups or
    /// any capability. Their channel is given to them, and openconnect's own to
    /// the relay is a pair. The pair is of datagrams, which such a socket can
    /// also send to a local program's address: the log's, at least.
    User(u32, u32),
}

/// Numbers of linux/capability.h.
pub(super) mod capability {
    pub const KILL: u32 = 5;
    pub const SETGID: u32 = 6;
    pub const SETUID: u32 = 7;
    pub const SETPCAP: u32 = 8;
    pub const NET_BIND_SERVICE: u32 = 10;
    pub const NET_ADMIN: u32 = 12;
    pub const NET_RAW: u32 = 13;
    pub const SYS_PTRACE: u32 = 19;
    pub const BPF: u32 = 39;

    /// All that the unit gives the controller.
    pub const UNIT: [(u32, &str); 9] = [
        (KILL, "CAP_KILL"),
        (SETGID, "CAP_SETGID"),
        (SETUID, "CAP_SETUID"),
        (SETPCAP, "CAP_SETPCAP"),
        (NET_BIND_SERVICE, "CAP_NET_BIND_SERVICE"),
        (NET_ADMIN, "CAP_NET_ADMIN"),
        (NET_RAW, "CAP_NET_RAW"),
        (SYS_PTRACE, "CAP_SYS_PTRACE"),
        (BPF, "CAP_BPF"),
    ];
}

/// What starting a [`Role::User`] and ending it takes.
pub(super) const CHANGE_USER: u64 = 1 << capability::SETUID
    | 1 << capability::SETGID
    | 1 << capability::SETPCAP
    | 1 << capability::KILL;

/// The names of the unit's capabilities that are in `needed` but not in
/// `held`.
pub(super) fn lacking(needed: u64, held: u64) -> Vec<&'static str> {
    capability::UNIT
        .iter()
        .filter(|(number, _)| needed & !held & 1 << number != 0)
        .map(|(_, name)| *name)
        .collect()
}

/// The effective capabilities of this process; none if the kernel does not
/// say.
pub(super) fn effective() -> u64 {
    held().map_or(0, |held| {
        u64::from(held[1].effective) << 32 | u64::from(held[0].effective)
    })
}

/// Logs which of the unit's capabilities the controller started without.
/// systemd can take one that the unit lists.
pub(crate) fn check_capabilities() {
    let missing = lacking(u64::MAX, effective());
    if !missing.is_empty() {
        crate::log_error!(
            "controller",
            "The service started without {}.",
            missing.join(", ")
        );
    }
}

/// What the unit holds for the controller alone.
const CONTROLLERS: u64 = 1 << capability::SYS_PTRACE
    | 1 << capability::BPF
    | 1 << capability::SETUID
    | 1 << capability::SETGID
    | 1 << capability::KILL
    | 1 << capability::SETPCAP;

impl Role {
    /// The capabilities a program may hold, of those the controller has.
    const fn capabilities(self) -> u64 {
        match self {
            Self::Tool => 1 << capability::NET_ADMIN,
            Self::Dialer | Self::Daemon => !CONTROLLERS,
            Self::User(..) => 0,
        }
    }

    fn filter(self) -> &'static [libc::sock_filter] {
        match self {
            Self::Tool | Self::Dialer => &SECLUDED_FILTER,
            Self::Daemon => &HELPER_FILTER,
            Self::User(..) => &INTERNET_FILTER,
        }
    }
}

/// The calls that take capabilities and the user away, so that a test can
/// watch their order. Each makes one system call.
trait Privileges {
    /// Whether the bounding set has `capability`; not for one the kernel does
    /// not know.
    fn bounded(&mut self, capability: u32) -> bool;
    fn unbound(&mut self, capability: u32) -> io::Result<()>;
    fn is_root(&mut self) -> bool;
    fn drop_groups(&mut self) -> io::Result<()>;
    fn set_group(&mut self, gid: u32) -> io::Result<()>;
    fn set_user(&mut self, uid: u32) -> io::Result<()>;
    /// Keeps `mask` of the permitted and effective sets, and nothing of the
    /// inheritable one, which empties the ambient one.
    fn keep(&mut self, mask: u64) -> io::Result<()>;
}

/// Leaves this process, and the program it executes, only what `role` holds.
/// Executing as root grants the inheritable and the bounding set anew
/// (capabilities(7)), so what goes must leave both. The bounding set is first:
/// a change of user takes the capability that lowers it.
fn shed(role: Role, process: &mut impl Privileges) -> io::Result<()> {
    let kept = role.capabilities();
    let root = process.is_root();
    // Without root, executing grants nothing, whatever the set holds.
    if root {
        let others = (0..64).filter(|capability| *capability != capability::SETPCAP);
        for capability in others.chain([capability::SETPCAP]) {
            if kept & 1 << capability == 0 && process.bounded(capability) {
                process.unbound(capability)?;
            }
        }
    }
    if let Role::User(uid, gid) = role {
        if root {
            process.drop_groups()?;
        }
        process.set_group(gid)?;
        process.set_user(uid)?;
    }
    process.keep(kept)
}

/// This process, by system calls alone.
struct Caller;

fn done(result: libc::c_long) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `struct __user_cap_header_struct` and `__user_cap_data_struct`.
#[repr(C)]
struct CapabilityHeader {
    version: u32,
    pid: libc::c_int,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapabilityData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}
const CAPABILITY_HEADER: CapabilityHeader = CapabilityHeader {
    // _LINUX_CAPABILITY_VERSION_3
    version: 0x2008_0522,
    pid: 0,
};

/// The capability sets of this process, by one system call.
fn held() -> io::Result<[CapabilityData; 2]> {
    // The kernel writes to it if it does not know the version.
    let mut header = CAPABILITY_HEADER;
    let mut data = [CapabilityData::default(); 2];
    // SAFETY: version 3 writes two elements of `data`.
    done(unsafe { libc::syscall(libc::SYS_capget, &raw mut header, data.as_mut_ptr()) })?;
    Ok(data)
}

// The ids are set by raw calls: the C library's would signal the threads that
// the parent had.
impl Privileges for Caller {
    fn bounded(&mut self, capability: u32) -> bool {
        // SAFETY: scalar arguments.
        unsafe { libc::prctl(libc::PR_CAPBSET_READ, libc::c_ulong::from(capability)) == 1 }
    }
    fn unbound(&mut self, capability: u32) -> io::Result<()> {
        // SAFETY: scalar arguments.
        done(
            unsafe {
                libc::prctl(
                    libc::PR_CAPBSET_DROP,
                    libc::c_ulong::from(capability),
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            }
            .into(),
        )
    }
    fn is_root(&mut self) -> bool {
        // SAFETY: no arguments.
        unsafe { libc::geteuid() == 0 }
    }
    fn drop_groups(&mut self) -> io::Result<()> {
        // SAFETY: no list is read for a size of zero.
        done(unsafe { libc::syscall(libc::SYS_setgroups, 0, std::ptr::null::<libc::gid_t>()) })
    }
    fn set_group(&mut self, gid: u32) -> io::Result<()> {
        // SAFETY: scalar arguments.
        done(unsafe { libc::syscall(libc::SYS_setresgid, gid, gid, gid) })
    }
    fn set_user(&mut self, uid: u32) -> io::Result<()> {
        // SAFETY: scalar arguments.
        done(unsafe { libc::syscall(libc::SYS_setresuid, uid, uid, uid) })
    }
    fn keep(&mut self, mask: u64) -> io::Result<()> {
        let header = CAPABILITY_HEADER;
        let mut data = held()?;
        for (half, held) in data.iter_mut().enumerate() {
            let mask = (mask >> (32 * half)) as u32;
            held.effective &= mask;
            held.permitted &= mask;
            held.inheritable = 0;
        }
        // SAFETY: version 3 reads two elements of `data`.
        done(unsafe { libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()) })
    }
}

/// Puts `filter` on this process and what it starts, for good. Makes only
/// system calls, so it may run between fork and exec.
fn confine(filter: &'static [libc::sock_filter]) -> io::Result<()> {
    let program = libc::sock_fprog {
        len: filter.len() as libc::c_ushort,
        filter: filter.as_ptr().cast_mut(),
    };
    let unused: libc::c_ulong = 0;
    // SAFETY: the kernel only reads the program, which outlives the call.
    // Without new privileges a filter needs no capability.
    unsafe {
        if libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            unused,
            unused,
            unused,
        ) != 0
            || libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                &raw const program,
                unused,
                unused,
            ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Every program the controller starts begins here: a clean environment, and
/// between fork and exec the capabilities, the user and the filter of `role`.
/// A child that cannot be confined is not started. What the caller adds with
/// `pre_exec` runs after all that.
pub(crate) fn command(program: &Path, role: Role) -> Command {
    let mut command = Command::new(program);
    command.env_clear().env("LC_ALL", "C");
    // SAFETY: both make only system calls and do not allocate.
    unsafe {
        command.pre_exec(move || {
            shed(role, &mut Caller)?;
            confine(role.filter())
        })
    };
    command
}

/// Runs a [`Role::Tool`] to its end.
pub(super) async fn run_helper(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    cancellation: watch::Receiver<bool>,
    deadline: Duration,
) -> Result<Zeroizing<Vec<u8>>, EngineError> {
    run_helper_bounded(program, args, input, cancellation, deadline, MAX_OUTPUT).await
}

pub(crate) async fn run_helper_bounded(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    cancellation: watch::Receiver<bool>,
    deadline: Duration,
    output_limit: usize,
) -> Result<Zeroizing<Vec<u8>>, EngineError> {
    if *cancellation.borrow() {
        return Err(EngineError::Cancelled);
    }
    let mut command = command(program, Role::Tool);
    command
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    // SAFETY: getpid has no pointer arguments.
    let parent_pid = unsafe { libc::getpid() };
    // SAFETY: the pre-exec closure performs only Linux syscalls and constructs
    // non-allocating OS errors after fork, without locks or Rust allocation.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            // Close the fork-to-prctl race if the parent died before arming it.
            if libc::getppid() != parent_pid {
                return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|_| EngineError::HelperFailed)?;
    let stdout = child.stdout.take().ok_or(EngineError::HelperFailed)?;
    let stdin = child.stdin.take();
    let operation = async {
        let read = async {
            let mut output = Zeroizing::new(Vec::new());
            stdout
                .take((output_limit + 1) as u64)
                .read_to_end(&mut output)
                .await
                .map_err(|_| EngineError::HelperFailed)?;
            if output.len() > output_limit {
                return Err(EngineError::OutputLimit);
            }
            Ok(output)
        };
        let write = async {
            if let Some(mut stdin) = stdin {
                stdin
                    .write_all(input.unwrap_or_default())
                    .await
                    .map_err(|_| EngineError::HelperFailed)?;
            }
            Ok(())
        };
        let wait = async { child.wait().await.map_err(|_| EngineError::HelperFailed) };
        let (status, output, ()) = tokio::try_join!(wait, read, write)?;
        if !status.success() {
            return Err(EngineError::HelperFailed);
        }
        Ok(output)
    };
    let result = tokio::select! {
        result = tokio::time::timeout(deadline, operation) => result.map_err(|_| EngineError::Timeout).and_then(|value| value),
        _ = cancelled(cancellation.clone()) => Err(EngineError::Cancelled),
    };
    if result.is_err() {
        // Reap the helper before returning so rollback cannot race its work.
        // One that a hanging kernel call holds is not waited for.
        if tokio::time::timeout(KILL_WAIT, child.kill()).await.is_err() {
            crate::log_error!("engine", "A killed helper has not ended.");
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::{
            Arc,
            atomic::{AtomicU8, Ordering},
        },
    };
    use uuid::Uuid;

    /// A shell script. `/bin/sh` reads it: executing the file itself fails with
    /// ETXTBSY while a child another test forked still holds it open for writing.
    struct Helper {
        directory: PathBuf,
        path: PathBuf,
    }
    impl Helper {
        fn new(body: &str) -> Self {
            let directory =
                std::env::temp_dir().join(format!("mastervpn-helper-{}", Uuid::new_v4()));
            fs::create_dir(&directory).unwrap();
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
            let path = directory.join("helper");
            fs::write(&path, body).unwrap();
            Self { directory, path }
        }
        async fn run(
            &self,
            args: &[&str],
            input: Option<&[u8]>,
            cancellation: watch::Receiver<bool>,
            deadline: Duration,
        ) -> Result<Zeroizing<Vec<u8>>, EngineError> {
            let args = [&[self.path.to_str().unwrap()], args].concat();
            run_helper(Path::new("/bin/sh"), &args, input, cancellation, deadline).await
        }
        fn pid(&self) -> i32 {
            fs::read_to_string(self.path.with_extension("pid"))
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        }
    }
    impl Drop for Helper {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    fn assert_reaped(pid: i32) {
        // SAFETY: signal 0 only checks the existence of this test helper's PID.
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[tokio::test]
    async fn sends_configuration_through_stdin_and_withholds_helper_stderr() {
        let helper = Helper::new(
            "printf '%s\\n' \"$@\" > \"${0}.args\"\n/bin/cat > \"${0}.input\"\nprintf 'synthetic-secret-error' >&2\nprintf 'ok'",
        );
        let (_sender, receiver) = watch::channel(false);
        let output = helper
            .run(
                &["setconf", "mvpn-test", "/dev/stdin"],
                Some(b"public-test-payload"),
                receiver,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(&*output, b"ok");
        assert_eq!(
            fs::read(helper.path.with_extension("input")).unwrap(),
            b"public-test-payload"
        );
        assert!(
            !fs::read_to_string(helper.path.with_extension("args"))
                .unwrap()
                .contains("public-test-payload")
        );
    }

    #[tokio::test]
    async fn arms_parent_death_kill_in_the_executed_helper() {
        let helper = Helper::new(
            "exec /usr/bin/python3 -c 'import ctypes; value = ctypes.c_int(); libc = ctypes.CDLL(None); assert libc.prctl(2, ctypes.byref(value), 0, 0, 0) == 0; print(value.value)'",
        );
        let (_sender, receiver) = watch::channel(false);
        let output = helper
            .run(&[], None, receiver, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(&*output, b"9\n");
    }

    /// What `filter` answers to a call without arguments.
    fn verdict(filter: &[libc::sock_filter], arch: u32, nr: u32) -> u32 {
        verdict_on(filter, arch, nr, [0; 6])
    }

    /// What `filter` answers, as the kernel would run it.
    fn verdict_on(filter: &[libc::sock_filter], arch: u32, nr: u32, arguments: [u64; 6]) -> u32 {
        let (mut at, mut value) = (0, 0);
        loop {
            let step = filter[at];
            at += 1;
            let code = u32::from(step.code);
            let taken = match code & 0x07 {
                libc::BPF_LD => {
                    value = match step.k {
                        0 => nr,
                        4 => arch,
                        offset if offset >= 16 && offset % 8 == 0 => {
                            arguments[(offset as usize - 16) / 8] as u32
                        }
                        other => panic!("reads seccomp_data at {other}"),
                    };
                    continue;
                }
                libc::BPF_RET => return step.k,
                libc::BPF_JMP => match code & 0xf0 {
                    libc::BPF_JEQ => value == step.k,
                    libc::BPF_JSET => value & step.k != 0,
                    other => panic!("jump {other:#x}"),
                },
                other => panic!("class {other:#x}"),
            };
            at += usize::from(if taken { step.jt } else { step.jf });
        }
    }

    const EVERY_FILTER: [&[libc::sock_filter]; 3] =
        [&HELPER_FILTER, &SECLUDED_FILTER, &INTERNET_FILTER];
    const FORBIDDEN: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;

    #[test]
    fn the_filter_refuses_reaching_into_processes_and_foreign_calls_alone() {
        let calls = [
            libc::SYS_bpf,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_pidfd_getfd,
            libc::SYS_kcmp,
            libc::SYS_io_uring_setup,
        ]
        .map(|nr| nr as u32);
        for filter in EVERY_FILTER {
            for nr in 0..1024 {
                let family = [libc::AF_INET as u64, 0, 0, 0, 0, 0];
                let expected = if calls.contains(&nr) {
                    FORBIDDEN
                } else {
                    libc::SECCOMP_RET_ALLOW
                };
                if nr == libc::SYS_socket as u32 {
                    assert_eq!(verdict_on(filter, NATIVE, nr, family), expected);
                } else {
                    assert_eq!(verdict(filter, NATIVE, nr), expected, "{nr}");
                }
                assert_eq!(verdict(filter, NATIVE, nr | X32), FORBIDDEN);
                // i386, where 357 is bpf, and arm.
                for foreign in [0x4000_0003, 0x4000_0028] {
                    assert_eq!(verdict(filter, foreign, nr), FORBIDDEN);
                }
            }
        }
    }

    #[test]
    fn only_a_daemon_opens_local_sockets() {
        for (role, local) in [
            (Role::Tool, false),
            (Role::Dialer, false),
            (Role::Daemon, true),
            (Role::User(990, 990), false),
        ] {
            let answer = |nr: libc::c_long, family: i32| {
                let family = u64::try_from(family).unwrap();
                verdict_on(role.filter(), NATIVE, nr as u32, [family, 0, 0, 0, 0, 0])
            };
            let expected = if local {
                libc::SECCOMP_RET_ALLOW
            } else {
                FORBIDDEN
            };
            assert_eq!(answer(libc::SYS_socket, libc::AF_UNIX), expected);
            for family in [libc::AF_INET, libc::AF_INET6, libc::AF_NETLINK] {
                assert_eq!(answer(libc::SYS_socket, family), libc::SECCOMP_RET_ALLOW);
            }
            // A pair reaches no other program.
            assert_eq!(
                answer(libc::SYS_socketpair, libc::AF_UNIX),
                libc::SECCOMP_RET_ALLOW
            );
        }
    }

    /// Whether another user's program may make the call.
    fn user_may(nr: libc::c_long, arguments: [i32; 3]) -> bool {
        // The kernel reads the low half of each.
        let [first, second, third] = arguments.map(|argument| 7 << 32 | argument as u64);
        let arguments = [first, second, third, 0, 0, 0];
        verdict_on(Role::User(990, 990).filter(), NATIVE, nr as u32, arguments)
            == libc::SECCOMP_RET_ALLOW
    }

    #[test]
    fn another_user_opens_no_socket_that_the_kernel_would_send_for() {
        const SMC_FAMILY: i32 = 43;
        const SMC: i32 = 256;
        const MPTCP: i32 = 262;
        let socket =
            |family, protocol| user_may(libc::SYS_socket, [family, libc::SOCK_STREAM, protocol]);
        for family in [libc::AF_INET, libc::AF_INET6] {
            for protocol in [0, libc::IPPROTO_TCP, libc::IPPROTO_UDP] {
                assert!(socket(family, protocol), "{family} {protocol}");
            }
            for protocol in [SMC, MPTCP, libc::IPPROTO_SCTP, libc::IPPROTO_ICMP, -1] {
                assert!(!socket(family, protocol), "{family} {protocol}");
            }
        }
        assert!(socket(libc::AF_NETLINK, libc::NETLINK_ROUTE));
        for family in [
            SMC_FAMILY,
            libc::AF_UNIX,
            libc::AF_PACKET,
            libc::AF_VSOCK,
            libc::AF_ALG,
        ] {
            assert!(!socket(family, 0), "{family}");
        }
        let option = |level, name| user_may(libc::SYS_setsockopt, [3, level, name]);
        assert!(!option(libc::IPPROTO_TCP, libc::TCP_ULP));
        assert!(option(libc::IPPROTO_TCP, libc::TCP_NODELAY));
        assert!(option(libc::SOL_SOCKET, libc::TCP_ULP));
    }

    /// As this test's own user, since only root can become another.
    #[tokio::test]
    async fn a_program_of_another_user_keeps_its_channel_but_opens_no_local_socket() {
        use std::os::fd::AsRawFd;
        const TRY: &str = "import socket, sys
channel = socket.socket(fileno=int(sys.argv[1]))
near, far = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
near.send(b'packet')
channel.send(far.recv(9))
def tried(what, *arguments):
    try: what(*arguments); print('yes')
    except PermissionError: print('refused')
tried(socket.socket, socket.AF_UNIX, socket.SOCK_STREAM)
tried(socket.socket, socket.AF_UNIX, socket.SOCK_DGRAM)
tried(socket.socket, socket.AF_INET, socket.SOCK_STREAM, 256)
tried(socket.socket, socket.AF_INET6, socket.SOCK_STREAM, 262)
tcp = socket.create_server(('127.0.0.1', 0))
tried(tcp.setsockopt, socket.IPPROTO_TCP, 31, b'smc')
tried(socket.getaddrinfo, '192.0.2.1', '443')
";
        // SAFETY: no arguments.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let (near, far) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let channel = far.as_raw_fd();
        let mut child = command(Path::new("/usr/bin/python3"), Role::User(uid, gid));
        // SAFETY: one system call, on a descriptor that is open until the end.
        unsafe {
            child.pre_exec(move || done(libc::fcntl(channel, libc::F_SETFD, 0).into()));
        }
        let output = child
            .args(["-I", "-c", TRY, &channel.to_string()])
            .output()
            .await
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "refused\nrefused\nrefused\nrefused\nrefused\nyes\n",
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut packet = [0; 9];
        near.set_nonblocking(true).unwrap();
        let length = near.recv(&mut packet).unwrap();
        assert_eq!(&packet[..length], b"packet");
    }

    /// A process that notes what is taken from it.
    struct Watched {
        root: bool,
        bounding: u64,
        steps: Vec<String>,
        refuses: Option<&'static str>,
    }
    impl Watched {
        /// Started by the unit, whose set has what is listed.
        fn new(root: bool) -> Self {
            let unit = include_str!("../../../../packaging/linux/mastervpn-network.service");
            let held = unit
                .lines()
                .find_map(|line| line.strip_prefix("CapabilityBoundingSet="))
                .unwrap();
            let bounding = held.split(' ').fold(0, |set, name| {
                let known = capability::UNIT.iter().find(|(_, known)| *known == name);
                let (number, _) =
                    known.unwrap_or_else(|| panic!("state what helpers get of {name}"));
                set | 1 << number
            });
            Self {
                root,
                bounding,
                steps: Vec::new(),
                refuses: None,
            }
        }
        fn step(&mut self, step: String) -> io::Result<()> {
            if self
                .refuses
                .is_some_and(|refused| step.starts_with(refused))
            {
                return Err(io::Error::from_raw_os_error(libc::EPERM));
            }
            self.steps.push(step);
            Ok(())
        }
    }
    impl Privileges for Watched {
        fn bounded(&mut self, capability: u32) -> bool {
            self.bounding & 1 << capability != 0
        }
        fn unbound(&mut self, capability: u32) -> io::Result<()> {
            self.step(format!("unbound {capability}"))?;
            self.bounding &= !(1 << capability);
            Ok(())
        }
        fn is_root(&mut self) -> bool {
            self.root
        }
        fn drop_groups(&mut self) -> io::Result<()> {
            self.step("groups".into())
        }
        fn set_group(&mut self, gid: u32) -> io::Result<()> {
            self.step(format!("group {gid}"))
        }
        fn set_user(&mut self, uid: u32) -> io::Result<()> {
            self.step(format!("user {uid}"))
        }
        fn keep(&mut self, mask: u64) -> io::Result<()> {
            self.step(format!("keep {:x}", mask & ((1 << 41) - 1)))
        }
    }

    #[test]
    fn a_helper_of_the_unit_holds_only_what_its_role_needs() {
        // NET_ADMIN; that, NET_BIND_SERVICE and NET_RAW.
        for (role, held) in [
            (Role::Tool, 1 << 12),
            (Role::Dialer, 1 << 12 | 1 << 10 | 1 << 13),
            (Role::Daemon, 1 << 12 | 1 << 10 | 1 << 13),
            (Role::User(990, 991), 0),
        ] {
            let mut process = Watched::new(true);
            shed(role, &mut process).unwrap();
            assert_eq!(process.bounding, held, "{role:?}");
            assert_eq!(role.capabilities() & CONTROLLERS, 0);
        }
    }

    #[test]
    fn the_bounding_set_goes_before_the_user_and_nothing_may_fail() {
        let steps = [
            "unbound 5",
            "unbound 6",
            "unbound 7",
            "unbound 10",
            "unbound 12",
            "unbound 13",
            "unbound 19",
            "unbound 39",
            "unbound 8",
            "groups",
            "group 991",
            "user 990",
            "keep 0",
        ];
        let role = Role::User(990, 991);
        let mut process = Watched::new(true);
        shed(role, &mut process).unwrap();
        assert_eq!(process.steps, steps);
        for refused in steps {
            let mut process = Watched::new(true);
            process.refuses = Some(refused);
            assert!(shed(role, &mut process).is_err(), "{refused}");
        }
        // Not root: nothing is granted anew, and there is no way to drop it.
        let mut process = Watched::new(false);
        shed(role, &mut process).unwrap();
        assert_eq!(process.steps, ["group 991", "user 990", "keep 0"]);
    }

    #[tokio::test]
    async fn a_started_tool_cannot_reach_into_processes_or_local_programs() {
        let helper = Helper::new(&format!(
            "/bin/grep -E '^(Cap|NoNewPrivs|Seccomp:)' /proc/self/status
exec /usr/bin/python3 -c 'import ctypes, os, socket
libc = ctypes.CDLL(None, use_errno=True)
for nr in ({}, {}, {}, {}):
    print(libc.syscall(nr, os.getpid(), 0, 0, 0, 0, 0), ctypes.get_errno())
socket.socket(socket.AF_NETLINK, socket.SOCK_RAW).close()
try: socket.socket(socket.AF_UNIX)
except PermissionError: print(\"refused\")'",
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_ptrace,
            libc::SYS_pidfd_getfd,
        ));
        let (_sender, receiver) = watch::channel(false);
        let output = helper
            .run(&[], None, receiver, Duration::from_secs(5))
            .await
            .unwrap();
        let output = std::str::from_utf8(&output).unwrap();
        let set = |name: &str| {
            let line = output.lines().find_map(|line| line.strip_prefix(name));
            u64::from_str_radix(line.unwrap().trim(), 16).unwrap()
        };
        for empty in ["CapInh:", "CapAmb:"] {
            assert_eq!(set(empty), 0);
        }
        for limited in ["CapPrm:", "CapEff:"] {
            assert_eq!(set(limited) & !Role::Tool.capabilities(), 0);
        }
        assert!(output.contains("NoNewPrivs:\t1\n") && output.contains("Seccomp:\t2\n"));
        let refusals = format!("-1 {}\n", libc::EPERM).repeat(4);
        assert!(
            output.ends_with(&format!("{refusals}refused\n")),
            "{output}"
        );
    }

    /// Run by `scripts/linux/app-rules-smoke.py`. Root's processes may do this
    /// to each other, so an unprivileged run would show nothing.
    #[tokio::test]
    #[ignore = "needs root with CAP_SYS_PTRACE"]
    async fn a_helper_cannot_write_its_parents_memory() {
        const WRITE: &str = "import ctypes, errno, os, sys
pid, at = map(int, sys.argv[1:])
libc = ctypes.CDLL(None, use_errno=True)
try:
    memory = os.open(f'/proc/{pid}/mem', os.O_RDWR)
    os.pwrite(memory, b'A', at)
    print('mem written')
except OSError as error:
    print('mem', errno.errorcode[error.errno])
class Piece(ctypes.Structure):
    _fields_ = [('base', ctypes.c_void_p), ('size', ctypes.c_size_t)]
data = ctypes.create_string_buffer(b'B', 1)
own, other = Piece(ctypes.addressof(data), 1), Piece(at + 1, 1)
wrote = libc.process_vm_writev(pid, ctypes.byref(own), 1, ctypes.byref(other), 1, 0)
print('writev', 'written' if wrote == 1 else errno.errorcode[ctypes.get_errno()])
";
        let python = Path::new("/usr/bin/python3");
        for (mut child, said, holds) in [
            (Command::new(python), "mem written\nwritev written\n", "AB"),
            (
                command(python, Role::Daemon),
                "mem EACCES\nwritev EPERM\n",
                "..",
            ),
        ] {
            let memory = [AtomicU8::new(b'.'), AtomicU8::new(b'.')];
            let output = child
                .args(["-c", WRITE, &std::process::id().to_string()])
                .arg((memory.as_ptr() as usize).to_string())
                .output()
                .await
                .unwrap();
            assert_eq!(String::from_utf8(output.stdout).unwrap(), said);
            let held = memory
                .each_ref()
                .map(|byte| char::from(byte.load(Ordering::Relaxed)));
            assert_eq!(String::from_iter(held), holds);
        }
    }

    #[test]
    fn a_capability_that_systemd_took_is_named() {
        let unit = Watched::new(true).bounding;
        assert_eq!(unit, 0x80_0008_35e0);
        assert_eq!(lacking(u64::MAX, unit), [""; 0]);
        // What systemd 255 leaves a unit with User=root.
        let held = 0x80_0008_3560;
        assert_eq!(lacking(u64::MAX, held), ["CAP_SETUID"]);
        assert_eq!(lacking(CHANGE_USER, held), ["CAP_SETUID"]);
        assert_eq!(lacking(1 << capability::NET_RAW, held), [""; 0]);
        assert_eq!(
            lacking(CHANGE_USER, 0),
            ["CAP_KILL", "CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP"]
        );
    }

    #[test]
    fn the_effective_set_is_the_one_the_kernel_shows() {
        let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        let shown = status.lines().find_map(|line| line.strip_prefix("CapEff:"));
        let shown = u64::from_str_radix(shown.unwrap().trim(), 16).unwrap();
        assert_eq!(effective(), shown);
    }

    #[test]
    fn the_filter_lets_a_helper_become_nobody_but_root() {
        const KEEP: u64 = u32::MAX as u64;
        let refused = FORBIDDEN;
        let calls = [
            (libc::SYS_setuid, 1),
            (libc::SYS_setgid, 1),
            (libc::SYS_setfsuid, 1),
            (libc::SYS_setfsgid, 1),
            (libc::SYS_setreuid, 2),
            (libc::SYS_setregid, 2),
            (libc::SYS_setresuid, 3),
            (libc::SYS_setresgid, 3),
        ];
        let answer =
            |nr: libc::c_long, arguments| verdict_on(&HELPER_FILTER, NATIVE, nr as u32, arguments);
        for (nr, ids) in calls {
            // What lies past the ids is not read.
            for kept in [0, KEEP, u64::MAX, 7 << 32] {
                let mut arguments = [1000; 6];
                arguments[..ids].fill(kept);
                assert_eq!(answer(nr, arguments), libc::SECCOMP_RET_ALLOW, "{nr}");
                for id in 0..ids {
                    for other in [1, 990, KEEP - 1, (1 << 32) | 990] {
                        let mut arguments = arguments;
                        arguments[id] = other;
                        assert_eq!(answer(nr, arguments), refused, "{nr} {id} {other}");
                    }
                }
            }
        }
        let groups = libc::SYS_setgroups;
        assert_eq!(answer(groups, [0; 6]), libc::SECCOMP_RET_ALLOW);
        for size in [1, 32, KEEP] {
            assert_eq!(answer(groups, [size, 0, 0, 0, 0, 0]), refused);
        }
    }

    #[tokio::test]
    async fn a_helper_cannot_even_name_its_own_user() {
        // Without the filter, any program may set the ids it already has.
        // SAFETY: no arguments.
        if unsafe { libc::getuid() } == 0 {
            return;
        }
        let helper = Helper::new(
            "exec /usr/bin/python3 -c 'import os; os.setresuid(-1, -1, -1); os.setresgid(-1, -1, -1)
try: os.setuid(os.getuid())
except PermissionError: print(\"refused\")'",
        );
        let (_sender, receiver) = watch::channel(false);
        let output = helper
            .run(&[], None, receiver, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(&*output, b"refused\n");
    }

    #[tokio::test]
    async fn a_helper_and_its_children_run_under_the_filter() {
        // An unprivileged bpf(2) may be refused anyway, so the filters count.
        let filters = |status: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("Seccomp_filters:"))
                .and_then(|count| count.trim().parse::<u32>().ok())
                .unwrap()
        };
        let helper = Helper::new(&format!(
            "/bin/cat /proc/self/status\nexec /usr/bin/python3 -c 'import ctypes; libc = ctypes.CDLL(None, use_errno=True); print(\"bpf\", libc.syscall({}, 0, None, 0), ctypes.get_errno())'",
            libc::SYS_bpf
        ));
        let (_sender, receiver) = watch::channel(false);
        let output = helper
            .run(&[], None, receiver, Duration::from_secs(5))
            .await
            .unwrap();
        let output = std::str::from_utf8(&output).unwrap();
        let own = fs::read_to_string("/proc/self/status").unwrap();
        assert_eq!(filters(output), filters(&own) + 1);
        assert!(output.ends_with(&format!("bpf -1 {}\n", libc::EPERM)));
    }

    /// The product's own Linux code: without tests and the other systems'.
    fn sources(directory: &Path, found: &mut Vec<(PathBuf, String)>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_stem().unwrap().to_str().unwrap();
            if name.ends_with("tests") || name.ends_with("macos") || name.ends_with("windows") {
                continue;
            }
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let source = fs::read_to_string(&path).unwrap();
                let product = source.split("#[cfg(test)]\nmod tests {").next().unwrap();
                found.push((path, product.to_string()));
            }
        }
    }

    /// Whether `source` names `word` with nothing before it that would make it
    /// part of a longer name.
    fn names(source: &str, word: &str) -> usize {
        source
            .match_indices(word)
            .filter(|(at, _)| {
                !source[..*at]
                    .ends_with(|before: char| before.is_ascii_alphanumeric() || before == '_')
            })
            .count()
    }

    /// Looks for the names that start or replace a program in this crate's own
    /// text, comments included. It cannot see what a name imported under
    /// another one or a raw system call number does, nor other crates and the
    /// C++ OpenVPN core, which are read when they are updated.
    #[test]
    fn every_program_starts_through_command() {
        const STARTS: [&str; 17] = [
            "Command::new",
            "CommandExt",
            "fork(",
            "SYS_fork",
            "vfork",
            "SYS_vfork",
            "libc::clone",
            "clone3",
            "SYS_clone",
            "execv",
            "execl",
            "SYS_exec",
            "fexecve",
            "posix_spawn",
            "system(",
            "popen",
            "daemon(",
        ];
        let root = &Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = Vec::new();
        sources(root, &mut found);
        let starts: Vec<_> = found
            .iter()
            .flat_map(|(path, source)| {
                STARTS
                    .iter()
                    .filter(|start| names(source, start) > 0)
                    .map(move |start| (path.strip_prefix(root).unwrap(), *start))
            })
            .collect();
        assert_eq!(
            starts,
            [(Path::new("wireguard/process.rs"), "Command::new")]
        );
        for (path, source) in &found {
            let expected = usize::from(path.ends_with("wireguard/process.rs"));
            assert_eq!(names(source, "Command::new"), expected);
        }
        assert_eq!(names("libc::vfork() my_vfork()", "vfork"), 1);
    }

    #[test]
    fn a_program_that_cannot_be_confined_does_not_start() {
        let mut command = std::process::Command::new("/bin/true");
        assert!(command.status().unwrap().success());
        // SAFETY: as in `command`.
        unsafe { std::os::unix::process::CommandExt::pre_exec(&mut command, || confine(&[])) };
        assert_eq!(
            command.status().unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );
    }

    #[tokio::test]
    async fn kills_and_reaps_a_cancelled_helper_before_returning() {
        let helper = Arc::new(Helper::new(
            "printf '%s' \"$$\" > \"${0}.pid\"\nexec /bin/sleep 60",
        ));
        let (sender, receiver) = watch::channel(false);
        let started = helper.clone();
        let running = tokio::spawn(async move {
            started
                .run(&[], None, receiver, Duration::from_secs(5))
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while fs::read_to_string(helper.path.with_extension("pid"))
                .ok()
                .and_then(|value| value.trim().parse::<i32>().ok())
                .is_none()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let pid = helper.pid();
        sender.send(true).unwrap();
        assert!(matches!(
            running.await.unwrap(),
            Err(EngineError::Cancelled)
        ));
        assert_reaped(pid);
    }

    #[tokio::test]
    async fn enforces_deadline_output_limit_and_sanitizes_failures() {
        let helper = Helper::new("printf '%s' \"$$\" > \"${0}.pid\"\nexec /bin/sleep 60");
        let (_sender, receiver) = watch::channel(false);
        assert!(matches!(
            helper
                .run(&[], None, receiver, Duration::from_secs(1))
                .await,
            Err(EngineError::Timeout)
        ));
        assert_reaped(helper.pid());
        let noisy = Helper::new("exec /usr/bin/head -c 100000 /dev/zero");
        let (_sender, receiver) = watch::channel(false);
        assert!(matches!(
            noisy.run(&[], None, receiver, Duration::from_secs(2)).await,
            Err(EngineError::OutputLimit)
        ));
        let failure = Helper::new("printf 'synthetic-private-key' >&2\nexit 7");
        let (_sender, receiver) = watch::channel(false);
        let error = failure
            .run(&[], None, receiver, Duration::from_secs(2))
            .await
            .err()
            .unwrap();
        assert_eq!(error, EngineError::HelperFailed);
        assert!(!error.to_string().contains("synthetic-private-key"));
    }
}

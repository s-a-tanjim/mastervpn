use super::{EngineError, backend::cancelled};
use std::{io, path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::watch,
};
use zeroize::Zeroizing;

const MAX_OUTPUT: usize = 64 * 1024;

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

const LENGTH: usize = 27;
const REFUSE: usize = LENGTH - 1;
const ALLOW: usize = LENGTH - 2;
/// Where the filter reads a call's ids: from its third, second or first
/// argument on, down to the first.
const THREE_IDS: usize = 14;
const TWO_IDS: usize = THREE_IDS + 3;
const ONE_ID: usize = TWO_IDS + 3;
const GROUPS: usize = ONE_ID + 3;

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

/// Refuses `bpf(2)`; a change to a user or group other than root's, where -1
/// leaves an id as it is; and every call of another architecture, whose
/// numbers mean something else.
static HELPER_FILTER: [libc::sock_filter; LENGTH] = [
    load(std::mem::offset_of!(libc::seccomp_data, arch)),
    equal(1, NATIVE, 2, REFUSE),
    load(std::mem::offset_of!(libc::seccomp_data, nr)),
    jump(libc::BPF_JSET, X32, (REFUSE - 4) as u8, 0),
    call(4, libc::SYS_bpf, REFUSE),
    call(5, libc::SYS_setresuid, THREE_IDS),
    call(6, libc::SYS_setresgid, THREE_IDS),
    call(7, libc::SYS_setreuid, TWO_IDS),
    call(8, libc::SYS_setregid, TWO_IDS),
    call(9, libc::SYS_setuid, ONE_ID),
    call(10, libc::SYS_setgid, ONE_ID),
    call(11, libc::SYS_setfsuid, ONE_ID),
    call(12, libc::SYS_setfsgid, ONE_ID),
    equal(13, libc::SYS_setgroups as u32, GROUPS, ALLOW),
    load_argument(2),
    equal(15, 0, TWO_IDS, 16),
    equal(16, u32::MAX, TWO_IDS, REFUSE),
    load_argument(1),
    equal(18, 0, ONE_ID, 19),
    equal(19, u32::MAX, ONE_ID, REFUSE),
    load_argument(0),
    equal(21, 0, ALLOW, 22),
    equal(22, u32::MAX, ALLOW, REFUSE),
    // How many groups: only a call that drops them all.
    load_argument(0),
    equal(24, 0, ALLOW, REFUSE),
    answer(libc::SECCOMP_RET_ALLOW),
    answer(libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
];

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
/// `HELPER_FILTER`. The unit's CAP_BPF, CAP_SETUID and CAP_SETGID are for the
/// controller alone, but a root child gets them too. A child that cannot be
/// confined is not started. One that is given a user has it before the filter.
pub(crate) fn command(program: &Path) -> Command {
    let mut command = Command::new(program);
    command.env_clear().env("LC_ALL", "C");
    // SAFETY: `confine` makes only system calls and does not allocate.
    unsafe { command.pre_exec(|| confine(&HELPER_FILTER)) };
    command
}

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
    let mut command = command(program);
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
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc};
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

    #[test]
    fn the_filter_refuses_bpf_and_foreign_calls_alone() {
        let bpf = libc::SYS_bpf as u32;
        let refused = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
        assert_eq!(verdict(&HELPER_FILTER, NATIVE, bpf), refused);
        for allowed in (0..1024).filter(|nr| *nr != bpf) {
            assert_eq!(
                verdict(&HELPER_FILTER, NATIVE, allowed),
                libc::SECCOMP_RET_ALLOW
            );
            assert_eq!(verdict(&HELPER_FILTER, NATIVE, allowed | X32), refused);
            // i386, where 357 is bpf, and arm.
            for foreign in [0x4000_0003, 0x4000_0028] {
                assert_eq!(verdict(&HELPER_FILTER, foreign, allowed), refused);
            }
        }
        assert_eq!(verdict(&HELPER_FILTER, NATIVE, bpf | X32), refused);
        assert_eq!(verdict(&HELPER_FILTER, 0x4000_0003, 357), refused);
    }

    #[test]
    fn the_filter_lets_a_helper_become_nobody_but_root() {
        const KEEP: u64 = u32::MAX as u64;
        let refused = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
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

    #[test]
    fn every_program_starts_through_command() {
        let root = &Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = Vec::new();
        sources(root, &mut found);
        let starts: Vec<_> = found
            .iter()
            .flat_map(|(path, source)| {
                ["Command::new", "libc::fork", "libc::exec", "posix_spawn"]
                    .iter()
                    .flat_map(|start| source.matches(start))
                    .map(move |start| (path.strip_prefix(root).unwrap(), start))
            })
            .collect();
        assert_eq!(
            starts,
            [(Path::new("wireguard/process.rs"), "Command::new")]
        );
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

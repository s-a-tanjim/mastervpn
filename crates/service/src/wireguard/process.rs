use super::{EngineError, backend::cancelled};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::watch,
};
use zeroize::Zeroizing;

const MAX_OUTPUT: usize = 64 * 1024;

pub(super) async fn run_helper(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    cancellation: watch::Receiver<bool>,
    deadline: Duration,
) -> Result<Zeroizing<Vec<u8>>, EngineError> {
    run_helper_bounded(program, args, input, cancellation, deadline, MAX_OUTPUT).await
}

pub(super) async fn run_helper_bounded(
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
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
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
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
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
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};
    use uuid::Uuid;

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
            fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self { directory, path }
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
        let output = run_helper(
            &helper.path,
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
        let output = run_helper(&helper.path, &[], None, receiver, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(&*output, b"9\n");
    }

    #[tokio::test]
    async fn kills_and_reaps_a_cancelled_helper_before_returning() {
        let helper = Helper::new("printf '%s' \"$$\" > \"${0}.pid\"\nexec /bin/sleep 60");
        let (sender, receiver) = watch::channel(false);
        let program = helper.path.clone();
        let running = tokio::spawn(async move {
            run_helper(&program, &[], None, receiver, Duration::from_secs(5)).await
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
            run_helper(&helper.path, &[], None, receiver, Duration::from_secs(1)).await,
            Err(EngineError::Timeout)
        ));
        assert_reaped(helper.pid());
        let noisy = Helper::new("exec /usr/bin/head -c 100000 /dev/zero");
        let (_sender, receiver) = watch::channel(false);
        assert!(matches!(
            run_helper(&noisy.path, &[], None, receiver, Duration::from_secs(2)).await,
            Err(EngineError::OutputLimit)
        ));
        let failure = Helper::new("printf 'synthetic-private-key' >&2\nexit 7");
        let (_sender, receiver) = watch::channel(false);
        let error = run_helper(&failure.path, &[], None, receiver, Duration::from_secs(2))
            .await
            .err()
            .unwrap();
        assert_eq!(error, EngineError::HelperFailed);
        assert!(!error.to_string().contains("synthetic-private-key"));
    }
}

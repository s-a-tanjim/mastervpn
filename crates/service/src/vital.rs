//! What the controller cannot do without. When an executor or a task that keeps
//! the traffic guard ends, or one step never does, the process ends as a crash
//! does: the guard stays, the service manager starts the controller again, and
//! that start recovers from the journal.
use crate::logging;
use futures_util::FutureExt;
use std::{convert::Infallible, future::Future, panic::AssertUnwindSafe, time::Duration};
use tokio::task::JoinHandle;

/// How long the last records may take to be written.
const LAST_RECORDS: Duration = Duration::from_secs(2);

/// Ends the process at once and as a failure. Nothing is cleaned up: whatever
/// would do that is what no longer works.
pub(crate) fn end_process(reason: &str) -> ! {
    crate::log_error!(
        "controller",
        "{reason} The controller ends and is started again; traffic protection stays."
    );
    logging::finish(LAST_RECORDS);
    #[cfg(windows)]
    {
        crate::windows::event_log::finish();
        // SAFETY: this process's own pseudo handle; the call does not return.
        unsafe {
            use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
            TerminateProcess(GetCurrentProcess(), 1);
        }
        std::process::abort()
    }
    // Not `exit`: its handlers wait for engines that may hang.
    #[cfg(unix)]
    // SAFETY: takes a plain number and does not return.
    unsafe {
        libc::_exit(1)
    }
}

/// Runs an executor, which returns only once every handle to it is dropped. A
/// panic in it ends the process.
pub(crate) async fn run<T>(name: &str, work: impl Future<Output = T>) -> T {
    match AssertUnwindSafe(work).catch_unwind().await {
        Ok(result) => result,
        Err(_) => end_process(&format!("The {name} failed unexpectedly.")),
    }
}

/// Starts a task that never returns. A panic in it ends the process.
pub(crate) fn spawn(
    name: &'static str,
    work: impl Future<Output = Infallible> + Send + 'static,
) -> JoinHandle<Infallible> {
    tokio::spawn(run(name, work))
}

/// Serves for as long as `executors`, which end after it, are there. The end of
/// one before that ends the process.
#[cfg(target_os = "linux")]
pub(crate) async fn while_running<T, S, const N: usize>(
    serving: impl Future<Output = T>,
    executors: [&mut JoinHandle<S>; N],
) -> T {
    tokio::select! {
        served = serving => served,
        _ = futures_util::future::select_all(executors) => {
            end_process("A connection executor ended while the controller was serving.")
        }
    }
}

#[cfg(test)]
pub(crate) use tests::ends_its_process;

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the test named `name` again as a process of its own, in which this
    /// returns `false` so that the test does what ends it. Here it returns
    /// `true` once that process has ended as [`end_process`] ends it.
    pub(crate) fn ends_its_process(name: &str) -> bool {
        const CHILD: &str = "MASTERVPN_TEST_ENDS";
        if std::env::var_os(CHILD).is_some() {
            return false;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{said}");
        assert!(said.contains("traffic protection stays"), "{said}");
        true
    }

    #[test]
    fn a_panic_in_a_vital_task_ends_the_process() {
        if ends_its_process("vital::tests::a_panic_in_a_vital_task_ends_the_process") {
            return;
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let _ = spawn("task under test", async { panic!("on purpose") }).await;
        });
        unreachable!("the process went on");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_executor_that_ends_while_serving_ends_the_process() {
        if ends_its_process("vital::tests::an_executor_that_ends_while_serving_ends_the_process") {
            return;
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut stays = tokio::spawn(std::future::pending::<()>());
            let mut ends = tokio::spawn(async {});
            while_running(std::future::pending::<()>(), [&mut stays, &mut ends]).await;
        });
        unreachable!("the process went on");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn serving_ends_before_the_executors_and_they_can_still_be_joined() {
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let mut executor = tokio::spawn(async { stopped.await.is_err() });
        assert_eq!(while_running(async { 7 }, [&mut executor]).await, 7);
        drop(stop);
        assert!(run("executor", executor).await.unwrap());
    }
}

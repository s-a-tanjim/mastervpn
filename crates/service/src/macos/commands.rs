//! The system tools the controller drives, and nothing else.
//!
//! Each tool is named by absolute path, runs with an empty environment, has no
//! terminal, and is killed after [`LIMIT`] or once it has printed more than
//! [`OUTPUT_LIMIT`]. Arguments and input are built by callers from typed values
//! (addresses, networks, validated interface names), never from request text,
//! and nothing here goes through a shell.
use std::{io, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
};

pub(super) const IFCONFIG: &str = "/sbin/ifconfig";
pub(super) const ROUTE: &str = "/sbin/route";
pub(super) const PFCTL: &str = "/sbin/pfctl";
pub(super) const NETSTAT: &str = "/usr/sbin/netstat";
pub(super) const DSCACHEUTIL: &str = "/usr/bin/dscacheutil";
pub(super) const KILLALL: &str = "/usr/bin/killall";

const LIMIT: Duration = Duration::from_secs(5);
/// Far above the longest listing: every route of a Mac with many learned ones.
const OUTPUT_LIMIT: u64 = 4 * 1024 * 1024;

pub(super) struct Output {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

pub(super) async fn run(program: &'static str, args: &[&str]) -> io::Result<Output> {
    feed(program, args, "").await
}

/// [`run`] with `input` on the tool's standard input. Nothing is written to
/// the disk, so a full one keeps no rule from being loaded.
pub(super) async fn feed(program: &'static str, args: &[&str], input: &str) -> io::Result<Output> {
    bounded(program, args, input, LIMIT, OUTPUT_LIMIT).await
}

/// [`run`] for callers that cannot await, on a thread and a runtime of its own.
pub(super) fn run_blocking(program: &'static str, args: &[&str]) -> io::Result<Output> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(run(program, args))
            })
            .join()
            .unwrap_or_else(|_| Err(io::Error::other(format!("running {program} panicked"))))
    })
}

async fn bounded(
    program: &'static str,
    args: &[&str],
    input: &str,
    time: Duration,
    size: u64,
) -> io::Result<Output> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("LANG", "C")
        .stdin(if input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let work = async {
        let mut child = command.spawn()?;
        let (stdin, stdout, stderr) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let write = async {
            if let Some(mut stdin) = stdin {
                match stdin.write_all(input.as_bytes()).await {
                    // It ended without reading all; its status says why.
                    Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
                    written => written?,
                }
            }
            Ok(())
        };
        // Together: a tool that waits for one of them blocks on the others.
        let ((), stdout, stderr) =
            tokio::try_join!(write, printed(stdout, size), printed(stderr, size))?;
        Ok(Output {
            success: child.wait().await?.success(),
            stdout,
            stderr,
        })
    };
    // An early return drops the child, which kills it.
    tokio::time::timeout(time, work)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        .map_err(|error: io::Error| {
            let what = match error.kind() {
                io::ErrorKind::TimedOut => "did not finish".to_owned(),
                io::ErrorKind::FileTooLarge => "printed too much".to_owned(),
                _ => format!("could not be run: {error}"),
            };
            io::Error::new(error.kind(), format!("{program} {what}"))
        })
}

/// All a tool prints on one stream, or an error once that exceeds `size`.
async fn printed(stream: Option<impl AsyncRead + Unpin>, size: u64) -> io::Result<String> {
    let mut text = Vec::new();
    if let Some(stream) = stream {
        stream.take(size + 1).read_to_end(&mut text).await?;
    }
    if text.len() as u64 > size {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// A failed tool as an error, with the tool's own words for the log.
pub(super) fn failed(program: &str, output: &Output) -> io::Error {
    let said = output.stderr.trim();
    io::Error::other(format!(
        "{program} failed: {}",
        if said.is_empty() {
            output.stdout.trim()
        } else {
            said
        }
    ))
}

/// `utun` followed by digits: the only interface names this controller passes
/// to a tool.
pub(super) fn is_utun(name: &str) -> bool {
    name.strip_prefix("utun")
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// `ppp` followed by digits: an L2TP service's link.
pub(super) fn is_ppp(name: &str) -> bool {
    name.strip_prefix("ppp")
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// A tunnel link the controller may route into and permit: utun or ppp.
pub(super) fn is_link(name: &str) -> bool {
    is_utun(name) || is_ppp(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHELL: &str = "/bin/sh";

    #[tokio::test]
    async fn a_tool_gets_its_input_and_returns_both_streams() {
        let output = feed(
            SHELL,
            &["-c", "cat; echo refused >&2; exit 3"],
            "one\ntwo\n",
        )
        .await
        .unwrap();
        assert!(!output.success);
        assert_eq!(output.stdout, "one\ntwo\n");
        assert_eq!(output.stderr, "refused\n");
        assert!(run(SHELL, &["-c", "cat"]).await.unwrap().stdout.is_empty());
        // More than a pipe holds, to a tool that reads none of it.
        let ignored = "x".repeat(1 << 20);
        assert!(
            feed(SHELL, &["-c", "exit 0"], &ignored)
                .await
                .unwrap()
                .success
        );
    }

    #[tokio::test]
    async fn a_tool_that_prints_or_runs_without_end_is_stopped() {
        let long = Duration::from_secs(30);
        for stream in ["", " >&2"] {
            let script = format!("while :; do echo endless{stream}; done");
            let error = bounded(SHELL, &["-c", &script], "", long, 1000)
                .await
                .err()
                .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
        }
        let brief = Duration::from_millis(100);
        let error = bounded(SHELL, &["-c", "exec sleep 30"], "", brief, 1000)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let exact = bounded(SHELL, &["-c", "printf 12345"], "", long, 5).await;
        assert_eq!(exact.unwrap().stdout, "12345");
    }

    #[tokio::test]
    async fn a_caller_that_cannot_await_runs_a_tool_inside_the_runtime() {
        let output = run_blocking(SHELL, &["-c", "echo done"]).unwrap();
        assert!(output.success);
        assert_eq!(output.stdout, "done\n");
    }

    #[test]
    fn ppp_links_are_accepted_by_exact_name() {
        assert!(is_ppp("ppp0") && is_link("ppp12") && is_link("utun3"));
        for name in ["ppp", "pppx", "ppp0 ", "ppp0;ls", "en0", "utun1"] {
            assert!(!is_ppp(name), "{name}");
        }
        assert!(!is_link("en0") && !is_link("lo0"));
    }

    #[test]
    fn only_utun_names_are_accepted() {
        assert!(is_utun("utun0") && is_utun("utun12"));
        for name in ["utun", "utunx", "en0", "utun1 ", "utun1;ls", "", "lo0"] {
            assert!(!is_utun(name), "{name}");
        }
    }
}

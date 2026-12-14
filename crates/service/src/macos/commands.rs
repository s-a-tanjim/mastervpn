//! The system tools the controller drives, and nothing else.
//!
//! Each tool is named by absolute path, runs with an empty environment, has no
//! terminal, and is killed after [`LIMIT`]. Arguments are built by callers from
//! typed values (addresses, networks, validated interface names), never from
//! request text, and nothing here goes through a shell.
use std::{io, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command};

pub(super) const IFCONFIG: &str = "/sbin/ifconfig";
pub(super) const ROUTE: &str = "/sbin/route";
pub(super) const PFCTL: &str = "/sbin/pfctl";
pub(super) const SCUTIL: &str = "/usr/sbin/scutil";

const LIMIT: Duration = Duration::from_secs(5);

pub(super) struct Output {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

pub(super) async fn run(program: &'static str, args: &[&str]) -> io::Result<Output> {
    run_with_input(program, args, None).await
}

pub(super) async fn run_with_input(
    program: &'static str,
    args: &[&str],
    input: Option<&str>,
) -> io::Result<Output> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("LANG", "C")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let work = async {
        let mut child = command.spawn()?;
        if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
            stdin.write_all(text.as_bytes()).await?;
            // Dropping closes the pipe so the tool sees end of input.
        }
        child.wait_with_output().await
    };
    let output = tokio::time::timeout(LIMIT, work).await.map_err(|_| {
        io::Error::new(io::ErrorKind::TimedOut, format!("{program} did not finish"))
    })??;
    Ok(Output {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_utun_names_are_accepted() {
        assert!(is_utun("utun0") && is_utun("utun12"));
        for name in ["utun", "utunx", "en0", "utun1 ", "utun1;ls", "", "lo0"] {
            assert!(!is_utun(name), "{name}");
        }
    }
}

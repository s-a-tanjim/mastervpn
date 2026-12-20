//! The system tools the controller drives, and nothing else.
//!
//! Each tool is named by absolute path, runs with an empty environment, has no
//! terminal, and is killed after [`LIMIT`]. Arguments are built by callers from
//! typed values (addresses, networks, validated interface names), never from
//! request text, and nothing here goes through a shell.
use std::{io, process::Stdio, time::Duration};
use tokio::process::Command;

pub(super) const IFCONFIG: &str = "/sbin/ifconfig";
pub(super) const ROUTE: &str = "/sbin/route";
pub(super) const PFCTL: &str = "/sbin/pfctl";
pub(super) const NETSTAT: &str = "/usr/sbin/netstat";
pub(super) const DSCACHEUTIL: &str = "/usr/bin/dscacheutil";
pub(super) const KILLALL: &str = "/usr/bin/killall";

const LIMIT: Duration = Duration::from_secs(5);

pub(super) struct Output {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

pub(super) async fn run(program: &'static str, args: &[&str]) -> io::Result<Output> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(LIMIT, command.output())
        .await
        .map_err(|_| {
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

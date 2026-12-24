//! What `windows-restore-networking`, and so an uninstall, makes of the filters.
use std::io;

/// The outcome of removing `kinds` of filters, each with its error. Only what
/// is `left` of ours decides: no failed step matters once every filter is gone.
pub(crate) fn filters(
    kinds: [(&str, io::Result<()>); 2],
    left: io::Result<usize>,
) -> io::Result<()> {
    let failed: Vec<String> = kinds
        .into_iter()
        .filter_map(|(kind, removed)| Some(format!("{kind}: {}", removed.err()?)))
        .collect();
    let problem = match left {
        Ok(0) => {
            for error in failed {
                crate::log_warn!("service", "No filter is left, but removing {error}");
            }
            return Ok(());
        }
        Ok(count) => format!("{count} are left"),
        Err(error) => format!("what is left could not be read: {error}"),
    };
    let steps = failed.into_iter().chain([problem]).collect::<Vec<_>>();
    Err(io::Error::other(steps.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store_windows::{Step, run_all};

    fn step(failed: bool, error: &'static str) -> io::Result<()> {
        if failed {
            Err(io::Error::other(error))
        } else {
            Ok(())
        }
    }

    #[test]
    fn only_filters_that_are_left_or_a_connection_that_is_up_fail_it() {
        for session in [false, true] {
            for lockdown in [false, true] {
                for hang_up in [false, true] {
                    for left in [Some(0), Some(3), None] {
                        let removed = [
                            ("the session's", step(session, "refused")),
                            ("lockdown's", step(lockdown, "refused")),
                        ];
                        let left_now = left.ok_or_else(|| io::Error::other("no engine"));
                        let steps: Vec<Step<'_>> = vec![
                            (
                                "remote access connection",
                                Box::new(move || step(hang_up, "still up")),
                            ),
                            ("traffic filters", Box::new(|| filters(removed, left_now))),
                        ];
                        let error = run_all(steps).err().map(|error| error.to_string());
                        assert_eq!(error.is_some(), hang_up || left != Some(0));
                        let error = error.unwrap_or_default();
                        assert_eq!(error.contains("remote access connection: "), hang_up);
                        assert_eq!(error.contains("traffic filters: "), left != Some(0));
                        assert_eq!(
                            error.contains("lockdown's: refused"),
                            lockdown && left != Some(0)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_withdrawal_that_failed_is_only_logged() {
        const WINDOWS: &str = include_str!("windows/mod.rs");
        let source = WINDOWS.replace("\r\n", "\n");
        let (_, restore) = source.split_once("\npub fn restore_networking()").unwrap();
        let (restore, _) = restore.split_once("\n}\n").unwrap();
        let (_, withdrawal) = restore
            .split_once("if let Err(error) = or_no_engine(wfp::revoke_left()) {")
            .unwrap();
        let (withdrawal, rest) = withdrawal.split_once("\n    }\n").unwrap();
        assert!(withdrawal.trim_start().starts_with("log_warn!("));
        // Hung up after its permits, whether or not they went.
        assert!(rest.starts_with("    let hung_up = remote::hang_up();\n"));
        assert!(rest.contains("remove_filters"));
    }
}

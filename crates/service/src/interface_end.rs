//! How a session's own interface ends on Windows: out of the guard, then gone.
//! Windows gives a LUID out again, and the guard's permits name one.
use std::io;

/// An engine, as [`end`] handles it.
pub(crate) trait Engine {
    /// Withdraws every permit on the session's interface and reads back that
    /// they are gone. After an error the next call tries again.
    fn withdraw_permits(&mut self) -> io::Result<()>;
    /// Closes or hangs up the interface, after everything that uses it.
    async fn remove_interface(&mut self) -> io::Result<()>;
}

/// Ends the interface, if there is one. It goes even when its permits could
/// not be withdrawn, but that is an error.
pub(crate) async fn end(engine: &mut impl Engine) -> io::Result<()> {
    let withdrawn = engine.withdraw_permits();
    if let Err(error) = &withdrawn {
        crate::log_error!(
            "guard",
            "The tunnel's permits could not be withdrawn: {error}"
        );
    }
    let removed = engine.remove_interface().await;
    withdrawn.and(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guard and an adapter that record what is done to them.
    #[derive(Default)]
    struct Computer {
        failing: Vec<&'static str>,
        steps: Vec<&'static str>,
    }

    impl Computer {
        fn step(&mut self, name: &'static str) -> io::Result<()> {
            self.steps.push(name);
            if self.failing.contains(&name) {
                return Err(io::Error::other(name));
            }
            Ok(())
        }
    }

    impl Engine for Computer {
        fn withdraw_permits(&mut self) -> io::Result<()> {
            self.step("withdraw")
        }
        async fn remove_interface(&mut self) -> io::Result<()> {
            self.step("remove")
        }
    }

    #[tokio::test]
    async fn an_interface_goes_after_its_permits_whatever_fails() {
        for (failing, reported) in [
            (vec![], None),
            (vec!["withdraw"], Some("withdraw")),
            (vec!["remove"], Some("remove")),
            (vec!["withdraw", "remove"], Some("withdraw")),
        ] {
            let mut computer = Computer {
                failing,
                ..Computer::default()
            };
            let ended = end(&mut computer).await;
            assert_eq!(
                ended.err().map(|error| error.to_string()).as_deref(),
                reported
            );
            assert_eq!(computer.steps, ["withdraw", "remove"]);
        }
    }

    /// The text of the function that starts with `signature`.
    fn function<'a>(source: &'a str, signature: &str) -> &'a str {
        let (_, rest) = source
            .split_once(signature)
            .unwrap_or_else(|| panic!("{signature} is missing"));
        rest.split_once("\n    }\n").unwrap().0
    }

    #[test]
    fn every_windows_engine_removes_its_interface_only_there() {
        const TUNNEL: &str = include_str!("windows/tunnel.rs");
        const OPENVPN: &str = include_str!("windows/openvpn.rs");
        const REMOTE: &str = include_str!("windows/remote.rs");
        const END: &str = "interface_end::end(self)";
        for (source, removals, callers) in [
            (
                TUNNEL,
                &["self.adapter = None"][..],
                &["async fn start(", "async fn reconcile("][..],
            ),
            (OPENVPN, &["self.tunnel = None"], &["async fn reconcile("]),
            (
                REMOTE,
                &["self.link = None", "connection.close()", "ras::hang_up("],
                &["async fn start(", "async fn reconcile("],
            ),
        ] {
            let source = source.replace("\r\n", "\n");
            let withdrawal = function(&source, "fn withdraw_permits(");
            assert!(withdrawal.contains("revoke_tunnel"));
            // What follows it handles the connections of a stopped service.
            let (engine, _) = source
                .split_once("\npub fn dialled(")
                .unwrap_or((&source, ""));
            let removal = function(engine, "async fn remove_interface(");
            for text in removals {
                assert!(removal.contains(text), "{text}");
                assert_eq!(engine.matches(text).count(), 1, "{text}");
            }
            for caller in callers {
                assert!(function(engine, caller).contains(END), "{caller}");
            }
            assert_eq!(engine.matches(END).count(), callers.len());
        }
    }

    #[test]
    fn a_restarted_windows_service_withdraws_every_left_permit() {
        const SERVICE: &str = include_str!("windows/service.rs");
        const WFP: &str = include_str!("windows/wfp.rs");
        let service = SERVICE.replace("\r\n", "\n");
        let (_, recovery) = service.split_once("\nfn recover(").unwrap();
        let (recovery, _) = recovery.split_once("\n}\n").unwrap();
        // A statement of its own, whether or not a connection is still up.
        // Its error ends the start.
        let (_, statement) = recovery.split_once("\n    wfp::revoke_left()").unwrap();
        let (statement, _) = statement.split_once(";\n").unwrap();
        assert!(statement.ends_with('?'));
        let wfp = WFP.replace("\r\n", "\n");
        let (_, revocation) = wfp.split_once("\npub fn revoke_left()").unwrap();
        let (revocation, _) = revocation.split_once("\n}\n").unwrap();
        for mark in ["OTHER_VPN_MARK", "TUNNEL_MARK"] {
            assert!(revocation.contains(mark), "{mark}");
        }
        assert!(!revocation.contains("if "));
    }
}

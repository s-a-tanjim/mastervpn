//! Takes every permit on an interface out of a guard on Windows that nobody
//! watches any more: a cleanup failed or the controller stops. Windows gives a
//! LUID out again, so none may stay for whoever comes next. What the guard
//! blocks stays. macOS does the same in one load of its rules.
use std::io;

/// A guard, as [`withdraw`] handles it.
pub(crate) trait Permits {
    /// What one change of the guard takes out.
    type Part;
    /// Everything there is to take out. Empty once all of it is gone.
    fn parts(&self) -> Vec<Self::Part>;
    /// Takes `part` out and reads back that it is gone. After an error it is
    /// still among [`parts`](Self::parts).
    async fn take_out(&mut self, part: Self::Part) -> io::Result<()>;
}

/// Tries every part, also after one failed, and names each error.
pub(crate) async fn withdraw(guard: &mut impl Permits) -> io::Result<()> {
    let mut failed = Vec::new();
    for part in guard.parts() {
        if let Err(error) = guard.take_out(part).await {
            failed.push(error.to_string());
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        failed.dedup();
        Err(io::Error::other(failed.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guard that records what is taken out and refuses some of it.
    struct Fake {
        permits: Vec<&'static str>,
        refused: Vec<&'static str>,
        tried: Vec<&'static str>,
    }

    impl Permits for Fake {
        type Part = &'static str;
        fn parts(&self) -> Vec<&'static str> {
            self.permits.clone()
        }
        async fn take_out(&mut self, part: &'static str) -> io::Result<()> {
            self.tried.push(part);
            if self.refused.contains(&part) {
                return Err(io::Error::other(part));
            }
            self.permits.retain(|left| *left != part);
            Ok(())
        }
    }

    const ALL: [&str; 4] = ["tunnel", "lookups", "first VPN", "second VPN"];

    #[tokio::test]
    async fn every_permit_is_tried_whichever_fails_and_only_those_again() {
        // Each set of failures, by the bits of `failing`.
        for failing in 0..1 << ALL.len() {
            let refused: Vec<_> = (0..ALL.len())
                .filter(|position| failing & 1 << position != 0)
                .map(|position| ALL[position])
                .collect();
            let mut guard = Fake {
                permits: ALL.to_vec(),
                refused: refused.clone(),
                tried: Vec::new(),
            };
            let withdrawn = withdraw(&mut guard).await;
            assert_eq!(guard.tried, ALL);
            assert_eq!(guard.permits, refused);
            assert_eq!(
                withdrawn.err().map(|error| error.to_string()),
                (!refused.is_empty()).then(|| refused.join("; "))
            );
            guard.tried.clear();
            guard.refused.clear();
            withdraw(&mut guard).await.unwrap();
            assert_eq!(guard.tried, refused);
            assert!(guard.permits.is_empty());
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
    fn every_engine_that_needs_it_withdraws_and_repeats_no_cleanup() {
        for (source, withdrawal) in [
            (include_str!("windows/tunnel.rs"), "wfp::withdraw_permits("),
            (include_str!("windows/openvpn.rs"), "wfp::withdraw_permits("),
            (include_str!("windows/remote.rs"), "wfp::withdraw_permits("),
            (include_str!("macos/tunnel.rs"), "guard::withdraw_permits("),
            (include_str!("macos/openvpn.rs"), "guard::withdraw_permits("),
            (include_str!("macos/remote.rs"), "guard::withdraw_permits("),
        ] {
            let source = source.replace("\r\n", "\n");
            assert!(function(&source, "async fn withdraw_every_permit(").contains(withdrawal));
            let restores = function(&source, "fn cleanup_restores_guard(");
            assert!(restores.trim_end().ends_with("false"));
        }
    }
}

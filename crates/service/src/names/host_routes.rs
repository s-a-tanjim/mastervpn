//! Host routes around the tunnel beside other programs' routes, on Windows
//! and macOS: what may be created, and what a listing says. A route the
//! session did not create is never changed, recorded or deleted.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
use std::io;

/// What to do for a route to one address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Create,
    /// The route there now is ours and leads elsewhere.
    Replace,
    /// It leads where it should. Without a record of it, it stays another
    /// program's.
    Present,
}

/// `existing` are the host routes to the address now. One of another program
/// that leads elsewhere is an error: the address is not reached as wanted, and
/// the route is not ours to change.
pub(crate) fn plan<R: PartialEq>(
    wanted: &R,
    existing: &[R],
    ours: impl Fn(&R) -> bool,
) -> io::Result<Step> {
    if existing.iter().any(|route| route != wanted && !ours(route)) {
        return Err(io::Error::other(
            "another program routes this address elsewhere",
        ));
    }
    Ok(if existing.contains(wanted) {
        Step::Present
    } else if existing.is_empty() {
        Step::Create
    } else {
        Step::Replace
    })
}

/// The host route in `route -n get` output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Listed {
    /// None for exactly this host: a wider route carries it, or a neighbour
    /// entry the kernel made of one and gives up by itself.
    None,
    /// Another program's, or ours.
    Set,
    /// A router's redirect, which the kernel took and nobody configured.
    Redirect,
}

pub(crate) fn listed(text: &str) -> Listed {
    let flags = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("flags:"))
        .unwrap_or_default();
    let has = |flag: &str| {
        flags
            .trim()
            .trim_matches(['<', '>'])
            .split(',')
            .any(|known| known == flag)
    };
    if !has("HOST") || has("WASCLONED") {
        Listed::None
    } else if has("DYNAMIC") {
        Listed::Redirect
    } else {
        Listed::Set
    }
}

/// Whether `route -n delete` failed only because the route was already gone.
pub(crate) fn already_gone(output: &str) -> bool {
    output.contains("not in table")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn another_programs_route_is_shared_or_refused_and_never_changed() {
        let nobody = |_: &(u8, u8)| false;
        let wanted = (1, 1);
        assert_eq!(plan(&wanted, &[], nobody).unwrap(), Step::Create);
        assert_eq!(plan(&wanted, &[wanted], nobody).unwrap(), Step::Present);
        assert!(plan(&wanted, &[(1, 2)], nobody).is_err());
        // One that fits does not excuse another that leads elsewhere.
        assert!(plan(&wanted, &[wanted, (2, 1)], nobody).is_err());
        // Our own of an earlier network is moved.
        let ours = |route: &(u8, u8)| *route == (1, 2);
        assert_eq!(plan(&wanted, &[(1, 2)], ours).unwrap(), Step::Replace);
        assert_eq!(
            plan(&wanted, &[(1, 2), wanted], ours).unwrap(),
            Step::Present
        );
        assert!(plan(&wanted, &[(1, 2), (3, 3)], ours).is_err());
    }

    #[test]
    fn only_a_configured_route_to_the_host_itself_counts() {
        let get = |flags: &str| {
            listed(&format!(
                "   route to: 203.0.113.7\ndestination: 203.0.113.7\n    \
                 gateway: 192.0.2.1\n  interface: en0\n      flags: <{flags}>\n"
            ))
        };
        assert_eq!(get("UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL"), Listed::None);
        assert_eq!(
            get("UP,HOST,DONE,LLINFO,WASCLONED,IFSCOPE,IFREF"),
            Listed::None
        );
        assert_eq!(get("UP,GATEWAY,HOST,DONE,STATIC"), Listed::Set);
        assert_eq!(get("UP,GATEWAY,HOST,DONE,DYNAMIC"), Listed::Redirect);
        assert_eq!(listed(""), Listed::None);
    }

    #[test]
    fn only_a_missing_route_counts_as_deleted() {
        assert!(already_gone(
            "route: writing to routing socket: not in table\n\
             delete host 203.0.113.7: not in table\n"
        ));
        assert!(!already_gone(
            "route: writing to routing socket: Operation not permitted\n"
        ));
    }
}

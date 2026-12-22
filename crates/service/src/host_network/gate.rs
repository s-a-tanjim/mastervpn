//! Who may edit this computer's connections: an administrator, confirmed by
//! polkit, at an active local session.
use super::{bus::Bus, manager::Pending};
use crate::linux::polkit::{self, Caller};
use std::time::Duration;
use zbus::zvariant::OwnedObjectPath;

const LOGIN: &str = "org.freedesktop.login1";
const LOGIN_PATH: &str = "/org/freedesktop/login1";
const LOGIN_MANAGER: &str = "org.freedesktop.login1.Manager";
const DEADLINE: Duration = Duration::from_secs(1);

/// polkit's yes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Permit {
    /// The password entry it rests on, when it rests on one.
    pub(super) temporary: Option<String>,
}

pub(super) trait Gate: Send + Sync {
    /// Never prompts; every failure to ask is a refusal.
    fn permit(&self, caller: Caller) -> Pending<'_, Option<Permit>>;
    fn alive(&self, caller: Caller) -> bool;
}

pub(super) struct Administrators;

impl Gate for Administrators {
    fn permit(&self, caller: Caller) -> Pending<'_, Option<Permit>> {
        Box::pin(async move {
            // Root edits connections without us, from any session.
            if caller.uid == 0 {
                return Some(Permit::default());
            }
            let at_this_computer = tokio::time::timeout(DEADLINE, at_this_computer(caller))
                .await
                .ok()??;
            if !at_this_computer {
                return None;
            }
            let mut details = polkit::check(polkit::HOST_ACTION, caller).await?;
            Some(Permit {
                temporary: details.remove("polkit.temporary_authorization_id"),
            })
        })
    }

    fn alive(&self, caller: Caller) -> bool {
        caller.alive()
    }
}

/// Whether the caller's session is active and local. A program that the
/// user's service manager started has none, and belongs to the user's
/// graphical session, as for polkit.
async fn at_this_computer(caller: Caller) -> Option<bool> {
    let bus = Bus::connect(LOGIN, false).await.ok()?;
    let session: OwnedObjectPath = match bus
        .call(LOGIN_PATH, LOGIN_MANAGER, "GetSessionByPID", &(caller.pid,))
        .await
    {
        Ok(session) => session,
        Err(_) => {
            let user: OwnedObjectPath = bus
                .call(LOGIN_PATH, LOGIN_MANAGER, "GetUser", &(caller.uid,))
                .await
                .ok()?;
            let mut user = bus
                .properties(&user, "org.freedesktop.login1.User")
                .await
                .ok()?;
            let (_, session): (String, OwnedObjectPath) =
                user.remove("Display")?.try_into().ok()?;
            session
        }
    };
    let session = bus
        .properties(&session, "org.freedesktop.login1.Session")
        .await
        .ok()?;
    let flag = |name: &str| -> Option<bool> { session.get(name)?.try_into().ok() };
    let text = |name: &str| -> Option<&str> { session.get(name)?.try_into().ok() };
    let user: &zbus::zvariant::Structure = session.get("User")?.try_into().ok()?;
    let owner: u32 = user.fields().first()?.try_into().ok()?;
    Some(is_local(
        flag("Active")?,
        flag("Remote")?,
        text("Class")?,
        owner == caller.uid,
    ))
}

fn is_local(active: bool, remote: bool, class: &str, own: bool) -> bool {
    active && !remote && class == "user" && own
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_callers_own_active_local_session_counts() {
        assert!(is_local(true, false, "user", true));
        assert!(!is_local(false, false, "user", true));
        assert!(!is_local(true, true, "user", true));
        assert!(!is_local(true, false, "greeter", true));
        assert!(!is_local(true, false, "user", false));
    }

    /// `Display` and `User` are structures inside a variant.
    #[test]
    fn reads_the_session_out_of_a_users_properties() {
        let path = OwnedObjectPath::try_from("/org/freedesktop/login1/session/_31").unwrap();
        let value: zbus::zvariant::OwnedValue =
            zbus::zvariant::Value::from(("1".to_owned(), path.clone()))
                .try_to_owned()
                .unwrap();
        let read: (String, OwnedObjectPath) = value.try_into().unwrap();
        assert_eq!(read, ("1".to_owned(), path));
    }
}

//! System notifications for a user whose window is closed to the tray: a
//! session ended while lockdown blocks traffic, or what auto-connect did or
//! could not do.
//! Fixed texts: they can stay in a notification centre or a log, so they
//! name no profile, server or address.
use mastervpn_core::model::{AutoConnectNotice, RuntimeStatus};

/// Title and body.
pub(super) type Text = (&'static str, &'static str);

pub(super) const SESSION_ENDED: Text = ("Traffic blocked", "No VPN connection.");

pub(super) fn auto_connect(notice: AutoConnectNotice) -> Text {
    match notice {
        AutoConnectNotice::FailedBlocking => (
            "Traffic blocked",
            "The VPN connection failed. Open MasterVPN.",
        ),
        AutoConnectNotice::Failed => ("VPN connection failed", "Open MasterVPN to connect."),
        AutoConnectNotice::Stuck => (
            "VPN not connected",
            "Auto-connect could not start. Open MasterVPN.",
        ),
        AutoConnectNotice::Trusted => ("VPN off", "Trusted network."),
    }
}

#[derive(Default)]
pub(super) struct BlockingNotice {
    /// Whether the controller's last report had a session.
    had_session: bool,
}

impl BlockingNotice {
    /// True once, at the first report without the session that the previous
    /// report had, if lockdown then blocks traffic.
    pub(super) fn observe(&mut self, status: &RuntimeStatus) -> bool {
        let Some(connection) = status
            .connection
            .as_ref()
            .filter(|_| status.controller_reachable)
        else {
            // Unknown: wait for the controller's next report.
            return false;
        };
        let has_session = connection.session.is_some();
        let ended = std::mem::replace(&mut self.had_session, has_session) && !has_session;
        ended
            && status.lockdown.as_ref().is_some_and(|lockdown| {
                lockdown.enabled && lockdown.enforced && lockdown.paused_seconds.is_none()
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::{
        connection::model::{ConnectionSnapshot, SessionIdentity},
        model::LockdownStatus,
    };

    fn status(session: bool, lockdown: Option<LockdownStatus>) -> RuntimeStatus {
        RuntimeStatus {
            platform: "test".into(),
            version: "test".into(),
            controller_available: true,
            controller_reachable: true,
            supported_protocols: vec![],
            unavailable_protocols: vec![],
            supported_features: vec![],
            checks: vec![],
            message: String::new(),
            connection: Some(ConnectionSnapshot {
                session: session.then(|| SessionIdentity {
                    id: "s".into(),
                    profile_id: "p".into(),
                    profile_revision: 1,
                }),
                ..ConnectionSnapshot::default()
            }),
            lockdown,
            app_rules: None,
        }
    }

    const BLOCKING: LockdownStatus = LockdownStatus {
        enabled: true,
        allow_lan: true,
        paused_seconds: None,
        enforced: true,
        setting_lost: false,
    };

    #[test]
    fn notifies_once_when_a_session_ends_into_blocking() {
        let mut notice = BlockingNotice::default();
        assert!(!notice.observe(&status(false, Some(BLOCKING))));
        assert!(!notice.observe(&status(true, Some(BLOCKING))));
        // An unreachable controller in between changes nothing.
        let mut unknown = status(false, Some(BLOCKING));
        unknown.controller_reachable = false;
        assert!(!notice.observe(&unknown));
        assert!(notice.observe(&status(false, Some(BLOCKING))));
        assert!(!notice.observe(&status(false, Some(BLOCKING))));
    }

    #[test]
    fn stays_quiet_unless_lockdown_blocks() {
        for lockdown in [
            None,
            Some(LockdownStatus {
                enabled: false,
                ..BLOCKING
            }),
            Some(LockdownStatus {
                paused_seconds: Some(60),
                ..BLOCKING
            }),
            Some(LockdownStatus {
                enforced: false,
                ..BLOCKING
            }),
        ] {
            let mut notice = BlockingNotice::default();
            notice.observe(&status(true, lockdown.clone()));
            assert!(!notice.observe(&status(false, lockdown)));
        }
    }
}

//! Reads the controller's status while the app runs, for the tray and for
//! automatic connections. It runs here because web views slow down or stop
//! the timers of a window hidden to the tray.
use crate::tray;
use mastervpn_core::{connection::model::ConnectionPhase, model::RuntimeStatus};
use mastervpn_ipc::{ControllerStatus, client::ClientError};
use std::time::{Duration, Instant};
use tauri::Emitter;

const INTERVAL: Duration = Duration::from_secs(2);
/// Without a change the window is still woken this often, so a retry that is
/// due, or a decision that waited for an open dialog, is taken.
const HEARTBEAT: Duration = Duration::from_secs(30);
/// Carries nothing: the window reads the status itself.
const EVENT: &str = "desktop-auto-connect";

pub(super) fn start(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut wake = Wake::default();
        loop {
            let result = mastervpn_ipc::client::status().await;
            let observed = Instant::now();
            let due = wake.observe(Seen::new(&result), observed);
            let status: RuntimeStatus = crate::controller_status(result);
            if tray::update(&app, status, observed).await.is_err() {
                break;
            }
            if due {
                let _ = app.emit_to(tauri::EventTarget::webview_window("main"), EVENT, ());
            }
            tokio::time::sleep(INTERVAL).await;
        }
    });
}

/// The parts of a status that can call for an automatic connection's action.
#[derive(PartialEq, Eq)]
struct Seen {
    session: Option<String>,
    phase: Option<ConnectionPhase>,
    lockdown: bool,
    network_changes: Option<u32>,
}

impl Seen {
    fn new(result: &Result<ControllerStatus, ClientError>) -> Self {
        let status = result.as_ref().ok();
        let session = status.and_then(|status| status.connection.session.as_ref());
        Self {
            session: session.map(|session| session.id.clone()),
            phase: status.map(|status| status.connection.phase),
            lockdown: status
                .and_then(|status| status.lockdown.as_ref())
                .is_some_and(|lockdown| lockdown.enabled),
            network_changes: status.map(|status| status.network_changes),
        }
    }
}

#[derive(Default)]
struct Wake {
    last: Option<(Seen, Instant)>,
}

impl Wake {
    fn observe(&mut self, seen: Seen, now: Instant) -> bool {
        let due = match &self.last {
            Some((last, at)) if *last == seen => now - *at >= HEARTBEAT,
            _ => true,
        };
        if due {
            self.last = Some((seen, now));
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(phase: Option<ConnectionPhase>, network_changes: u32) -> Seen {
        Seen {
            session: None,
            phase,
            lockdown: false,
            network_changes: phase.map(|_| network_changes),
        }
    }

    #[test]
    fn wakes_on_every_change_and_by_heartbeat() {
        let mut wake = Wake::default();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let idle = Some(ConnectionPhase::Disconnected);
        let connected = Some(ConnectionPhase::Connected);
        assert!(wake.observe(seen(None, 0), at(0)));
        assert!(!wake.observe(seen(None, 0), at(2)));
        // The controller became reachable, then the network changed.
        assert!(wake.observe(seen(idle, 4), at(4)));
        assert!(wake.observe(seen(idle, 5), at(6)));
        assert!(!wake.observe(seen(idle, 5), at(35)));
        assert!(wake.observe(seen(idle, 5), at(36)));
        assert!(!wake.observe(seen(idle, 5), at(38)));
        assert!(wake.observe(seen(connected, 5), at(40)));
        assert!(!wake.observe(seen(connected, 5), at(42)));
        assert!(wake.observe(seen(connected, 6), at(44)));
    }
}

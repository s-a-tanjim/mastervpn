//! Reads the controller's status while the app runs, for the tray, and tells
//! the window when it or the network changed. It runs here because web views slow down or stop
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
/// The controller's status or this computer's network changed. Carries
/// nothing: whoever listens in the window reads what it needs itself.
const EVENT: &str = "desktop-changed";

pub(super) fn start(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut wake = Wake::default();
        loop {
            let result = mastervpn_ipc::client::status().await;
            let observed = Instant::now();
            #[cfg(mobile)]
            let goes_on = keeps_reading(&result, has_window(&app));
            // A hidden phone window is told once it is shown again.
            let due = can_tell_window() && wake.observe(Seen::new(&result), observed);
            let status: RuntimeStatus = crate::controller_status(result);
            if tray::update(&app, status, observed).await.is_err() {
                break;
            }
            if due {
                let _ = app.emit_to(tauri::EventTarget::webview_window("main"), EVENT, ());
            }
            #[cfg(mobile)]
            if !goes_on {
                WAKE.notified().await;
                continue;
            }
            tokio::time::sleep(INTERVAL).await;
        }
    });
}

#[cfg(target_os = "android")]
fn can_tell_window() -> bool {
    mastervpn_mobile::android::is_visible()
}
#[cfg(not(target_os = "android"))]
fn can_tell_window() -> bool {
    true
}

/// Ends the pause of a phone without a window or a session.
#[cfg(mobile)]
static WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// A window opened, or a Connect was answered. Not lost while a status is read.
#[cfg(mobile)]
pub(super) fn wake() {
    WAKE.notify_one();
}

#[cfg(mobile)]
fn has_window(app: &tauri::AppHandle) -> bool {
    use tauri::Manager;
    app.get_webview_window("main").is_some()
}

/// Whether a phone reads the status again without being woken: a window shows
/// it, a session moves by itself, and an answer that failed may hide one. A
/// phone without a controller has none.
#[cfg(any(mobile, test))]
fn keeps_reading(result: &Result<ControllerStatus, ClientError>, has_window: bool) -> bool {
    has_window
        || match result {
            Ok(status) => status.connection.session.is_some(),
            Err(error) => !matches!(error, ClientError::UnsupportedPlatform),
        }
}

/// The parts of a status the window acts on by itself: automatic connections
/// and reading this computer's network again.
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
    fn a_phone_reads_on_with_a_window_or_a_session() {
        use mastervpn_core::connection::model::SessionIdentity;
        let answer = |session: bool| {
            let mut status = ControllerStatus {
                network_changes: 0,
                version: "test".into(),
                tunnel_available: true,
                supported_protocols: Vec::new(),
                unavailable_protocols: Vec::new(),
                supported_features: Vec::new(),
                checks: Vec::new(),
                connection: Default::default(),
                lockdown: None,
                app_rules: None,
            };
            status.connection.session = session.then(|| SessionIdentity {
                id: "session".into(),
                profile_id: "profile".into(),
                profile_revision: 1,
            });
            Ok(status)
        };
        assert!(keeps_reading(&answer(false), true));
        assert!(!keeps_reading(&answer(false), false));
        assert!(keeps_reading(&answer(true), false));
        assert!(keeps_reading(&Err(ClientError::Timeout), false));
        assert!(!keeps_reading(
            &Err(ClientError::UnsupportedPlatform),
            false
        ));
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

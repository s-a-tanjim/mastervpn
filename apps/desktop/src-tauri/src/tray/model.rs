use mastervpn_core::{
    connection::model::{ConnectionPhase as Phase, ProtectionState as Protection},
    model::{MAX_LOCKDOWN_PAUSE_SECONDS, ProfileRecord, Protocol, RuntimeStatus, TrayAction},
};
use std::time::{Duration, Instant};

pub(super) const FRESH: Duration = Duration::from_secs(5);
const PENDING_LIFETIME: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Entry {
    pub id: String,
    pub label: String,
    pub action: Option<TrayAction>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Layout {
    pub connection: &'static str,
    /// Absent without a controller report: the connection line says so alone.
    pub protection: Option<&'static str>,
    pub entries: Vec<Entry>,
}

#[derive(Default)]
pub(super) struct Model {
    pub layout: Option<Layout>,
    pub updated: Option<Instant>,
    recent: Vec<String>,
    last_session: Option<String>,
    pending: Option<(TrayAction, Instant)>,
}

impl Model {
    pub fn layout(
        &mut self,
        status: Option<&RuntimeStatus>,
        profiles: Option<&[ProfileRecord]>,
    ) -> Layout {
        let snapshot = status
            .filter(|s| s.controller_reachable)
            .and_then(|s| s.connection.as_ref());
        if let Some(session) = snapshot.and_then(|s| s.session.as_ref())
            && self.last_session.as_deref() != Some(&session.id)
        {
            self.last_session = Some(session.id.clone());
            self.recent.retain(|id| id != &session.profile_id);
            self.recent.insert(0, session.profile_id.clone());
            self.recent.truncate(3);
        }
        if let Some(profiles) = profiles {
            self.recent
                .retain(|id| profiles.iter().any(|p| &p.id == id));
        }
        let connection = match snapshot.map(|s| s.phase) {
            None => "Controller unavailable",
            Some(Phase::Disconnected) => "Last reported: Disconnected",
            Some(Phase::Preparing) => "Last reported: Preparing",
            Some(Phase::Authenticating) => "Last reported: Establishing connection",
            Some(Phase::AwaitingAuthentication) => "Last reported: Authentication required",
            Some(Phase::Connected) => "Last reported: Connected",
            Some(Phase::Reconnecting) => "Last reported: Reconnecting",
            Some(Phase::Disconnecting) => "Last reported: Disconnecting",
            Some(Phase::Failed) => "Last reported: Connection failed",
        };
        let idle = snapshot.is_some_and(|s| {
            s.session.is_none()
                && s.phase == Phase::Disconnected
                && s.protection == Protection::Off
                && !s.cleanup_required
        });
        // Lockdown's standing guard, when no session holds networking.
        let lockdown = status
            .and_then(|s| s.lockdown.as_ref())
            .filter(|lockdown| lockdown.enabled && snapshot.is_some_and(|s| s.session.is_none()));
        // The same words as the window's protection tag.
        let protection = snapshot.map(|s| match (s.protection, lockdown) {
            (Protection::Off, Some(lockdown)) if lockdown.paused_seconds.is_some() => {
                "Blocking paused"
            }
            (Protection::Off, Some(lockdown)) if lockdown.enforced => "Blocking traffic",
            (Protection::Off, Some(_)) => "Protection needs attention",
            (Protection::Off, None) => "Protection off",
            (Protection::Enforcing, _) => "Protection on",
            (Protection::Blocking, _) => "Blocking traffic",
            (Protection::Degraded, _) => "Protection needs attention",
        });
        let available = status.is_some_and(|s| s.controller_available && s.controller_reachable);
        let mut entries = Vec::new();
        // After the profiles: connecting stays the first choice.
        let mut pause_entry = None;
        if let Some(lockdown) = lockdown {
            let (id, label, seconds) = if lockdown.paused_seconds.is_some() {
                ("mastervpn-lockdown-block", "Block traffic again", 0)
            } else {
                (
                    "mastervpn-lockdown-pause",
                    "Allow traffic for 5 minutes",
                    MAX_LOCKDOWN_PAUSE_SECONDS,
                )
            };
            pause_entry = Some(Entry {
                id: id.into(),
                label: label.into(),
                action: available.then_some(TrayAction::PauseLockdown { seconds }),
            });
        }
        if let Some(s) = snapshot
            && let Some(session) = &s.session
        {
            if s.phase == Phase::AwaitingAuthentication {
                entries.push(Entry {
                    id: format!("mastervpn-auth-{}", session.id),
                    label: "Answer authentication…".into(),
                    action: (available
                        && s.protection == Protection::Blocking
                        && !s.cleanup_required
                        && status
                            .unwrap()
                            .supported_protocols
                            .contains(&Protocol::OpenVPN))
                    .then(|| TrayAction::Authentication {
                        session_id: session.id.clone(),
                    }),
                });
            }
            let label = match s.phase {
                Phase::Connected => "Disconnect",
                Phase::Preparing
                | Phase::Authenticating
                | Phase::AwaitingAuthentication
                | Phase::Reconnecting => "Cancel connection",
                Phase::Disconnecting => "Disconnecting…",
                Phase::Failed if s.protection == Protection::Off && !s.cleanup_required => {
                    "Clear failed attempt"
                }
                _ => "Restore networking",
            };
            entries.push(Entry {
                id: format!("mastervpn-disconnect-{}", session.id),
                label: label.into(),
                action: (available && s.phase != Phase::Disconnecting).then(|| {
                    TrayAction::Disconnect {
                        session_id: session.id.clone(),
                    }
                }),
            });
        }
        let mut ordered: Vec<_> = profiles.unwrap_or_default().iter().collect();
        ordered.sort_by(|a, b| {
            let rank =
                |p: &ProfileRecord| self.recent.iter().position(|id| id == &p.id).unwrap_or(3);
            rank(a)
                .cmp(&rank(b))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.id.cmp(&b.id))
        });
        for profile in ordered.into_iter().take(8) {
            let recent = self.recent.contains(&profile.id);
            entries.push(Entry {
                // Revision and identity are part of the menu ID. A late click
                // on a removed row cannot target whichever profile replaced it.
                id: format!("mastervpn-profile-{}-{}", profile.id, profile.revision),
                label: format!(
                    "{}{}…",
                    if recent {
                        "Connect recent: "
                    } else {
                        "Connect: "
                    },
                    menu_name(&profile.name)
                ),
                action: (available
                    && idle
                    && status
                        .unwrap()
                        .supported_protocols
                        .contains(&profile.summary.protocol))
                .then(|| TrayAction::Connect {
                    profile_id: profile.id.clone(),
                    profile_revision: profile.revision,
                }),
            });
        }
        entries.extend(pause_entry);
        Layout {
            connection,
            protection,
            entries,
        }
    }

    pub fn select(&mut self, id: &str, now: Instant) -> bool {
        if self
            .pending
            .as_ref()
            .is_some_and(|(_, at)| now.saturating_duration_since(*at) < PENDING_LIFETIME)
            || self
                .updated
                .is_none_or(|at| now.saturating_duration_since(at) > FRESH)
        {
            return false;
        }
        let action = self
            .layout
            .as_ref()
            .and_then(|layout| layout.entries.iter().find(|entry| entry.id == id))
            .and_then(|entry| entry.action.clone());
        if let Some(action) = action {
            self.pending = Some((action, now));
            true
        } else {
            false
        }
    }

    pub fn take(&mut self, now: Instant) -> Option<TrayAction> {
        self.pending
            .take()
            .filter(|(_, at)| now.saturating_duration_since(*at) < PENDING_LIFETIME)
            .map(|(action, _)| action)
    }
}

fn menu_name(name: &str) -> String {
    name.chars().filter(|c| !c.is_control() && !matches!(*c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .take(60).collect::<String>().replace('&', "&&")
}

#[cfg(test)]
mod tests;

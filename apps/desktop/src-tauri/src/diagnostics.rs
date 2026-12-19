//! Reports are built from an allowlist, never by scrubbing a serialized profile or log.
use mastervpn_core::{
    connection::{
        MAX_TRANSITIONS,
        model::{
            ConnectionHistory, ConnectionPhase, ConnectionSnapshot, ConnectionTransition,
            FailureCode, ProtectionState,
        },
    },
    model::{CheckState, ReadinessCheck},
    readiness::host_checks,
};
use mastervpn_ipc::{ControllerStatus, PROTOCOL_VERSION, client::ClientError};
use serde::Serialize;

const MAX_REPORT_BYTES: usize = 32 * 1024;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    schema_version: u32,
    platform: &'static str,
    app_version: &'static str,
    controller_version: Option<String>,
    ipc_version: u16,
    lab_controls_enabled: bool,
    controller_access: ControllerAccess,
    controller_networking_available: bool,
    checks: Vec<Capability>,
    connection: Option<PolicyState>,
    history: ConnectionHistory,
    limits: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum ControllerAccess {
    Reachable,
    NotRunning,
    Denied,
    IncompatibleVersion,
    UnsupportedPlatform,
    Unavailable,
}

#[derive(Serialize)]
struct Capability {
    id: &'static str,
    state: CheckState,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyState {
    phase: ConnectionPhase,
    protection: ProtectionState,
    cleanup_required: bool,
    retry_count: u32,
    failure: Option<FailureCode>,
}

fn capabilities(checks: &[ReadinessCheck]) -> Vec<Capability> {
    // Labels, details, and unrecognized identifiers may contain arbitrary host data.
    [
        "controller-startup",
        "wireguard-tools",
        "iproute2",
        "nftables",
        "wireguard-kernel",
        "resolved",
        "tunnel",
        "platform",
    ]
    .into_iter()
    .filter_map(|id| {
        checks
            .iter()
            .find(|check| check.id == id)
            .map(|check| Capability {
                id,
                state: check.state.clone(),
            })
    })
    .collect()
}

fn version(value: &str) -> Option<String> {
    if value.len() > 32 {
        return None;
    }
    let parts = value.split('.').collect::<Vec<_>>();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let numbers = parts
        .iter()
        .map(|p| p.parse::<u32>().ok())
        .collect::<Option<Vec<_>>>()?;
    Some(
        numbers
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

fn history(snapshot: &ConnectionSnapshot) -> ConnectionHistory {
    let source = &snapshot.history;
    let mut result = ConnectionHistory {
        events: Vec::new(),
        truncated: source.truncated || source.events.len() > MAX_TRANSITIONS,
    };
    for event in source
        .events
        .iter()
        .skip(source.events.len().saturating_sub(MAX_TRANSITIONS))
    {
        let numeric = |value: &str| {
            if value.is_empty() || value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            value.parse::<u64>().ok().map(|n| n.to_string())
        };
        if let (Some(sequence), Some(elapsed_millis)) =
            (numeric(&event.sequence), numeric(&event.elapsed_millis))
        {
            result.events.push(ConnectionTransition {
                sequence,
                elapsed_millis,
                unix_millis: event.unix_millis.as_deref().and_then(numeric),
                phase: event.phase,
                protection: event.protection,
                cleanup_required: event.cleanup_required,
                retry_count: event.retry_count,
                failure: event.failure,
            });
        } else {
            result.truncated = true;
        }
    }
    result
}

fn report(result: Result<ControllerStatus, ClientError>) -> Result<String, String> {
    let mut report = Report {
        schema_version: 1,
        platform: std::env::consts::OS,
        app_version: env!("CARGO_PKG_VERSION"),
        controller_version: None,
        ipc_version: PROTOCOL_VERSION,
        lab_controls_enabled: super::network::ENABLED,
        controller_access: ControllerAccess::Unavailable,
        controller_networking_available: false,
        checks: vec![],
        connection: None,
        history: ConnectionHistory::default(),
        limits: "Local snapshot only. Timeline holds at most 32 state transitions since this controller started; times are relative, and history is lost on restart. Presence checks do not verify engine versions or traffic protection. No profiles, identifiers, addresses, credentials, raw logs, or traffic counters are included.",
    };
    match result {
        Ok(status) => {
            report.controller_access = ControllerAccess::Reachable;
            report.controller_version = version(&status.version);
            report.controller_networking_available = status.tunnel_available;
            report.checks = capabilities(&status.checks);
            report.history = history(&status.connection);
            report.connection = Some(PolicyState {
                phase: status.connection.phase,
                protection: status.connection.protection,
                cleanup_required: status.connection.cleanup_required,
                retry_count: status.connection.retry_count,
                failure: status.connection.failure,
            });
        }
        Err(error) => {
            report.checks = capabilities(&host_checks());
            report.controller_access = match error {
                ClientError::NotRunning => ControllerAccess::NotRunning,
                ClientError::PermissionDenied | ClientError::UntrustedController => {
                    ControllerAccess::Denied
                }
                ClientError::IncompatibleVersion => ControllerAccess::IncompatibleVersion,
                ClientError::UnsupportedPlatform => ControllerAccess::UnsupportedPlatform,
                _ => ControllerAccess::Unavailable,
            };
        }
    }
    let content = serde_json::to_string_pretty(&report)
        .map_err(|_| "The support report could not be prepared.")?;
    if content.len() > MAX_REPORT_BYTES {
        return Err("The support report exceeded its size limit.".into());
    }
    Ok(content)
}

/// The report as text, for the user to copy into a bug report.
#[tauri::command]
pub(super) async fn diagnostics_report() -> Result<String, String> {
    report(mastervpn_ipc::client::status().await)
}

#[cfg(test)]
mod tests;

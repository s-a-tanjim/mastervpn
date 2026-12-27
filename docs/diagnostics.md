# Local diagnostics

Diagnostics shows readiness checks, the controller log and the last 32 connection state changes. **Copy diagnostics** puts a JSON report on the clipboard for a bug report. Nothing is written to disk or uploaded.

## Report contents

`schemaVersion: 1`, at most 32 KiB:

- Platform, app version, controller version (numeric only) and IPC version.
- Whether connection controls are built in, controller access, and whether the controller offers networking.
- Known readiness check identifiers and their state (detected, missing, denied, unverified, blocked).
- Last connection phase, protection state, cleanup requirement, retry count and failure code.
- Up to 32 state transitions with sequence numbers, times relative to controller start and the system clock's time; `truncated: true` when older ones were dropped.

The controller keeps the transition history, so it covers time when no window was open. It survives Disconnect, skips counter-only updates and starts over when the controller restarts. If the controller is unreachable, the report has no connection or history.

## Privacy

The report is built from an allowlist of fields, not by scrubbing profiles. It excludes profile and session IDs, names, usernames, addresses, routes, configuration, keys, passwords, check messages, logs, packets, counters and handshake times. Unknown check identifiers are dropped; version strings and timeline numbers are validated. Building it does not open the profile database or keychain.

The WebView can only request the report text (`diagnostics_report`) and cannot change its contents.

## Controller log

The controller keeps the last 2000 log records in memory; the desktop reads them from a cursor. Records never hold keys, passwords, challenge responses or profile text, but may hold addresses, so reading the log needs the same authorization as connecting. The log is not part of the report. On disk: `journalctl -u mastervpn` (Linux), `/Library/Logs/MasterVPN/service.log` (macOS), `%ProgramData%\MasterVPN\service.log` and, without IP addresses, the [Event Log](windows.md#event-log) (Windows).

## Controller maintenance on Linux

The **Controller startup** check appears in Diagnostics, the first-run guide and `mastervpn-service doctor`, also when the controller is unreachable. It reads metadata only at `/run`, `/run/mastervpn`, `/run/mastervpn/startup.lock` and `/run/mastervpn/package-maintenance`; it never locks, reads or removes them.

| Result | Meaning | Action |
| --- | --- | --- |
| Detected | No marker, paths look safe | None |
| Blocked, maintenance | A package-maintenance marker exists | Wait for the package manager. If an install was interrupted, repair or reinstall the package ([package recovery](../packaging/linux/README.md)) |
| Blocked, unsafe | Wrong owner or type on a startup path | An administrator checks the installation and permissions |
| Unverified | The paths could not be inspected | None |

Blocked is not Access denied: changing the user's permissions or running the desktop as root does not fix it. A clear result is only a snapshot; the controller's startup lock decides.

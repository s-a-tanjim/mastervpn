# Local diagnostics

Diagnostics shows readiness checks and up to 32 recent controller state transitions. **Copy diagnostics** puts the JSON report described below on the clipboard, for pasting into a bug report. Each copy takes a fresh controller response. Nothing is written to disk, uploaded or kept by the app.

## Controller maintenance on Linux

The **Controller startup** check appears in Diagnostics and in `mastervpn-service doctor`, including when the desktop cannot reach the controller. A **Blocked** result also stays visible in the first-run guide without expanding its installation checks. It is distinct from **Access denied**: changing the desktop user's permissions or running the desktop as root does not repair package maintenance.

When a maintenance marker exists, wait for the package manager to finish. If installation was interrupted, ask an administrator to repair or reinstall the controller package using the [package recovery instructions](../packaging/linux/README.md). Unsafe startup files instead request administrator attention to the installation and runtime permissions. Inspection errors report **Unverified**.

This check inspects metadata at four fixed paths: `/run`, `/run/mastervpn`, `/run/mastervpn/startup.lock`, and `/run/mastervpn/package-maintenance`. It does not open or lock the coordination file, read marker contents, enumerate directories, remove files, invoke the package manager, or change networking. A marker cannot tell it whether maintenance is active or interrupted. No marker detected is only a snapshot; a concurrent operation or a held lock before marker creation may still prevent startup. The controller's startup lease remains authoritative. This check does not establish that a controller is installed, reachable, or able to connect, and unreachable connection/protection status remains unknown.

## Report contents

The JSON format has `schemaVersion: 1` and includes:

- App/platform information, controller version when it is a recognized numeric version, and the IPC version.
- Whether this desktop has lab controls enabled, controller access status, and whether the controller exposes networking commands.
- Known prerequisite identifiers and their detected/missing/denied/unverified/blocked states, including `controller-startup` on Linux. Only its identifier and state are exported; paths, metadata and explanatory text are omitted.
- Last observed connection phase, traffic protection state, cleanup requirement, retry count, and failure code.
- A bounded timeline of those state changes, with decimal sequence numbers and monotonic times relative to controller initialization.

The timeline is recorded by the connection manager, so it includes state changes while no desktop window is open. It survives Disconnect and a subsequent connection in the same controller process. Ordinary counter updates and duplicate states do not add entries. Once full, it drops the oldest entry and sets `truncated: true`. Restart begins a new timeline; journal recovery records only the current unconfirmed recovery state. History is never persisted automatically. An unreachable controller yields no fabricated connection or history.

## Privacy

The exporter builds a separate report from permitted fields. It does not serialize profiles and then try to remove secrets. Profile and session identifiers, names, usernames, endpoint/DNS/tunnel addresses, configuration, keys, passwords, arbitrary readiness messages, raw logs, packet contents, counters, and handshake timestamps are excluded. The session routing summary and destination count are also omitted. Unknown check identifiers are omitted. Incoming version strings and timeline numbers are validated before inclusion. Building a report does not access the profile database or credential store.

The WebView can only ask for the report text (`diagnostics_report`); it cannot influence its contents. The clipboard write happens in the WebView during the click: a promised `ClipboardItem` where the engine supports one, else `writeText`, else a selection copy.

The serialized report is capped at 32 KiB. IPC version 15 retains the controller history introduced in version 5 while retaining the 16 KiB status-frame limit; the maximum normal history plus counters and host checks is covered by a framing test. Desktop, CLI, and controller must use matching protocol versions. These operations remain restricted to the bundled main window.

## Evidence and remaining work

Rust tests cover history retention/truncation, recovery, omission of counter-only updates, deliberate secret canaries in free-text fields, malformed history fields, and access failures. Frontend rendering tests cover state/protection labels, timeline ordering, and unavailable versus empty history. A Playwright flow (Chromium) covers the copy and its single command.

The clipboard write has not been tried in the WebKitGTK, WebView2 or WKWebView builds. The report contains app/controller versions; installed VPN-engine versions are not collected yet. Presence checks do not prove that drivers, networking privileges, routes, DNS, or protection work. Detailed per-policy verification codes and support from other protocol/platform adapters remain future work. Real traffic and leak qualification are separate from diagnostics tests.

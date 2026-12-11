# Local diagnostics and support reports

Diagnostics shows readiness checks and up to 32 recent controller state transitions. Open **Diagnostics → Preview support report**, review the JSON, then choose **Export to Downloads**. The app saves a new `mastervpn-support-<random UUID>.json` file. It never uploads the report or sends a support message. Share the file yourself only after reviewing it.

The preview captures a fresh authenticated controller response. It stays frozen even if the connection subsequently changes; the saved bytes match the preview exactly. Cancel discards it. Only one preview is kept in native memory, and it expires after ten minutes. Export consumes its token after a successful write. If Downloads is unavailable or unwritable, the app reports the failure and allows retry; it does not silently choose another folder.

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

The timeline is recorded by the connection manager, so it includes state changes while no desktop window is open. It survives Disconnect and a subsequent connection in the same controller process. Ordinary counter updates and duplicate states do not add entries. Once full, it drops the oldest entry and sets `truncated: true`. Restart begins a new timeline; journal recovery records only the current unverified recovery state. History is never persisted automatically. An unreachable controller yields no fabricated connection or history.

## Privacy and file handling

The exporter builds a separate report from permitted fields. It does not serialize profiles and then try to remove secrets. Profile and session identifiers, names, usernames, endpoint/DNS/tunnel addresses, configuration, keys, passwords, arbitrary readiness messages, raw logs, packet contents, counters, and handshake timestamps are excluded. The session routing summary and destination count are also omitted. Unknown check identifiers are omitted. Incoming version strings and timeline numbers are validated before inclusion. Preparing or exporting a report does not access the profile database or credential store.

The WebView can request a preview, discard its token, or export its token. It cannot supply file contents or a destination path. Native code uses the OS-configured Downloads folder and an exclusive file create; existing files and final-component symlinks are never overwritten or followed. Unix files are created with mode `0600`. File writes are synchronized before reporting success. A write failure may leave a partial file; the error states this and keeps the preview available. Windows permissions follow the Downloads folder's ACL and still need native qualification.

The serialized report is capped at 32 KiB. IPC version 15 retains the controller history introduced in version 5 while retaining the 16 KiB status-frame limit; the maximum normal history plus counters and host checks is covered by a framing test. Desktop, CLI, and controller must use matching protocol versions. These operations remain restricted to the bundled main window.

## Evidence and remaining work

Rust tests cover history retention/truncation, recovery, omission of counter-only updates, deliberate secret canaries in free-text fields, malformed history fields, access failures, preview replacement/discard/expiry/replay, exact saved bytes, Unix file permissions, and existing-file/symlink refusal. Frontend rendering tests cover state/protection labels, timeline ordering, unavailable versus empty history, and the browser-preview limitation. A Playwright flow covers preview, cancellation, and export arguments but has not run on a browser here.

The native Downloads resolver, real WebView interactions, and Windows/macOS filesystem behavior need platform testing. The report contains app/controller versions; installed VPN-engine versions are not collected yet. Presence checks do not prove that drivers, networking privileges, routes, DNS, or protection work. Detailed per-policy verification codes and support from other protocol/platform adapters remain future work. Real traffic and leak qualification are separate from diagnostics tests.

# Security checklist

What must hold for MasterVPN on Linux, Windows, macOS and phones, for every protocol engine. An agent cross-checks the code against it on request. [Security status](security.md) records accepted risks and where each safeguard is described; this page and the files it names list only the requirements.

## Files

| File | Items | Read it when the change touches |
| --- | --- | --- |
| [controller](security-checklist/controller.md) | IPC, PRV, LIF, LOG, RES: requests, privileges, recovery, logs, memory and CPU | `crates/ipc`, `crates/service`, `helpers/`, `packaging/`, `experiments/openvpn` |
| [network](security-checklist/network.md) | GRD, DNS, RTE: leak guard, lockdown, DNS, routes | `crates/service`, `crates/core/src/policy.rs`, `crates/core/src/domain.rs` |
| [protocols](security-checklist/protocols.md) | SEC, INP, SRV, CRY, NEW: secrets, parsers, hostile servers, cryptography, a new protocol | `crates/core`, `crates/ipc`, `crates/pptp`, `crates/sstp`, an engine adapter in `crates/service`, `helpers/`, `experiments/openvpn`, `fuzz/`, `crates/fuzz-targets`, how the app stores secrets |
| [desktop](security-checklist/desktop.md) | APP, HST, LNX, WIN, MAC: the app, edits of this computer's network, each desktop system | `apps/desktop`, `crates/core/src/host_edit.rs`, `crates/service`, `packaging/` |
| [phones](security-checklist/phones.md) | MOB, AND, IOS | `crates/mobile`, `crates/mobile-plugin`, `native/ios`, `crates/service/src/mobile`, `crates/ipc/src/in_process.rs`, `packaging/mobile`, `scripts/android`, `apps/desktop/src-tauri/src/phone` |
| [release](security-checklist/release.md) | REL: CI, signing, install scripts, dependencies | `.github/`, `scripts/`, `packaging/`, any lockfile or manifest, new `unsafe` code |

A path in several rows needs each of them. A change to a shared crate that a phone's build uses also needs phones.

## Cross-checking

- Scope is the whole tree unless a diff, platform or protocol is named. For a diff, read the files that the table above names for the paths it touches, and any item they refer to; for a release or the whole tree, read all six. Judge each item once per platform and engine it applies to.
- Evidence is code, packaging and CI configuration. A statement in a document is not evidence. For an item that names a run (RES-1, RES-2, RES-6, LIF-16), only the output of that run is, with its commit and system; without one the verdict is `UNVERIFIED`, and `FAIL` if the run does not exist.
- Verdicts: `PASS`, `FAIL`, `ACCEPTED` (listed under [accepted risks](security.md#accepted-risks)), `N/A`, `UNVERIFIED` (reading cannot settle it; it needs a run on that OS).
- `PASS` and `FAIL` cite `file:line`. `FAIL` adds the scenario: which attacker, what they send, what they gain.
- Report `FAIL` first, most severe first, then `UNVERIFIED`, then counts for the rest. Change nothing unless asked.
- Files are independent, so one agent per file works. Items name each other by ID; the prefix tells the file. An item with lettered parts (DNS-1, DNS-1a) gets a verdict for each part; its ID without a letter means all of them.

Attackers: another local user or unprivileged program; the network path; the VPN server; a profile file; the build and release chain. Failures count like attackers: a crash, a kill, a hang, a power loss, a full disk, no memory left.

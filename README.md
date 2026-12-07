# MasterVPN

A desktop VPN client for Linux, Windows, and macOS, built with Rust, Tauri, React, and TypeScript.

**Early development: default desktop builds manage profiles with networking disabled.** Opt-in Linux lab controls implement Connect, Cancel, Disconnect, and Restore networking; they have not been qualified against a live tunnel. Experimental Linux adapters implement WireGuard setup, full/split routes, per-link DNS, and a retained traffic guard for isolated VM tests. Live qualification, production controller integration, and other protocol/platform engines remain pending. See [PLAN.md](PLAN.md) for the full scope and milestones.

## What works now

- WireGuard and OpenVPN hostname endpoints in the Linux lab desktop, with explicit approval for system DNS lookup before protection starts. Resolved addresses stay pinned for the session and retries. Unit tests and ten offline DNS harness checks pass; the isolated VM scenarios are prepared, while real DNS/bootstrap traffic and browser/native interaction remain unqualified.
- Linux lab dynamic authentication deadlines count suspended time, reject late replies and retain protection on expiry. The desktop clears expired response input. Deterministic tests pass; actual sleep/wake recovery and live MFA remain unqualified.
- Desktop shell with overview, connections, diagnostics, and light/dark/system appearance.
- First-run import guidance with storage choices and installation/permission checks. Failed profile loading offers retry, and existing sessions keep their cleanup controls. No account or automatic network change is required. Browser/native visual and interaction checks remain pending.
- Close/quit confirmation explains controller-owned sessions, retained protection and unknown status. Stay keeps the app open; Quit desktop leaves session management with the controller and removes session-only profiles from the app. Native window/OS quit behavior still needs qualification.
- Native tray menu with separate connection/protection status, profile actions, recent profiles from the current app run, session cleanup, authentication and explicit quit. Actions use the existing connection forms and reject stale selections. Tray registration appears in Diagnostics; native visibility and platform behavior remain unqualified.
- WireGuard import preview with bounded input, key/address/endpoint validation, and rejection of executable hooks or unsupported directives.
- Preliminary [OpenVPN `.ovpn` import](docs/openvpn-import.md), normalization, preview, and storage for an explicit subset using inline material or separately selected PEM/static-key files. Local checks cover X.509 structure, certificate usage/dates, and private-key matching; trust paths and server identity remain unverified. Endpoint/transport editing is implemented; the opt-in Linux lab build adds [connection review, transient credentials and static challenge entry](docs/openvpn-guard-lab.md#desktop-lab-controls) against a matching controller. Default builds keep networking disabled.
- Save, list, rename, and delete profiles. WireGuard and OpenVPN [settings edits](docs/profile-settings.md) preserve keys in native storage, require a reviewed revision, and leave active sessions unchanged. Configuration secrets go to the system credential store; only metadata goes to SQLite. Session-only profiles stay in memory. Interrupted persistent writes retain tracked credentials for visible cleanup recovery.
- Read-only Linux prerequisite checks and a controller with explicit OS-user authorization. Diagnostics reports missing dependencies and controller reachability without claiming a working VPN.
- A bounded controller transition timeline and [previewed local support report](docs/diagnostics.md). Export creates a new JSON file in Downloads, omitting credentials, profile identifiers, addresses, and traffic counters; nothing is uploaded.
- Shared connection lifecycle decisions and an asynchronous executor with ownership, cancellation/join, verification gates, and bounded retries. Linux labs integrate the native adapters and authenticated connection commands, with session ownership recorded for recovery. Production integration and live qualification remain pending. The desktop polls controller snapshots and shows unknown status if the controller cannot be reached. The `linux-lab` build feature enables native credential loading and session controls only when an experimental controller is available.
- Linux lab controllers receive bounded kernel link/address/route/rule and authenticated resolver notifications to check network policy sooner. Events do not initiate connections or replay credentials; periodic checks remain available if either observer fails. Native event delivery and live network/DNS qualification remain pending.
- Typed full-tunnel and destination-include route plans that cannot expand a profile's peer authorization. The Linux lab WireGuard dialog now reviews per-connection destinations separately from AllowedIPs, requires profile DNS coverage, and shows the active controller-owned routing summary; see [routing selection](docs/connection-lifecycle.md#connection-routing-selection).
- Experimental Linux WireGuard setup, dedicated routing tables with marked transport bypass, aggregate handshake/counter reads, and owned-device/rule cleanup with a recovery journal. Failure paths, filesystem recovery, and helper cancellation have local tests; actual full/split traffic and recovery after SIGKILL still need the isolated VM experiment.
- An experimental nftables guard arms before setup, retains destination protection on failures, and releases only after explicit cleanup. The VM harness checks both IP families after removing the tunnel; those live checks have not run here.
- Profile DNS servers are validated against tunnel routes and applied to the owned link through systemd-resolved. The experimental policy blocks off-tunnel DNS in both full and destination-split modes. Resolver cleanup, conflicting settings, and uncertain mutations have regression tests; actual DNS traffic remains unqualified.
- Staged Linux setup and in-process retry retain the traffic guard while replacing the interface identity. The recovery journal tracks that replacement; the session lab runs automatic retries, while production integration and live VM qualification remain pending.
- Experimental `serve-lab` accepts bounded, independently validated profiles from its administrator-selected UID. Restarted sessions require authenticated cleanup; private keys are absent from the recovery journal. Normal `serve` stays read-only.
- Generated Rust/TypeScript data contracts, native command/storage tests, frontend unit tests, and a browser test suite.
- A standalone [OpenVPN embedding experiment](docs/openvpn-embedding.md) builds pinned upstream Core with C and Rust callers. It exercises lifecycle behavior, bounded TUN proposals, Rust route/DNS/endpoint policy validation, and descriptor handoff/cancellation. Pipe fixtures exercise Core's actual descriptor reader and cleanup. It also checks normalized imports and explicit hostname-address pinning against the native parser; the OpenVPN controller/desktop now requires explicit DNS approval for hostname selections. An isolated real-TUN harness is built and in CI; its privileged path remains unexecuted here. Controller protection checks and lab desktop commands are implemented. Real TUN/traffic, native GUI-to-tunnel behavior, and production integration remain unqualified.
- A Linux development `.deb` can be built locally. Windows/macOS builds and native interaction still require qualification.

## Run

Install Node.js from `.nvmrc`, Rust stable, and the native prerequisites in [the development guide](docs/development.md).

```sh
npm ci
npm run desktop
```

For a browser preview, run `npm run dev` and open `http://127.0.0.1:1420`. Browser preview intentionally cannot import or store real VPN credentials.

The opt-in Linux lab build and its isolation requirements are described in [the development guide](docs/development.md). Default builds and the normal read-only controller keep connection controls disabled.

To build the Linux development installer:

```sh
npm run desktop:build -- --debug
```

The output is `target/debug/bundle/deb/MasterVPN_0.1.0_amd64.deb`. It is an unsigned development package, not a production VPN release. Build once before running native tests so the packaged frontend assets exist.

The read-only Linux controller has a separate development package:

```sh
cargo build -p mastervpn-service --release --locked
python3 scripts/linux/test_controller_package.py target/release/mastervpn-service
python3 scripts/linux/build_controller_package.py target/release/mastervpn-service target/packages/mastervpn-controller-dev.deb
```

This only builds and inspects an archive. Installation, explicit UID configuration, upgrade refusal and removal are described in the [controller package guide](packaging/linux/README.md). Neither package enables VPN networking.

## Check changes

```sh
npm run build
npm run types:check
npm test
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
npm run format:check
cargo fmt --all -- --check
```

Run browser checks with `npx playwright install chromium` followed by `npm run test:e2e`. [Development notes](docs/development.md) distinguish UI mocks, native command tests, and real VPN qualification.

Generate offline controller, desktop, frontend and OpenVPN dependency inventories using the [inventory guide](docs/dependencies.md). These record build inputs and declared licenses; complete artifact inventories and license review remain release work.

Run read-only system checks with `cargo run -p mastervpn-service --locked -- doctor`. The [Linux controller guide](docs/linux-controller.md) describes the separate service, authorization policy, and isolated IPC/WireGuard experiments for a disposable VM. They are not installed or run automatically by the desktop app.

Configuration compatibility is documented in [docs/compatibility.md](docs/compatibility.md). Credential handling, current limitations, and a development-dependency advisory are in [docs/security.md](docs/security.md). The project license remains undecided; no public release is approved by this scaffold.

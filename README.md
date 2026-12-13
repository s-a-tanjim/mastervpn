# MasterVPN

A desktop VPN client for Linux, Windows, and macOS, built with Rust, Tauri, React, and TypeScript.

**Early development.** On Linux the desktop app connects WireGuard and OpenVPN profiles through a system controller that runs as root and owns routes, DNS and the firewall. Both engines pass the isolated VM harnesses; they have not been qualified against live third-party servers, and split DNS has not run in a VM yet. The Windows and macOS code has never been built or run. How the pieces fit together: [architecture](docs/ARCHITECTURE.md).

## What works now

Linux:

- **One package.** `mastervpn` installs the desktop app and the networking controller (`mastervpn-service serve-network`, started by systemd) as a pair. Requests are authorized through polkit: users at the active local session can connect without a prompt. A release script and CI job build signed per-distribution APT repositories once a signing key is supplied. See the [package guide](packaging/linux/README.md).
- **WireGuard and OpenVPN.** WireGuard uses the kernel device; OpenVPN uses OpenVPN 3 Core through a small C ABI ([embedding notes](docs/openvpn-embedding.md)). One connection at a time. Hostname endpoints need your approval for a system DNS lookup, and the resolved addresses stay pinned for the session.
- **Protection.** An nftables guard is installed before the tunnel exists and drops traffic to the tunnel's destinations unless it leaves through the tunnel, including off-tunnel DNS. On failure the guard stays, so traffic is blocked rather than leaked, while the connection retries up to five times with back-off. A WireGuard server that stops answering is noticed after 45 s of silence. A recovery journal lets a restarted controller clean up after a crash. See the [Linux controller guide](docs/linux-controller.md).
- **Routing map.** One map for every profile: send networks and hostnames through the tunnel, a specific profile, or direct, with "everything else" on either side. Reusable groups of names and networks, including built-in ones for common services ([routing groups](docs/routing-groups.md)). Domain rules work through a DNS forwarder in the controller that installs each answer's addresses before the application sees them ([routing map](docs/routing-map.md)).
- **Split DNS.** Each name is looked up on the path its traffic takes: tunnel names through the VPN's DNS servers, the rest through this network's own. A map with only names in the tunnel connects without wiring a DNS server by hand.
- **Profiles.** WireGuard import with bounded input and refusal of executable hooks; [OpenVPN `.ovpn` import](docs/openvpn-import.md) for an explicit subset with local certificate and key checks. Secrets go to the system credential store and only metadata to SQLite; session-only profiles stay in memory. [Settings edits](docs/profile-settings.md) need a reviewed revision and leave a running session unchanged.
- **Desktop.** Overview, connections, routing, traffic with tunnel latency, diagnostics with an allowlisted [support report](docs/diagnostics.md), tray menu, light/dark/system appearance. Status is polled every second while a session is active, every 5 s when idle, and not while the window is hidden.

Not yet qualified: live OpenVPN servers, split DNS in a VM, the complete GUI-to-tunnel flow in a desktop session, and real sleep/wake or MFA prompts. Windows ([notes](docs/windows.md)) and macOS ([notes](docs/macos.md)) exist as unverified code.

## Install or update

Linux (apt-based) and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/s-a-tanjim/mastervpn/main/scripts/install.sh | sh
```

Windows (x64, PowerShell):

```powershell
irm https://raw.githubusercontent.com/s-a-tanjim/mastervpn/main/scripts/install.ps1 | iex
```

Rerun the same command to update. The scripts download the latest GitHub release, verify it against `SHA256SUMS`, and leave a newer installed version alone. They expect these assets: `mastervpn-<codename>-<arch>.deb`, `mastervpn-<version>-macos-<arch>.dmg` and `mastervpn-<version>-windows-x64.msi`. Pushing a `v*` tag publishes the Linux packages; the macOS and Windows packages are unbuilt outlines, so those scripts find nothing yet.

## Run

Install Node.js from `.nvmrc`, Rust stable, and the native prerequisites in [the development guide](docs/development.md).

```sh
npm ci
npm run desktop
```

For a browser preview, run `npm run dev` and open `http://127.0.0.1:1420`. Browser preview intentionally cannot import or store real VPN credentials.

Connect is enabled only when the controller is installed and reports an engine. To build and install the Linux package locally (it changes this computer's routes, DNS and firewall when you connect):

```sh
python3 scripts/linux/build_release.py ~/mastervpn-release --unsigned
sudo apt install ~/mastervpn-release/$(. /etc/os-release; echo "$VERSION_CODENAME")/mastervpn_*.deb
```

Signed release builds, the controller-only package and the read-only development controller are described in the [package guide](packaging/linux/README.md). Run privileged experiments only in a disposable VM; see the [Linux controller guide](docs/linux-controller.md).

## Check changes

```sh
npm run build
npm run types:check
npm run groups:check
npm test
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
npm run format:check
cargo fmt --all -- --check
```

Run browser checks with `npx playwright install chromium` followed by `npm run test:e2e`. [Development notes](docs/development.md) distinguish UI mocks, native command tests, and real VPN qualification.

Generate offline controller, desktop, frontend and OpenVPN dependency inventories using the [inventory guide](docs/dependencies.md). These record build inputs and declared licenses; complete artifact inventories and license review remain release work.

Run read-only system checks with `cargo run -p mastervpn-service --locked -- doctor`.

Configuration compatibility is documented in [docs/compatibility.md](docs/compatibility.md). Credential handling, current limitations, and a development-dependency advisory are in [docs/security.md](docs/security.md). The project license remains undecided; no public release is approved yet.

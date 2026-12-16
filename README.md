# MasterVPN

A desktop VPN client for WireGuard and OpenVPN, with a routing map that decides which networks and sites use the tunnel.

**Early development.** Linux works today. The Windows service can connect WireGuard in code, and CI builds its installer, but it has never been installed or run on Windows ([Windows](docs/windows.md)). The macOS controller is a LaunchDaemon that CI builds and smoke-tests on a hosted Mac; it has never run on a real Mac ([macOS](docs/macos.md)). Live OpenVPN servers, MFA prompts and sleep/wake are not yet qualified.

## Install or update

**Linux (apt-based) and macOS**

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/s-a-tanjim/mastervpn/releases/latest/download/install.sh | sh
```

**Windows x64 (PowerShell)**

```powershell
& ([scriptblock]::Create((Invoke-RestMethod 'https://github.com/s-a-tanjim/mastervpn/releases/latest/download/install.ps1')))
```

Rerun the same command to update. It installs the latest GitHub release after checking it against `SHA256SUMS`, and says so if that release has no installer for your system.

- **Linux:** Ubuntu 24.04, Ubuntu 26.04 and Debian 13 on amd64. Users at the local desktop session can connect without a password prompt (polkit).
- **macOS:** Apple silicon only. The package is unsigned, so macOS blocks it when opened from the Finder; install it with the command above. Only the user logged in at the screen can connect. Remove it with `sudo /Library/PrivilegedHelperTools/mastervpn-uninstall.sh`.
- **Windows:** x64 only. The MSI is unsigned, so SmartScreen may warn; install it with the command above. It has not been run on a real Windows machine yet.

The package contains the desktop app and the MasterVPN system service, which owns routes, DNS and the firewall while you are connected.

## Use it

1. **Add a connection.** Import a WireGuard `.conf` or OpenVPN `.ovpn` file from your VPN provider or IT team. Keys and passwords go to the system keychain. See what [OpenVPN files are supported](docs/openvpn-import.md).
2. **Connect.** Choose what the tunnel carries:
   - **Saved routing map**: your rules from the Routing page
   - **All IPv4 and IPv6 traffic** or **All IPv4 traffic**
   - **Selected destinations**: only the networks you list

   For profiles that need a username and password, tick **Remember username and password** to keep them in the keychain.

3. **Route by name or network** (optional). On **Routing**, send hostnames, networks or ready-made service groups through the tunnel, through a specific profile or direct, and choose where everything else goes. Each name is looked up on the path its traffic takes. See [routing map](docs/routing-map.md) and [routing groups](docs/routing-groups.md).

While you are connected, a firewall guard keeps protected traffic from leaving outside the tunnel. If the connection drops, that traffic stays blocked while MasterVPN retries, up to five times.

## When a connection fails

- **Diagnostics → Controller log** shows each step and the reason a connection stopped. From a terminal: `journalctl -u mastervpn` on Linux, `/Library/Logs/MasterVPN/service.log` on macOS.
- `mastervpn-service doctor` runs read-only system checks.
- **Diagnostics** can also copy a [support report](docs/diagnostics.md). It contains no keys or passwords.

## Build from source

Install Node.js from `.nvmrc`, Rust stable, and the prerequisites in the [development guide](docs/development.md), then:

```sh
npm ci
npm run desktop                      # run the app (connect needs the installed service)
python3 scripts/linux/build_release.py ~/mastervpn-release --unsigned
sudo apt install ~/mastervpn-release/$(. /etc/os-release; echo "$VERSION_CODENAME")/mastervpn_*.deb
```

Before a change:

```sh
npm run build && npm run types:check && npm run groups:check && npm test
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
npm run format:check && cargo fmt --all -- --check
```

Browser tests: `npx playwright install chromium`, then `npm run test:e2e`. Run privileged experiments only in a disposable VM ([Linux controller guide](docs/linux-controller.md)).

More: [architecture](docs/ARCHITECTURE.md), [packaging and signed APT repositories](packaging/linux/README.md), [security and credentials](docs/security.md), [compatibility](docs/compatibility.md), [dependency inventories](docs/dependencies.md). The project license is still undecided, and no public release is approved yet.

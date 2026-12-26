# MasterVPN

A rich desktop VPN client with custom routing support.

**Early development.** Testing is ongoing.

![MasterVPN: route a network through the tunnel, send everything else direct, connect and watch live traffic](docs/images/demo.gif)

## Protocols

|             | Linux          | Windows        | macOS          |
| ----------- | -------------- | -------------- | -------------- |
| WireGuard   | Works          | Works          | CI only        |
| OpenVPN     | Works          | Works          | CI only        |
| IKEv2/IPsec | Works          | Works          | CI only        |
| L2TP/IPsec  | Works          | Works          | In development |
| PPTP        | Works          | Works          | CI only        |
| SSTP        | Works          | Works          | In development |
| AnyConnect  | Works          | Works          | CI only        |
| GlobalProtect, Fortinet | Untested | Untested | Untested       |

- **Works:** connects and passes leak tests in Linux and Windows VMs. AnyConnect's one-time codes, sleep/wake and servers beyond the test servers are not yet qualified.
- **CI only:** passes a smoke test against a local peer on a hosted Mac.
- **In development:** written and unit-tested, never connected to a server.
- **Untested:** written, with no server to test against.
- PPTP is insecure; use it only when nothing else is offered.
- On Linux, IKEv2, L2TP, PPTP, AnyConnect, GlobalProtect and Fortinet need strongSwan, xl2tpd, pptp and openconnect packages that MasterVPN does not install; the app shows the command for what is missing.
- Windows IKEv2 signs in with a username and password only and trusts the server certificate through Windows' own root store. Windows offers only the 1024-bit MODP key exchange, so a server that refuses it, as many current setups do, cannot be reached. See [remote access](docs/remote-access.md).
- Routing by hostname and split DNS work on Linux and pass CI on macOS; on Windows both pass in the VM.

## Install or update

Linux (apt) and macOS:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/s-a-tanjim/mastervpn/releases/latest/download/install.sh | sh
```

Windows x64 (PowerShell):

```powershell
& ([scriptblock]::Create((Invoke-RestMethod 'https://github.com/s-a-tanjim/mastervpn/releases/latest/download/install.ps1')))
```

Rerun to update. The script checks the latest release against `SHA256SUMS`.

| System  | Supported                              | Notes                                                                                                                                                                  |
| ------- | -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Linux   | Ubuntu 24.04, 26.04, Debian 13 (amd64) | Local desktop users connect without a password prompt.                                                                                                                 |
| macOS   | Apple silicon                          | Unsigned: install with the command, not the Finder. Only the user at the screen can connect. Remove with `sudo /Library/PrivilegedHelperTools/mastervpn-uninstall.sh`. |
| Windows | x64                                    | Unsigned MSI: SmartScreen may warn.                                                                                                                                    |

The package installs the desktop app and the MasterVPN service, which owns routes, DNS and the firewall while connected.

## Use it

1. **Add a connection.** Import a WireGuard `.conf`, an OpenVPN `.ovpn` ([supported options](docs/openvpn-import.md)) or a strongSwan `.sswan`, or choose **Add server**. Keys and passwords go to the system keychain.
2. **Connect** with your saved routing map, all traffic (IPv4 and IPv6, or IPv4 only), or selected destinations.
3. **Route** (optional). On **Routing**, send hostnames, networks or [service groups](docs/routing-groups.md) through the tunnel, a specific profile or direct ([routing map](docs/routing-map.md)). On Linux, chosen apps can have an exit of their own.

While connected, a firewall guard keeps protected traffic inside the tunnel. If the connection drops, that traffic stays blocked while MasterVPN retries, up to five times.

## Troubleshooting

- **Diagnostics → Controller log** shows each step and why a connection stopped. Terminal: `journalctl -u mastervpn` (Linux), `/Library/Logs/MasterVPN/service.log` (macOS).
- `mastervpn-service doctor` runs read-only system checks.
- **Diagnostics** copies a [support report](docs/diagnostics.md) without keys or passwords.

## Build from source

Install Node.js from `.nvmrc`, Rust stable and the [development prerequisites](docs/development.md), then:

```sh
npm ci
npm run desktop                      # run the app (connect needs the installed service)
python3 scripts/linux/build_release.py ~/mastervpn-release --unsigned
sudo apt install ~/mastervpn-release/$(. /etc/os-release; echo "$VERSION_CODENAME")/mastervpn_*.deb
```

Checks before a change:

```sh
npm run build && npm run types:check && npm run groups:check && npm test
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
npm run format:check && cargo fmt --all -- --check
```

Browser tests: `npx playwright install chromium && npm run test:e2e`. Run privileged experiments only in a disposable VM ([Linux controller](docs/linux-controller.md)).

More: [architecture](docs/ARCHITECTURE.md), [packaging](packaging/linux/README.md), [security](docs/security.md), [compatibility](docs/compatibility.md), [dependencies](docs/dependencies.md). Licensed under the [MIT License](LICENSE). No public release is approved yet.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-with-name-dark.svg">
    <img src="docs/images/logo-with-name.svg" alt="Pyxis VPN" width="360">
  </picture>
</p>

<p align="center">
  A VPN client that lets you choose what goes through the tunnel.<br>
  Linux, Windows and macOS. Android and iOS in development.
</p>

<p align="center">
  <a href="#install-or-update">Install</a> ·
  <a href="#use-it">Use it</a> ·
  <a href="#protocols">Protocols</a> ·
  <a href="#troubleshooting">Troubleshooting</a> ·
  <a href="#build-from-source">Build</a>
</p>

> [!NOTE]
> Early development. Testing is ongoing.

![Pyxis: send a work domain, a network and a chosen app through the tunnel and everything else direct, connect and watch live traffic](docs/images/demo.gif)

## Protocols

|                         | Linux    | Windows  | macOS          | Android        | iOS            |
| ----------------------- | -------- | -------- | -------------- | -------------- | -------------- |
| WireGuard               | Works    | Works    | CI only        | In development | In development |
| OpenVPN                 | Works    | Works    | CI only        | In development | In development |
| IKEv2/IPsec             | Works    | Works    | CI only        | In development | —              |
| L2TP/IPsec              | Works    | Works    | In development | —              | —              |
| PPTP                    | Works    | Works    | CI only        | —              | —              |
| SSTP                    | Works    | Works    | In development | In development | In development |
| AnyConnect              | Works    | Works    | CI only        | —              | —              |
| GlobalProtect, Fortinet | Untested | Untested | Untested       | —              | —              |

- **Works:** connects and passes leak tests in Linux and Windows VMs. AnyConnect's one-time codes, sleep/wake and servers beyond the test servers are not yet qualified.
- **CI only:** passes a smoke test against a local peer on a hosted Mac.
- **In development:** written and unit-tested, never connected to a server.
- **Untested:** written, with no server to test against.
- **—:** not offered.
- PPTP is insecure; use it only when nothing else is offered.
- On Linux, IKEv2, L2TP, PPTP, AnyConnect, GlobalProtect and Fortinet need strongSwan, xl2tpd, pptp and openconnect packages that Pyxis does not install; the app shows the command for what is missing.
- Windows IKEv2 signs in with a username and password only and trusts the server certificate through Windows' own root store. Windows offers only the 1024-bit MODP key exchange, so a server that refuses it, as many current setups do, cannot be reached. See [remote access](docs/remote-access.md).
- The phone apps need Android 10 or iOS 15. CI builds them. On Android, WireGuard has passed a smoke test on an emulator; nothing has run on a phone or an iOS simulator.
- IKEv2 on Android needs Android 14 and runs in the system's client, without Pyxis's traffic protection and without rules for apps or hostnames.
- The phone apps refuse OpenVPN profiles that sign in at a web page.
- Routing by hostname and split DNS work on Linux and pass CI on macOS; on Windows both pass in the VM. On Android they are in development and refused while Private DNS names a provider; iOS has neither.

## Install or update

Linux (apt) and macOS:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/s-a-tanjim/pyxis/releases/latest/download/install.sh | sh
```

Windows x64 (PowerShell):

```powershell
& ([scriptblock]::Create((Invoke-RestMethod 'https://github.com/s-a-tanjim/pyxis/releases/latest/download/install.ps1')))
```

Rerun to update. The script checks the latest release against `SHA256SUMS`.

| System  | Supported                              | Notes                                                                                                                                                              |
| ------- | -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Linux   | Ubuntu 24.04, 26.04, Debian 13 (amd64) | Local desktop users connect without a password prompt.                                                                                                             |
| macOS   | Apple silicon                          | Unsigned: install with the command, not the Finder. Only the user at the screen can connect. Remove with `sudo /Library/PrivilegedHelperTools/pyxis-uninstall.sh`. |
| Windows | x64                                    | Unsigned MSI: SmartScreen may warn.                                                                                                                                |

The package installs the desktop app and the Pyxis service, which owns routes, DNS and the firewall while connected.

The phone apps are not released, only [built from source](#build-from-source).

## Use it

1. **Add a connection.** Import a WireGuard `.conf`, an OpenVPN `.ovpn` ([supported options](docs/openvpn-import.md)) or a strongSwan `.sswan`, or choose **Add server**. A phone also scans a QR code. Keys and passwords go to the system keychain, on Android to files encrypted with a Keystore key.
2. **Connect** with your saved routing map, all traffic (IPv4 and IPv6, or IPv4 only), or selected destinations.
3. **Route** (optional). On **Routing**, send hostnames, networks or [service groups](docs/routing-groups.md) through the tunnel, a specific profile or direct ([routing map](docs/routing-map.md)). On Linux and Android, chosen apps can have an exit of their own.

While connected, a firewall guard keeps protected traffic inside the tunnel. If the connection drops, that traffic stays blocked while Pyxis retries, up to five times.

## Troubleshooting

- **Diagnostics → Controller log** shows each step and why a connection stopped. Terminal: `journalctl -u pyxis` (Linux), `/Library/Logs/Pyxis/service.log` (macOS).
- `pyxis-service doctor` runs read-only system checks.
- **Diagnostics** copies a [support report](docs/diagnostics.md) without keys or passwords.

## Build from source

Install Node.js from `.nvmrc`, Rust stable and the [development prerequisites](docs/development.md), then:

```sh
npm ci
npm run desktop                      # run the app (connect needs the installed service)
python3 scripts/linux/build_release.py ~/pyxis-release --unsigned
sudo apt install ~/pyxis-release/$(. /etc/os-release; echo "$VERSION_CODENAME")/pyxis_*.deb
```

Phone apps: `scripts/android/build.sh --debug --apk` on Linux x86-64 ([Android](docs/android.md#build)), or a Mac with Xcode, and for a device an Apple developer account ([iOS](docs/ios.md#build)).

Checks before a change:

```sh
npm run build && npm run types:check && npm run groups:check && npm test
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
npm run format:check && cargo fmt --all -- --check
```

Browser tests: `npx playwright install chromium && npm run test:e2e`. Run privileged experiments only in a disposable VM ([Linux controller](docs/linux-controller.md)).

More: [architecture](docs/ARCHITECTURE.md), [packaging](packaging/linux/README.md), [security](docs/security.md), [compatibility](docs/compatibility.md), [Android](docs/android.md), [iOS](docs/ios.md), [dependencies](docs/dependencies.md). Licensed under the [MIT License](LICENSE).

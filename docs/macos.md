# macOS controller

`mastervpn-service macos-service` runs as the root LaunchDaemon `com.mastervpn.controller` (`/Library/PrivilegedHelperTools/mastervpn-service`) and serves the same JSON protocol as the [Linux controller](linux-controller.md); see [ARCHITECTURE.md](ARCHITECTURE.md) for the shared design. Code: `crates/service/src/macos/`.

| Concern | Mechanism |
| --- | --- |
| WireGuard | [gotatun](https://crates.io/crates/gotatun) 0.11.0 (userspace) on a `utun` device |
| IKEv2, L2TP | Bundled strongSwan charon; System Configuration L2TP. See [IKEv2, L2TP and PPTP](remote-access.md#macos) |
| Addresses and routes | `/sbin/ifconfig`, `/sbin/route`; endpoint host routes re-pointed at the default route after network changes |
| DNS | `State:/Network/Service/com.mastervpn.tunnel/DNS` in SCDynamicStore, `SupplementalMatchDomains` `[""]` |
| Guard | pf anchor, see [Guard](#guard) |
| Network changes | `AF_ROUTE` socket; wake detected by comparing monotonic and wall clocks |
| Socket | `/var/run/mastervpn/control.sock`, mode 0666, root-owned 0755 directory |
| State | `/Library/Application Support/MasterVPN` (root, 0700): journal, guard files, endpoint routes |
| Logs | `/Library/Logs/MasterVPN` (root:admin, 0750), `service.log` rotated |

Not offered: OpenVPN, PPTP. Refused: name rules, split DNS, blocking app DNS, replacement DNS servers (Status reports `supportedFeatures: []`). Hostname endpoints are looked up only after the user approves, before any guard exists. Connection slots and request limits are shared with Linux (`crates/service/src/slots.rs`).

A root daemon was chosen over a NetworkExtension: it runs in CI without Apple entitlements, pf blocks without `includeAllNetworks` exceptions, and split routing follows the Linux rules. The cost is root attack surface and pf and route changes Apple discourages. The unfinished extension sources stay in `native/macos` (never compiled, signed or run, not shipped; the manual `native-unverified` workflow builds only the shared Swift target).

## Authorization

- Status: any local user who can open the socket.
- Connect, Disconnect, prompt answers: root, or a caller whose audit token (`LOCAL_PEERTOKEN`) has the console audit session in `State:/Users/ConsoleUser`, for the same UID. SSH sessions are refused.
- With `MASTERVPN_MACOS_CLIENT_REQUIREMENT` set at build time, non-root callers must also match that code requirement and use the hardened runtime. `build-pkg.sh` refuses a signed package without it.

## Guard

The anchor `com.apple/250.mastervpn` is loaded with `pfctl`; the stock `anchor "com.apple/*"` rule evaluates it, so `/etc/pf.conf` is never edited. pf is enabled by reference token (`pfctl -E` / `-X`), so it returns to its earlier state. The guard is armed before the tunnel and blocks everything except:

- the tunnel interface;
- peer endpoints, from any user;
- DHCP (ports only) and neighbour discovery;
- loopback;
- local networks the user allowed.

With tunnel DNS it also blocks off-tunnel ports 53, 853, 5353 and 5355. With local network access, mDNS to `224.0.0.251` and `ff02::fb` passes, so AirPlay, AirPrint and `.local` work; AirDrop (`awdl0`) does not. After loading, the controller checks the anchor against pf's listing, that pf is enabled, and that the main ruleset still evaluates `com.apple/*`.

## Recovery

The journal and the retained guard survive SIGKILL; after a restart the controller keeps protection until Disconnect. Root commands:

- `macos-restore-networking` removes the anchor, pf reference, endpoint routes, DNS entry, journal, and any IKEv2/L2TP leftovers in `remote-access.json`.
- `macos-session-active` exits 0 when idle, 1 when a session or guard exists, other codes when unknown.

## Packaging

[`packaging/macos/build-pkg.sh`](../packaging/macos/build-pkg.sh) builds one package with the app (`/Applications/MasterVPN.app`) and the controller. Signing and notarization use `MASTERVPN_INSTALLER_IDENTITY` and `MASTERVPN_NOTARY_PROFILE`; without them the package is unsigned and Gatekeeper rejects it from the Finder.

- **preinstall** refuses while `macos-session-active` reports a session or cannot tell. **postinstall** bootstraps the daemon.
- **uninstall.sh** (sudo) runs `macos-restore-networking`; if that fails it deletes nothing. Otherwise it removes everything except the user's profiles.
- `MASTERVPN_BUNDLE_STRONGSWAN=1` adds the component `com.mastervpn.strongswan` ([`build-strongswan.sh`](../packaging/macos/build-strongswan.sh)). Without it IKEv2 is not offered.

`release.yml` builds an Apple silicon package only and attaches `mastervpn-<version>-macos-arm64.pkg` if its install tests pass. [`install.sh`](../scripts/install.sh) installs it with `sudo installer`, which accepts unsigned packages.

CI (`macos-smoke.yml`) runs [`smoke.py`](../scripts/macos/smoke.py) under `sudo` against a WireGuard peer on `127.0.0.1`, then [`package-smoke.sh`](../scripts/macos/package-smoke.sh) (install, update, uninstall).

## Must still be proven on a real Mac

Everything so far ran only on CI runners.

1. Sleep and wake, Wi-Fi changes, endpoint route repair (a loopback peer never needs one).
2. Packet captures of every state for IPv4, IPv6 and DNS leaks; DNS through the tunnel.
3. Console-session check for ordinary users with fast user switching; the code-signature requirement with a signed client.
4. A signed, notarized package through Gatekeeper; upgrade while idle, refusal while connected.
5. Reboot with a retained guard; macOS updates.
6. Other software that loads pf rules or changes routes.
7. Split routing with protection; the mDNS passes.
8. IKEv2 and L2TP: see [IKEv2, L2TP and PPTP](remote-access.md#macos).

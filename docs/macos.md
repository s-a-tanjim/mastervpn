# macOS integration (unverified)

## Status: unverified — never compiled, signed or run

The Swift sources, plists and scripts described here were written on Linux, where no Swift toolchain, Xcode, Apple Developer account or Mac was available. **None of it has been compiled, signed, notarized, activated or connected.** The property lists and entitlements parse as XML property lists, and the XcodeGen spec parses as YAML; nothing else was checked.

### What must be proven (PLAN.md M0 and M3)

1. **Signing and entitlements.** A Developer ID team with the `packet-tunnel-provider-systemextension` Network Extension entitlement and the System Extension entitlement. Provisioning profiles must match `App/MasterVPN.entitlements` and `Extension/MasterVPNTunnel.entitlements`. Check whether the extension needs the app sandbox entitlements as written.
2. **Build.** WireGuardKit's Go bridge (`libwg-go.a`) through the external build target in `project.yml`, the system-extension target, and embedding the extension in the Tauri-built app.
3. **Activation.** `OSSystemExtensionRequest` approval UX on macOS 14 and 15, replacement during upgrade (refused while connected), deactivation on uninstall, and the "Add VPN Configurations" prompt.
4. **`includeAllNetworks` with WireGuardKit.** Whether wireguard-go's UDP socket inside the provider is exempt, plus Apple's system exceptions, `excludeLocalNetworks`, and behaviour across sleep/wake, network changes and provider crashes. Packet-capture every state for IPv4, IPv6 and DNS. Upstream WireGuard does not ship this setting on macOS, which is itself a warning sign.
5. **Provider messaging.** `startVPNTunnel(options:)` delivery, `sendProviderMessage` while connecting and reasserting, and Status when the provider is not running.
6. **Every routing/protection combination.** Only full tunnel with protection is admitted, and even that is unqualified. Split with protection is refused (see below) until evidence exists.

## Design

On macOS the NetworkExtension system extension is the networking controller (PLAN.md section 4). There is no root daemon. The desktop app activates the extension, saves one `NETunnelProviderManager`, and speaks the same request/response JSON as the Linux socket and the Windows pipe:

- **Connect** carries the request, including the secret profile text, only in the transient `startVPNTunnel(options:)` payload under `app.mastervpn.request`. Nothing secret is written to saved preferences. Starts without that payload (on demand, system initiated) are refused; "always block" is a later mode.
- **Status** and **Disconnect** use `sendProviderMessage`. Disconnect checks the session ID (`staleSession` otherwise). When the provider is not running, the app answers Status itself with Disconnected/Off.
- OpenVPN and authentication commands decode as unsupported and answer `networkingUnavailable`. Unknown fields and commands are refused, mirroring `deny_unknown_fields`.

Only the configuration's owning app can start the provider or message it; the system enforces that. No custom XPC interface exists. If one is added, it must verify the caller's code signature.

### Routing and protection rule

`TunnelPolicy.plan` maps a request to `includeAllNetworks`, `excludeLocalNetworks`, `enforceRoutes` and route lists, or refuses it with a reason and alternatives:

| Routing | Protection | Result |
| --- | --- | --- |
| Full | While active | `includeAllNetworks = true`; "allow LAN" maps to `excludeLocalNetworks` |
| Include selected | While active | Refused: `includeAllNetworks` captures everything, and without it nothing keeps protected destinations blocked when the tunnel fails |
| Exclude selected | While active | Refused until `excludedRoutes` under `includeAllNetworks` is qualified |
| Any | Off | Refused: unprotected connections are not offered on macOS yet |

Refusal is never a silent downgrade to ordinary routing (PLAN.md section 7). The app saves the plan **before** starting the tunnel, so the system enforces it before provider setup. The provider recomputes the plan and refuses to start if the saved configuration differs.

WireGuardKit derives OS routes from the peers' `AllowedIPs`. A destination selection narrower than `AllowedIPs` would need a custom settings generator, so the provider refuses it rather than routing more than requested.

### Files

| Path | Role |
| --- | --- |
| `native/macos/Package.swift` | SwiftPM package: `MasterVPNShared`, `MasterVPNApp` (static), `MasterVPNTunnel`, tests. WireGuardKit pin is a placeholder |
| `native/macos/project.yml` | XcodeGen spec for the system-extension target and WireGuardKit's Go bridge |
| `Sources/MasterVPNShared/ControlMessages.swift` | Swift mirror of the IPC envelope, strict decoding, serde-style `Ok`/`Err` result |
| `Sources/MasterVPNShared/TunnelPolicy.swift` | Routing/protection plan and refusals; shared routing derivation for app and provider |
| `Sources/MasterVPNShared/WireGuardProfile.swift` | Temporary strict reader for the WireGuard subset (see gaps below) |
| `Sources/MasterVPNApp/ExtensionActivator.swift` | `OSSystemExtensionRequest` delegate; refuses replacement while connected |
| `Sources/MasterVPNApp/TunnelManager.swift` | `NETunnelProviderManager` load/save/start and provider messages |
| `Sources/MasterVPNApp/DesktopBridge.swift` | `@_cdecl` entry points for the Tauri host (the Rust half is not written) |
| `Sources/MasterVPNTunnel/PacketTunnelProvider.swift` | `NEPacketTunnelProvider` using `WireGuardAdapter` |
| `Sources/MasterVPNTunnel/main.swift` | `NEProvider.startSystemExtensionMode()` |
| `Extension/Info.plist`, `Extension/MasterVPNTunnel.entitlements` | System extension bundle metadata and entitlements |
| `App/MasterVPN.entitlements`, `App/Info.additions.plist` | Entitlements and Info.plist keys for the Tauri app bundle |
| `Tests/MasterVPNSharedTests/` | Wire-shape and policy tests |
| `packaging/macos/build-dmg.sh` | Build, inside-out signing, DMG, notarization and stapling outline |

Identifiers are `app.mastervpn.desktop` (the existing Tauri identifier) and `app.mastervpn.desktop.tunnel`. Team IDs, signing identities, provisioning profiles and the notary profile are environment placeholders, and the script refuses to run without them.

### Known gaps

- `WireGuardProfile` is less strict than core. It does not check key validity or non-zero keys, CIDR syntax, DNS address classes, DNS coverage by routes, or the IPv6 MTU minimum. WireGuardKit's typed initializers catch malformed keys, ranges and endpoints only.
- Status reports Connected once the adapter starts. Linux requires a verified handshake; the provider should read `last_handshake_time_sec` from `getRuntimeConfiguration` first.
- Statistics, history, retries and recovery are not produced. They belong to the shared Rust connection manager (next section).
- Hostname endpoints are refused, and domain rules are refused.
- The upgrade-while-connected check in the installer and the Rust half of `DesktopBridge` are not written.

## Rust and Swift

Shared today: the **message shapes** (by convention, pinned by Swift tests against the Rust examples) and the **policy rules**, written twice.

Intended (future work, not built): link `mastervpn-core` into the extension as a static library behind a narrow C ABI, as the OpenVPN 3 bridge already does for C++:

- `mvpn_profile_validate(source, len) -> handle | error`: the authoritative WireGuard validation. This replaces `WireGuardProfile`.
- `mvpn_route_plan(handle, destinations_json) -> plan_json`: `RoutePlan`/`DnsPlan`, including the IPv6-blocking rule.
- `mvpn_connection_*`: the `ConnectionManager` state machine, with Swift executing its effects, as `Platform` does on Linux and Windows. Snapshots, history, retries and statistics would then match other platforms exactly.

Rules for that ABI: caller-owned buffers, no Rust panics across the boundary, secrets passed as zeroized byte buffers and never as C strings that outlive the call, and a version function checked at extension start.

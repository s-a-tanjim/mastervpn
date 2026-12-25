# iOS app

In development. None of it has been compiled by Apple's tools or run: the Swift was written without a compiler, and the Rust is only type-checked for iOS. WireGuard and SSTP, iOS 15 or later. App ID `app.mastervpn.mobile`, extension `app.mastervpn.mobile.tunnel`.

The window is the desktop app's. The controller is the desktops' too, with a phone's platform (`crates/service/src/mobile/`), and runs in a packet tunnel extension.

| Concern | Mechanism |
| --- | --- |
| WireGuard | [gotatun](https://crates.io/crates/gotatun) 0.11.0 (userspace) on the extension's `utun`, whose descriptor iOS keeps |
| SSTP | Our own [client](remote-access.md#sstp-client), as [on Android](android.md#sstp) but for [trust](#trust) |
| Addresses, routes, DNS, MTU | One `NEPacketTunnelNetworkSettings` (`TunnelPlan.swift`), with SSTP a second one when the server has assigned an address; see [Address families](#address-families) |
| Guard | The settings: from the moment iOS applied them, the session's networks enter the `utun` or go nowhere. They stay between attempts |
| The engines' own packets | iOS keeps an extension's sockets out of its tunnel |
| Network changes | `NWPathMonitor` and `getifaddrs`, without the interfaces of VPNs (`UnderlyingNetwork.swift`); also each wake |
| Permission | iOS's own question when the app first saves its VPN configuration, before Connect is sent |
| Profiles and sign-ins | The app's keychain (`store/keychain.rs`, shared with macOS). The extension cannot read them |
| Logs | The controller's, in the extension's memory; they end with it |
| Backups | The app's directory, with the profiles' names, servers and networks, is left out (`phone/backups.rs`); for the keychain see [Known gaps](#known-gaps) |
| App switcher | Shows a blank window: it is covered while the app is not active (`WindowCover.swift`) |

## Process

| Process | Runs |
| --- | --- |
| App | Window, profile store, keychain, the Tauri plugin (`crates/mobile-plugin/ios`) |
| Extension | The controller (`libmastervpn_mobile.a`) and its host in Swift (`native/ios/Tunnel`) |

- The app sends the `Request` JSON of a desktop's socket with `sendProviderMessage` and gets the `Response` back. Only the containing app can.
- Connect starts the extension with the request as a start option. The app then asks for the status until the controller answers with a session. A start without a request, from Settings for example, is refused: the extension has no profile.
- The saved VPN configuration holds the extension's identifier and the name MasterVPN. No app group exists.
- While no extension runs, the app answers Status, Logs and Disconnect as an idle controller does.
- The start is reported to iOS as complete only once the settings are in force, so iOS shows "connecting" until then. An attempt that fails before that fails the start.
- The extension ends itself as soon as its session is over or failed with nothing in force. A failed start waits up to 10 seconds for the app to read why; after that, and once the extension is gone, the app takes the reason from iOS, which tells it from iOS 16 on.
- While a failed session waits so, Connect is refused as on a desktop. The window offers "Clear failed attempt", a Disconnect, which ends the extension at once. A Connect that comes before it ended goes to the same extension, a later one starts another.
- A failed session whose settings iOS did not take back stays, and stays shown, until Disconnect.
- Disconnect that the extension does not answer, and a start that takes too long, end with `stopVPNTunnel`.
- `crates/mobile/include/mastervpn_mobile.h` is the interface between Swift and Rust (`crates/mobile/src/ios.rs`).

iOS ends an extension that uses more than about 50 MB. Rust's largest share is gotatun's packet buffers, 4 KiB each and at most 4000 kept (16 MB), made as traffic needs them. The runtime has two worker threads, and one more thread for each call that waits for iOS.

## Trust

iOS does not tell its certificate authorities, so for SSTP it judges the server's certificate itself (`SecTrust`, `crates/mobile/src/ios/trust.rs`), by its policy for TLS servers and without fetching anything. Unlike on Android, that accepts an authority that the user or an administrator installed and turned full trust on for. The name and the handshake's signature are checked by the client as well. A profile's own CA or certificate is checked without asking iOS.

## Address families

iOS lets an address family pass a VPN that has no settings for it. For each family of a session:

| The session | Its packets |
| --- | --- |
| carries some of it | The carried networks go through the tunnel, the blocked ones into the `utun`, where the controller drops them, and the rest outside |
| only blocks some of it | The blocked networks go into the `utun` and are dropped. The device gets a placeholder address, `192.0.0.8` or `fdb3:5c1e:9a47::1` |
| names nothing of it | All of it stays outside |

IPv6 carried or blocked needs an MTU of 1280 or more; Connect fails with less.

If the session has DNS servers, every name goes to them.

## QR code

**Scan QR code** and **Choose files** work as on [Android](android.md#qr-code), but the camera is WebKit's screen inside the app. iOS therefore asks the user for the camera, with the text in `Info.ios.plist`; without that text it would end the app.

WebKit writes the photo, and a copy of each chosen file, to directories in the app's `tmp`. It deletes the copies with the web view at the earliest and the photo not at all. The app deletes both (`Uploads.swift`) as soon as an image is read, when the dialog closes and when the app starts. WebKit's source names the directories `WKWebFileUpload-…` and `WKFileUploadPanel-…`; no interface promises that.

## Build

On a Mac with Xcode, the [iOS prerequisites](development.md#prerequisites) and, for a device, an Apple developer account that may use the Network Extension capability:

```sh
npm ci
cd apps/desktop
export APPLE_DEVELOPMENT_TEAM=<team ID>    # for a device
npx tauri ios init                         # installs XcodeGen and CocoaPods
../../native/ios/add-extension.sh          # after each init
npx tauri ios build --debug
```

Without an account, for the simulator, which has no packet tunnels:

```sh
XCODE_XCCONFIG_FILE="$PWD/../../native/ios/unsigned.xcconfig" npx tauri ios build --debug --target aarch64-sim
```

`xcodebuild` alone cannot build the app: its build script asks the Tauri command that started it for options. `swift test --package-path native/ios`, from the repository's root, tests the Swift that needs no iOS.

Cargo commands build for iOS 15 too: `.cargo/config.toml` sets `IPHONEOS_DEPLOYMENT_TARGET`.

`src-tauri/gen/apple` is generated and not committed. Settings are in `tauri.ios.conf.json`; the extension's target is `native/ios/extension.yml`.

## First run

What the code assumes and only a Mac or a device can show, likeliest failure first:

1. The Swift compiles, also with Tauri's plugin API and with the C header.
2. XcodeGen merges `extension.yml`: the app target is called `mastervpn-desktop_iOS`, keeps its own settings, embeds the extension and gets the entitlement.
3. `tauri ios build` leaves the extension's signing alone, and both have the same version.
4. The static library links into the extension with the listed system libraries.
5. The descriptor scan finds the `utun` after the settings are applied, its packets begin with the 4-byte family, and settings can be applied while the start is pending.
6. iOS accepts a profile as a start option, and keeps the domain and code of the extension's error.
7. Settings can be taken back and applied again in one session, and `cancelTunnelWithError(nil)` ends it.
8. IPv6 is blocked with the placeholder address, on Wi-Fi and on a cellular network.
9. The path monitor reports the network under the tunnel while it is up.
10. The extension stays under its memory limit during a fast download.
11. iOS delivers the app's messages while the start is pending (`connecting`); without that the app sees no answer to Connect.
12. A pending start that fails with an error ends the extension, and the app gets that error's code.
13. The app's directory is excluded from backups.
14. With SSTP, settings can be replaced while the session runs: iOS keeps the first ones until the second are in force, and the `utun` or its successor is found again.
15. `SecTrust` accepts a public server's certificate in the extension while the placeholder blocks, and refuses an unknown one.
16. The app switcher shows the cover, also when the app is left by its gesture.

## Known gaps

- Swift, Tauri's bridge and iOS copy a request on its way, and those copies of a profile are not wiped.
- Keychain items use the default accessibility: readable while the phone is unlocked, and part of an encrypted backup. The `keyring` crate offers no choice.
- iOS sends some of its own traffic outside any VPN, and closes no connection made before it. The app does not ask for `includeAllNetworks`.
- Until the settings are applied nothing is blocked; iOS shows "connecting".
- If iOS ends the extension, for its memory use for example, nothing blocks.
- iOS 15 does not tell the app why a start was refused or a session ended: a failure after the start just shows as disconnected.
- Items in the keychain may outlive the app when it is deleted.
- Screenshots and recordings can show a profile while it is pasted. iOS lets no app prevent a screenshot.
- The scan for the `utun` is not a public interface; WireGuard's app does the same.
- iOS opens only the app's own page in Settings, not its list of VPNs.

## Not built

Connecting on demand or from Settings, always-on VPN, protocols other than WireGuard and SSTP (their profiles can be imported and read, but not made), split DNS and domain rules, rules per app, a signed release.

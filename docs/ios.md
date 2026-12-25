# iOS app

In development and never run on a device or a simulator. CI compiles the Rust and the Swift, runs the Swift tests that need no iOS, and builds the unsigned app with its extension for the simulator. WireGuard, OpenVPN and SSTP, iOS 15 or later. App ID `app.mastervpn.mobile`, extension `app.mastervpn.mobile.tunnel`.

The window is the desktop app's. The controller is the desktops' too, with a phone's platform (`crates/service/src/mobile/`), and runs in a packet tunnel extension.

| Concern | Mechanism |
| --- | --- |
| WireGuard | [gotatun](https://crates.io/crates/gotatun) 0.11.0 (userspace) on the extension's `utun`, whose descriptor iOS keeps |
| OpenVPN | The desktops' engine, linked into the extension, as [on Android](android.md#openvpn) |
| SSTP | Our own [client](remote-access.md#sstp-client), as [on Android](android.md#sstp) but for [trust](#trust) |
| Addresses, routes, DNS, MTU | One `NEPacketTunnelNetworkSettings` (`TunnelPlan.swift`), with OpenVPN and SSTP a second one when the server has assigned an address; see [Address families](#address-families) |
| Guard | The settings: from the moment iOS applied them, the session's networks enter the `utun` or go nowhere. They stay between attempts |
| The engines' own packets | iOS keeps an extension's sockets out of its tunnel |
| Network changes | `NWPathMonitor` and `getifaddrs`, without the interfaces of VPNs (`UnderlyingNetwork.swift`); also each wake |
| Permission | iOS's own question when the app first saves its VPN configuration, before Connect is sent |
| Profiles and sign-ins | The app's keychain (`store/keychain.rs`, shared with macOS). The extension can read only the request left for [Connect On Demand](#connect-on-demand) |
| Logs | The controller's, in the extension's memory; they end with it |
| Backups | The app's directory, with the profiles' names, servers and networks, is left out (`phone/backups.rs`); for the keychain see [Known gaps](#known-gaps) |
| App switcher | Shows a blank window: it is covered while the app is not active (`WindowCover.swift`) |

## Process

| Process | Runs |
| --- | --- |
| App | Window, profile store, keychain, the Tauri plugin (`crates/mobile-plugin/ios`) |
| Extension | The controller (`libmastervpn_mobile.a`) and its host in Swift (`native/ios/Tunnel`) |

- The app sends the `Request` JSON of a desktop's socket with `sendProviderMessage` and gets the `Response` back. Only the containing app can.
- Connect starts the extension with the request as a start option. The app then asks for the status until the controller answers with a session. A start without a request is iOS's; see [Connect On Demand](#connect-on-demand).
- The saved VPN configuration holds the extension's identifier and the name MasterVPN. No app group exists.
- While no extension runs, the app answers Status, Logs and Disconnect as an idle controller does.
- The start is reported to iOS as complete only once the settings are in force, so iOS shows "connecting" until then. An attempt that fails before that fails the start.
- The extension ends itself as soon as its session is over or failed with nothing in force. A failed start waits up to 10 seconds for the app to read why; after that, and once the extension is gone, the app takes the reason from iOS, which tells it from iOS 16 on.
- While a failed session waits so, Connect is refused as on a desktop. The window offers "Clear failed attempt", a Disconnect, which ends the extension at once. A Connect that comes before it ended goes to the same extension, a later one starts another.
- A failed session whose settings iOS did not take back stays, and stays shown, until Disconnect.
- Disconnect that the extension does not answer, and a start that takes too long, end with `stopVPNTunnel`.
- `crates/mobile/include/mastervpn_mobile.h` is the interface between Swift and Rust (`crates/mobile/src/ios.rs`).

iOS ends an extension that uses more than about 50 MB. Rust's largest share is gotatun's packet buffers, 4 KiB each and at most 4000 kept (16 MB), made as traffic needs them. The runtime has two worker threads, and one more thread for each call that waits for iOS. OpenVPN adds its engine: a thread, OpenSSL and its own buffers. Whether all of it stays under the limit is not measured.

## Connect On Demand

With a profile chosen under **Connect On Demand** in Settings, the VPN configuration has `isOnDemandEnabled` and one rule, to connect on any network. iOS then starts the extension by itself when something needs the network, also from the VPN switch in its own settings, and passes no request. So the app leaves one in the keychain:

| Item (`app.mastervpn.on-demand`) | Written | Deleted |
| --- | --- | --- |
| `request`: the framed Connect the app would send, with the profile, its keys and its sign-in | By the app, when the choice, the profile, its sign-in, the lookup approval, the map or the DNS settings change, and at each start of the app | When it is turned off, when the profile would need the user, and before the profile is deleted |
| `sign-ins`: which sign-in was refused, and the attempts of the last hour | By both | When it is turned off, another profile is chosen, and before the profile is deleted |
| `paused`: the user wants no connection by iOS for now | By the app | As `sign-ins`, and with the next Connect |

- All are in the access group `app.mastervpn.mobile.shared`, which the app and the extension alone have. They can be read once the phone was unlocked after a restart (`AfterFirstUnlockThisDeviceOnly`), are not synced, and open on no other device.
- The group's name with its team is in both `Info.plist`s. In an unsigned build it has no team; then nothing is stored, choosing a profile fails, and a start by iOS fails with that reason.
- The extension reads the request, counts an attempt and connects (`crates/mobile/src/on_demand.rs`). Without a request, or with a keychain it cannot read, the start fails and nothing is contacted.
- **A refused sign-in** is noted by the extension, whoever connected. iOS goes on starting it, and each such start fails at once with the same code until the user connects, edits the profile, saves another sign-in, or chooses the profile after another or none. So is a question that only the user can answer, in a session that iOS started. Refusals and attempts follow the desktop's rules (`crates/core/src/auto_connect.rs`).
- **After any other failure** of a session that iOS started and that never connected, the extension ends, and with it the block, so that iOS starts it again. Such a start fails at once until 30 s, 2 min or 5 min have passed since the last attempt. After a refused certificate the extension stays until another network. A session that had connected stays blocked until the user acts.
- **Disconnect** in the app first turns Connect On Demand off in iOS, which would otherwise connect again at once. Settings shows it as **Paused**, as it does when the user turned it off in iOS. It stays so through changes to the profile, until the next Connect that the controller accepts, another choice of profile, or the switch in iOS's settings.
- After an update of the app that changes the request's format, a start by iOS is refused until the app was opened once.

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

If the session has DNS servers, every name goes to them. [Name rules, resolvers and Block app DNS](android.md#names) are Android's only: the window says so, and the controller refuses them.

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

The extension always has OpenVPN. For the app to offer it, build the engine before the app, and the app with the feature. Never run on a Mac so far:

```sh
../../packaging/mobile/build-openvpn.sh ios-sim    # for a device: ios
npx tauri ios build --debug --target aarch64-sim --features openvpn-native
```

`build-library.sh` builds the engine for the extension's target each time, which needs CMake and does only what is not up to date. The feature is for the app itself, which says what the extension can run while no extension does; its library needs the engine too, hence the first line. A release must start from an empty `target/openvpn-mobile`.

`xcodebuild` alone cannot build the app: its build script asks the Tauri command that started it for options. `swift test --package-path native/ios`, from the repository's root, tests the Swift that needs no iOS.

Cargo commands build for iOS 15 too: `.cargo/config.toml` sets `IPHONEOS_DEPLOYMENT_TARGET`.

`src-tauri/gen/apple` is generated and not committed. Settings are in `tauri.ios.conf.json`; the extension's target is `native/ios/extension.yml`.

## First run

What the code assumes and only a Mac or a device can show, likeliest failure first:

1. The Swift compiles, also with Tauri's plugin API and with the C header.
2. XcodeGen merges `extension.yml`: the app target is called `mastervpn-desktop_iOS`, keeps its own settings, embeds the extension and gets the entitlements.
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
17. `$(AppIdentifierPrefix)` is filled in in both `Info.plist`s and both lists of entitlements, the app's profiles stay in its own group, and the extension reads what the app stored, also while the phone is locked.
18. iOS starts the extension on demand without a request, and saving `isOnDemandEnabled` while the VPN starts or runs does not end it.
19. After Disconnect iOS does not connect again, and after an extension that ended itself with an error it does.
20. What apps can reach while iOS starts an extension that fails at once, again and again.
21. `build-openvpn.sh` builds OpenSSL, LZ4 and the adapter for iOS, and both the app and the extension link them with the system's C++ library.
22. The OpenVPN engine's sockets stay outside the tunnel, and the extension stays under its memory limit with it.

## Known gaps

- Tauri's bridge and iOS copy a request on its way and for the keychain, and those copies of a profile are not wiped.
- Between the attempts of Connect On Demand nothing of a session that never connected blocks.
- Keychain items use the default accessibility: readable while the phone is unlocked, and part of an encrypted backup. The `keyring` crate offers no choice.
- iOS sends some of its own traffic outside any VPN, and closes no connection made before it. The app does not ask for `includeAllNetworks`.
- Until the settings are applied nothing is blocked; iOS shows "connecting".
- If iOS ends the extension, for its memory use for example, nothing blocks.
- iOS 15 does not tell the app why a start was refused or a session ended: a failure after the start just shows as disconnected.
- Items in the keychain may outlive the app when it is deleted. The next installation deletes those of Connect On Demand at its first start.
- An encrypted backup may contain the items of Connect On Demand; only the same device can open them.
- Screenshots and recordings can show a profile while it is pasted. iOS lets no app prevent a screenshot.
- The scan for the `utun` is not a public interface; WireGuard's app does the same.
- iOS opens only the app's own page in Settings, not its list of VPNs.

## Not built

IKEv2: iOS's own client does not tell the app whether the server proved itself, nor which routes and DNS servers are in force.

Always-on VPN (iOS has it for managed devices only), trusted networks for Connect On Demand, protocols other than WireGuard, OpenVPN and SSTP (their profiles can be imported and read, but not made), sign-ins at a web page, split DNS and domain rules, rules per app, a signed release.

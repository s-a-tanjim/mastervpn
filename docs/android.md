# Android app

In development and never run on a device: it builds, and its parts that need no Android are tested. WireGuard only, Android 10 (API 29) or later. App ID `app.mastervpn.mobile`.

The app, its window and the VPN controller are one process. The window is the desktop app's; the controller is the desktops' too, with a phone's platform (`crates/service/src/mobile/`) in place of root's tools.

| Concern | Mechanism |
| --- | --- |
| WireGuard | [gotatun](https://crates.io/crates/gotatun) 0.11.0 (userspace) on the TUN that `VpnService` hands over |
| Addresses, routes, DNS, MTU | One `VpnService.Builder` declaration per session (`TunnelPlan.kt`); see [Address families](#address-families) |
| Apps with their own exit | The builder's list of allowed or of disallowed apps (`Apps.kt`); see [Apps](#apps) |
| Guard | The TUN: from `establish` on, the session's networks enter it or go nowhere. It stays open between attempts |
| WireGuard's own packets | `VpnService.protect` on each UDP socket before its first datagram |
| Network changes | `ConnectivityManager` callback for the networks under the VPN (`Networks.kt`) |
| Permission | Android's own question, before Connect is sent; without it nothing is sent |
| Profiles and sign-ins | Files in the app's directory, AES-256-GCM with a key that the Android Keystore made and keeps, in StrongBox where there is one (`Vault.kt`) |
| QR code of a profile | A photo by the system's camera app, read in the window (`qr-image.ts`) and deleted (`Photos.kt`); see [QR code](#qr-code) |
| Loss of the WebView's renderer | Costs the window, not the VPN (`LostRenderer.kt`); see [Process](#process) |
| Backups | Off, also from device to device |
| Screenshots, recordings, recent apps | Show nothing of the window (`FLAG_SECURE`, `ProcessStart.kt`) |
| Notification | "Connecting" or "Connected", never a profile, server or address |
| Logs | The controller's, in memory. Its records, which carry no secret, and what else the app prints also go to logcat |

## Process

- `crates/mobile` (`mastervpn-mobile`) starts the one controller of the process on a runtime of its own and holds the JNI side. It does not know Tauri.
- `crates/mobile-plugin` (`tauri-plugin-mastervpn`) has all Kotlin, as a Gradle module that Tauri adds to the app. The plugin itself does what needs a window: the VPN question, the notification question and the system's VPN settings. The WebView can call none of it.
- `NativeBridge` is the only class with calls in either direction.
- `MasterVpnService` is a foreground service while a session holds a TUN. Closing the window leaves it and the process running; opening the app again makes a new window in that process.
- When the WebView's renderer crashes or Android ends it, a visible window is rebuilt in place, and a hidden one when the user comes back to it. One that loses its renderer within a minute of a rebuild is closed; opening the app makes a new one.
- Rust sends a hidden window no events of its own; it learns of a change when it is shown again.
- When the user turns the VPN off in the system's settings or starts another VPN, the session ends.
- The app reads the controller's status every 2 seconds while it has a window or a session, otherwise not at all.
- Settings shows "Always-on VPN" and "Block connections without VPN" while the VPN runs, the only time Android tells them, and opens the system's page to change them.
- After Android has ended the process nothing reconnects. An always-on VPN is started by Android without a session and stops at once; "Block connections without VPN" then keeps blocking.

## Address families

Android blocks an address family that a VPN names nothing of, unless the VPN lets it pass. For each family of a session:

| The session | Its packets |
| --- | --- |
| carries some of it | The carried networks go through the tunnel, the blocked ones into the TUN, where the controller drops them, and the rest outside |
| only blocks some of it | All of it is blocked, by Android |
| names nothing of it | All of it stays outside (`allowFamily`) |

IPv6 through the tunnel needs an MTU of 1280 or more; Connect fails with less.

## Apps

The apps of the [routing map](routing-map.md#apps), 1 to 64 packages, are part of the session's one declaration. Android gives a VPN to a list of apps or to all but a list:

| Everything else | The chosen apps | Builder |
| --- | --- | --- |
| Tunnel | Outside the VPN | `addDisallowedApplication` |
| Direct | Alone in the VPN, with the profile's own routing; what that does not carry is blocked for them | `addAllowedApplication` |

- With the apps alone in the VPN no destination can be wired to the tunnel, as other apps have none. The controller refuses destinations then.
- An app that is not installed is left out. If none of the apps alone in the VPN is left, Connect fails (`appsMissing`), as an empty list would mean every app.
- MasterVPN is not in the list of apps and never named. With the apps alone in the VPN it is outside, else inside like any other app; its WireGuard sockets are protected either way.
- The list offers apps with a launcher icon, which the manifest's `<queries>` makes visible; the app has no `QUERY_ALL_PACKAGES`.
- A changed list applies from the next connection. So does an app installed or reinstalled during one: Android turns packages into user IDs when the VPN starts. Apps that share a user ID go together.
- An app's DNS goes where the app goes.
- "Block connections without VPN" also blocks apps outside the VPN.

## QR code

**Scan QR code** in the import dialog is a file input with `capture`: Android's camera app takes the photo, so the app has no camera permission. **Choose files** takes an image that is there already. The window reduces the image to at most 1600 pixels a side and reads it with [qr](dependencies.md#frontend); the text then goes the way of a pasted profile.

wry has the camera app write to `Android/data/app.mastervpn.mobile/files/Pictures` and leaves the file there. The app deletes everything in that directory as soon as the image is read, when the dialog closes, and when a window opens. The manifest's `<queries>` names the camera intent, as wry looks for a camera app first; without one, Android's file picker opens.

## Build

Needs the [Android prerequisites](development.md#prerequisites).

```sh
scripts/android/build.sh --debug --apk --target aarch64 --target x86_64
(cd apps/desktop/src-tauri/gen/android && ./gradlew :tauri-plugin-mastervpn:testDebugUnitTest :tauri-plugin-mastervpn:lintDebug)
```

The release build has no signature, so Android does not install it:

```sh
scripts/android/build.sh --apk --target aarch64
```

It is not debuggable, allows no cleartext traffic, and R8 shrinks and renames its Kotlin. Rust and Tauri find classes and methods by name; the rules that keep those are in `crates/mobile-plugin/android/consumer-rules.pro`, Tauri's and wry's. CI does not build it.

`apps/desktop/src-tauri/gen/android` is generated and not committed: the script makes it when it is missing and gives it the icon that `android-icon.json` describes. Delete it after a change of the app ID. Settings are in `tauri.android.conf.json`.

The script pins what Gradle downloads: Gradle itself, and each plugin and library by the SHA-256 in `scripts/android/verification-metadata.xml`. One that differs or is not listed fails the build. After an update of Tauri, a plugin or a library, write the file again and review the difference:

```sh
scripts/android/pin-dependencies.sh
```

The list has the Android build tool of Linux on x86-64, so the app builds only there.

## Known gaps

- The process ends if the user closes a window in the instant in which it is being opened: wry then looks for an activity that is gone (`InnerWebView::new` in wry 0.57.4). A script for a destroyed window is dropped.
- wry asks the WebView for its version when the app starts, and panics if Android's main thread answers only after 10 seconds. No session exists yet.
- The end of the process, by a panic, for memory or by a force-stop, ends the TUN. Without "Block connections without VPN" traffic then goes outside.
- `protect` and the settings in force are what Android answered to the app's calls and `onRevoke`; Android has no query for them.
- The copies of a key that `NativeBridge` makes are wiped. The Keystore's cipher may keep others, and an imported profile crosses the WebView's bridge as a Java `String`, which nothing can wipe.
- The camera app sees the photo of a QR code, and some keep a copy of their own in the gallery or a cloud. Until the photo is deleted, Android 10 lets apps with the storage permission read it.
- An image from **Choose files** belongs to the user and is not deleted.
- The checksums of the Gradle plugins and libraries are those of the first download. No signature of theirs is checked.

## Not built

Other protocols (their profiles can be imported and read), split DNS and domain rules, auto-connect, connecting from always-on VPN, a release signature.

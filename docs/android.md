# Android app

WireGuard, OpenVPN, SSTP, [names](#names) and [apps with their own exit](#apps) pass their tests on a 64-bit phone with Android 17 and a 32-bit one with Android 10. Names and apps ran with WireGuard only. IKEv2 passes on the 64-bit one: a connection with a password, a wrong password and a key exchange group that the client does not begin with. Needed for WireGuard, OpenVPN and SSTP: Android 10 (API 29) or later, on 64-bit and 32-bit (ARMv7) phones; IKEv2, Android 14 or later. App ID `app.pyxis.mobile`.

The app, its window and the VPN controller are one process. The window is the desktop app's; the controller is the desktops' too, with a phone's platform (`crates/service/src/mobile/`) in place of root's tools.

| Concern | Mechanism |
| --- | --- |
| WireGuard | [gotatun](https://crates.io/crates/gotatun) 0.11.0 (userspace) on the TUN that `VpnService` hands over |
| OpenVPN | The desktops' [engine](linux-controller.md#openvpn-engine), built for phones and linked into the app; see [OpenVPN](#openvpn) |
| SSTP | Our own [client](remote-access.md#sstp-client); see [SSTP](#sstp) |
| IKEv2 | Android's own client, outside the app and without the guard below; see [IKEv2](#ikev2) |
| Addresses, routes, DNS, MTU | One `VpnService.Builder` declaration (`TunnelPlan.kt`), with OpenVPN and SSTP a second one when the server has assigned an address; see [Address families](#address-families) |
| Apps with their own exit | The builder's list of allowed or of disallowed apps (`Apps.kt`); see [Apps](#apps) |
| Names and lookups | The desktops' DNS forwarder behind an address inside the TUN, only for sessions that need it; see [Names](#names) |
| Guard | The TUN: from `establish` on, the session's networks enter it or go nowhere. It stays open between attempts |
| The engines' own packets | `VpnService.protect` on each socket before its first datagram or its connection |
| Network changes | `ConnectivityManager` callback for the networks under the VPN (`Networks.kt`) |
| Permission | Android's own question, before Connect is sent; without it nothing is sent |
| Profiles and sign-ins | Files in the app's directory, AES-256-GCM with a key that the Android Keystore made and keeps, in StrongBox where there is one (`Vault.kt`) |
| QR code of a profile | A photo by the system's camera app, read in the window (`qr-image.ts`) and deleted (`Photos.kt`); see [QR code](#qr-code) |
| Loss of the WebView's renderer | Costs the window, not the VPN (`LostRenderer.kt`); see [Process](#process) |
| Status bar, navigation bar, cutout | The page is drawn under them and leaves the room that `ScreenEdges.kt` measures. The keyboard makes the page shorter |
| Backups | Off, also from device to device |
| Screenshots, recordings, recent apps | Show nothing of the window (`FLAG_SECURE`, `ProcessStart.kt`) |
| Notification | "Connecting", "Connected" or "Not connected", never a profile, server or address |
| Logs | The controller's, in memory. Its records, which carry no secret, and what else the app prints also go to logcat |

## Process

- `crates/mobile` (`pyxis-mobile`) starts the one controller of the process on a runtime of its own and holds the JNI side. It does not know Tauri.
- `crates/mobile-plugin` (`tauri-plugin-pyxis`) has all Kotlin, as a Gradle module that Tauri adds to the app. The plugin itself does what needs a window: the VPN question, the questions for notifications and the local network, the system's VPN settings and its page of this app. The WebView can call none of it.
- `NativeBridge` is the only class with calls in either direction.
- `PyxisService` is a foreground service while a session holds a TUN or Android wants an [always-on VPN](#always-on-vpn). Closing the window leaves it and the process running; opening the app again makes a new window in that process.
- When the WebView's renderer crashes or Android ends it, a visible window is rebuilt in place, and a hidden one when the user comes back to it. One that loses its renderer within a minute of a rebuild is closed; opening the app makes a new one.
- Rust sends a hidden window no events of its own; it learns of a change when it is shown again.
- When the user turns the VPN off in the system's settings or starts another VPN, the session ends.
- The app reads the controller's status every 2 seconds while it has a window or a session, otherwise not at all.
- Settings shows "Always-on VPN" and "Block connections without VPN" while the VPN runs, the only time Android tells them, and opens the system's page to change them.
- After Android has ended the process only an always-on VPN connects again.

## Always-on VPN

When Pyxis is Android's always-on VPN, Android starts `PyxisService` by itself: at the first unlock after a restart, after an update of the app, and when the user turns the setting on. The app asks for no start at boot. Settings has the **Always-on profile**, with its traffic, local network access and lookup approval, which connects then.

- **Which start it is:** the app's own starts carry an action of the app's. Any other is Android's, as no other app can start the service.
- **Without a window:** `ProcessStart` has the context, the service loads the Rust library, and `phone/system_start.rs` opens the profiles, which a window opened later shares, and starts the controller.
- **The request** is the window's: only it knows the routing map. It leaves the request, without the sign-in, in `profiles.db` when the choice, the profile, the map or the DNS settings change (`use-system-start.ts`). One made for an earlier revision of the profile is not used.
- **The rules** for refusals, retries and the attempts in an hour are the desktop's (`crates/core/src/auto_connect.rs`). A refused sign-in is remembered, whoever connected, until the user connects, edits the profile, saves another sign-in, or chooses the profile after another or none.
- **When only the user can help** (no profile, no saved password, a one-time code, no lookup approval, a map that no longer fits, a refused sign-in) the service stops and its notification stays: "Not connected". Tapping it opens the app. After failed attempts the service waits for another network, with the same notification.
- **A session of the user's** is never replaced, and one that Android started is shown like any other when the app opens.

Disconnect in the app ends the session and stops the service. Pyxis does not connect again by itself; Android starts the service again by its own rules, which its documentation does not give for this case. Until then [Android](https://developer.android.com/develop/connectivity/vpn#always-on) shows a notification of its own that cannot be dismissed, and

| "Block connections without VPN" | Traffic after Disconnect |
| --- | --- |
| off | goes outside the VPN |
| on | is blocked |

To stop it for good, turn the always-on VPN off in the system's settings.

## SSTP

The server assigns the address only once it is reached, and until then the session's networks have to be blocked. So `crates/service/src/mobile/sstp.rs` establishes twice:

1. A placeholder: the plan's routes and blocked networks, the address `192.0.0.8`, which is also the DNS server and answers nothing, and an MTU of 1280. The session is shown as blocking.
2. The TCP connection, on a socket that the system has protected. A refusal fails the attempt with nothing sent.
3. When PPP is up, the negotiated address, DNS servers and MTU. Only after the system reports them in force do packets pass.

- **Packets** go between the TUN and the client's socket pair through `mobile/pump.rs`. To the server go only those for the session's networks, and from it come only those for the session's address.
- **Retries** keep what is in force and establish again only if the server assigns something else. When the device gets another IPv4 address, the call is made again at once.
- **If the negotiated settings are refused**, the session fails. It is shown as blocking while the system still has the earlier ones, else as off and in need of a cleanup.
- **Trust:** the authorities of Android's own store (`AndroidCAStore`, `Authorities.kt`), without the ones the user turned off and without the ones the user or an administrator added. A profile's own CA or certificate replaces them, as on [Linux](remote-access.md#profiles).
- The server needs an IPv4 address and the device an IPv4 network: an IPv6-only network with NAT64 is not enough.

## OpenVPN

The server assigns the address here too, so the session starts behind the placeholder of [SSTP](#sstp) and its packets take the same filtered way (`crates/service/src/mobile/openvpn.rs`). The differences:

- **The engine** offers each socket before it connects it, also one for a retry or for a proxy's sign-in. Rust borrows it, has the system protect it, and only then lets the engine go on. A refusal ends the attempt with nothing sent.
- **The settings** the server pushes are checked as on a desktop: the user's selection is the only source of routes. The address, DNS servers, search domains and MTU come from the server. A server that assigns no DNS server the tunnel carries, or that has networks go outside it, is refused.
- **The engine never holds the TUN.** It gets one end of a socket pair once the system reports the pushed settings in force, and is ended before the pump that empties the pair.
- **Retries** use a new engine and a new connection, and end as on a desktop: a refused sign-in is final. When the device loses the address it connected from, it connects again at once.
- **Sign-in:** username and password, a profile's own challenge, and codes the server asks for. A sign-in at a web page needs a way out of the VPN for the browser, which a phone does not have: such profiles are refused.
- **At a start by Android** a profile with a challenge is not offered. One whose server asks for a code blocks until the user opens the app and answers, or the question expires, which counts as a refused sign-in. Android's next start then connects nothing until the user does, also if the process ended before the answer.

A build without the engine shows OpenVPN as "Not in this build".

## IKEv2

Android's own client (`VpnManager`) runs the session, from a profile the app hands it for that session (`mobile/ikev2.rs`, `SystemVpn.kt`). Its packets, keys and routes never reach the app, so the session has **no traffic protection**: it shows "Protection off" and no traffic figures. The protocol needs Android 14 and a device with IPsec tunnels, else it is tagged "Needs Android 14" or "Not on this device". On Android 13 the end of a session beside an always-on VPN leaves the app without any VPN.

- **Connected** is shown while Android says so for this session and its VPN network carries every selected network, leaves the other family out or refuses it, and has a DNS server that a carried network holds. A server that grants less, or no such DNS server, fails the session. The first connection has 45 seconds.
- **A lost connection** is Android's to repair and shown as "Reconnecting". A final error, or the VPN turned off in the system's settings, ends the session.
- **The server** is the address found at Connect; Android gets the name only as the identity that the server must prove. It proves it with a certificate or with the pre-shared key. If the profile has a CA, only that one vouches for the certificate. Without one Android's client trusts every authority on the device, those that the user or an administrator added included; the app can take none out, so Connect is refused while there is an added one (`serverAuthorityNeeded`). One added during a session counts from its next sign-in. With a key and no client identity in the profile, the client names itself by the device's address.
- **The profile**, with the password or key, is stopped and then deleted on Disconnect, after a failure and before the app deletes the connection, which waits until the session is gone and is refused otherwise. One that does not stop stays, as an unfinished cleanup that no other session connects beside: Android turns its always-on VPN off when a running one is deleted. If the app's process ends, the session goes on, and Android keeps the profile. When the user opens the app it shows the session as failed until Disconnect, or removes it at once if it is over or its record cannot be read. If Android tells of a final error before that, the app removes it without being opened.
- **Android's events** reach `VpnEventService`, which is not exported. Its filter names the category of each, without which Android does not find it. Those of another session are dropped.
- **Not beside another session** of the app, and not while Pyxis is Android's always-on VPN; it is not offered as the always-on profile either. Android tells of its setting only while a VPN runs. If it was on when the app last learned of it, Connect is refused once, before Android gets the profile; the next one finds out whether the user has turned it off, and a session that finds it on ends.

Refused with a reason:

| What | Why |
| --- | --- |
| Client certificate, more than one CA, DNS servers, legacy algorithms, ECP groups, an MTU below 1280 | Not taken by Android's client, or not used by Pyxis |
| A server identity that is neither name nor address | Cannot be given exactly |
| Apps, names, resolvers and Block app DNS of the routing map | They need the app's own TUN |
| Networks that need more than 16 address ranges | Servers take few |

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
| Direct | Alone in the VPN, with the profile's own routing, for OpenVPN and SSTP all IPv4; what that does not carry is blocked for them | `addAllowedApplication` |

- With the apps alone in the VPN no destination can be wired to the tunnel, as other apps have none. The controller refuses destinations then.
- An app that is not installed is left out, and so is one that Android does not show to Pyxis, for example since an update took its launcher icon away: the rule does not reach it. Diagnostics says how many were left out. If none of the apps alone in the VPN is left, Connect fails (`appsMissing`), as an empty list would mean every app.
- Pyxis is not in the list of apps, a request that names it is refused, and Android is never given it. With the apps alone in the VPN it is outside, else inside like any other app; its engines' sockets are protected either way.
- The list offers apps with a launcher icon, which the manifest's `<queries>` makes visible; the app has no `QUERY_ALL_PACKAGES`. An icon is read when its row comes into view, and drawn as a PNG of 96 pixels.
- A changed list applies from the next connection. So does an app installed or reinstalled during one: Android turns packages into user IDs when the VPN starts. Apps that share a user ID go together.
- An app's DNS goes where the app goes.
- "Block connections without VPN" also blocks apps outside the VPN.

## Names

Hostnames on the [routing map](routing-map.md), this network's DNS, added resolvers and Block app DNS work with WireGuard, OpenVPN and SSTP (`crates/service/src/mobile/names.rs`). Android fixes a VPN's routes when it is established, so an address that a name resolves to later cannot get a route. Instead:

1. The session declares one DNS server, `198.18.0.1` (`fdb3:5c1e:9a47:1::1` where the tunnel has no IPv4 address), and routes that address's range: `198.18.0.0/15`, and `fdb3:5c1e:9a47:1::/64` where the tunnel has IPv6.
2. The controller reads the queries from the TUN and answers them with the desktops' [forwarder](ARCHITECTURE.md#7-dns-and-domain-rules). A lookup through the tunnel is a packet it gives to the engine. One around the tunnel uses a socket that Android has protected and tied to the network the server belongs to; when the device leaves that network its servers are forgotten at once.
3. An app is told an address of the range for each address of a tunnel name, with a TTL of at most 60 s. In packets to it the controller puts the real address, and in those from the real one the address the app knows. An address that no tunnel route can hold (loopback, link-local, IPv4 written as IPv6) is not told for a tunnel name.

- **A session that needs none of this** has the VPN's own DNS servers and no such range. Block app DNS starts off, and names that go direct are looked up by the VPN until something is wired to **This network's DNS**.
- **Direct names** work only while everything else goes direct. With a full tunnel the map says so and Connect is refused.
- **Apps alone in the VPN** use its DNS, with or without Block app DNS.
- **Private DNS** with a provider's hostname refuses such a session, and ends one if it is turned on later, blocked (`privateDns`). So does an Android that does not tell of its networks. "Automatic" is no obstacle: TCP to the resolver is reset, so Android should ask on port 53.
- **A network inside a range**, the device's, the profile's or one on the map, refuses the session. One that the device joins during a session blocks it until the device is on another.
- An address keeps its translation until the session ends, also over retries. If a later attempt's tunnel has nothing of its family, the family's range stays routed and packets to it are dropped. Between attempts lookups are not answered.

## QR code

**Scan QR code** in the import dialog is a file input with `capture`: Android's camera app takes the photo, so the app has no camera permission. **Choose files** takes an image that is there already. The window reduces the image to at most 1600 pixels a side and reads it with [qr](dependencies.md#frontend); the text then goes the way of a pasted profile.

wry has the camera app write to `Android/data/app.pyxis.mobile/files/Pictures` and leaves the file there. The app deletes everything in that directory as soon as the image is read, when the dialog closes, and when a window opens. The manifest's `<queries>` names the camera intent, as wry looks for a camera app first; without one, Android's file picker opens.

## Build

Needs the [Android prerequisites](development.md#prerequisites), and CMake for the OpenVPN engine.

```sh
scripts/android/build.sh --debug --apk --target aarch64 --target armv7 --target x86_64
(cd apps/desktop/src-tauri/gen/android && ./gradlew :tauri-plugin-pyxis:testDebugUnitTest :tauri-plugin-pyxis:lintDebug :app:lintArm64Debug -x :app:rustBuildArm64Debug)
```

The release build has no signature, so Android does not install it:

```sh
scripts/android/build.sh --apk --target aarch64
```

The script first builds the OpenVPN engine for each target with [`build-openvpn.sh`](../packaging/mobile/build-openvpn.sh), under `target/openvpn-mobile`: OpenSSL, LZ4 and Asio from the vcpkg commit of the desktops' builds, once, and the adapter around them. It is linked statically into the app's one library with the feature `openvpn-native`, and adds 8.6 MB to the debug app for arm64. Without a target the script builds `aarch64`, `armv7` (32-bit phones) and `x86_64`; the app is for no other. CI builds the app for `aarch64` alone; for `armv7` it builds the engine and checks the Rust code. A release must start from an empty `target/openvpn-mobile`, as what is there already is only checked in part. OpenSSL's directories (`ENGINESDIR`, `MODULESDIR`) in the library hold the build's path; nothing uses them. CI checks that the app's library exports only `Java_` and `JNI_` functions and needs none outside the system.

The release build is not debuggable, allows no cleartext traffic, and R8 shrinks and renames its Kotlin. Rust and Tauri find classes and methods by name; the rules that keep those are in `crates/mobile-plugin/android/consumer-rules.pro`, Tauri's and wry's. CI does not build it.

`apps/desktop/src-tauri/gen/android` is generated and not committed: the script makes it when it is missing and gives it the icon that `android-icon.json` describes. The app is not offered to televisions: the script takes Tauri's entries for them out of the manifest. Delete it after a change of the app ID. Settings are in `tauri.android.conf.json`.

The script pins what Gradle downloads: Gradle itself, and each plugin and library by the SHA-256 in `scripts/android/verification-metadata.xml`. One that differs or is not listed fails the build. After an update of Tauri, a plugin or a library, write the file again and review the difference:

```sh
scripts/android/pin-dependencies.sh
```

The list has the Android build tool of Linux on x86-64, so the app builds only there.

## Smoke test

[`smoke.py`](../scripts/android/smoke.py) drives the debug app through its own window, on a running emulator or a phone over USB, against a WireGuard server on this computer that needs no root. It has passed on an emulator with Android 14 and WebView 113, on a 32-bit phone with Android 10 and on a 64-bit one with Android 17. Its parts are tested without one, against a stand-in for `adb` and the built window in Chromium.

```sh
scripts/android/build.sh --debug --apk --target x86_64    # aarch64 for a phone, armv7 for a 32-bit one
cargo build -p pyxis-service --features mobile --example smoke_peer --locked
python3 scripts/android/smoke.py --names --private-dns
```

It needs `adb` on `PATH` or `ANDROID_HOME`, and an image of Android 10 to 16 with a current WebView and the system's VPN dialog, which the automated test images (ATD) may lack; API 34 is a good first choice. The app takes about two minutes to notice a lost server. The test fails unless all of this holds:

| Stage | Checked |
| --- | --- |
| Start | The window is drawn, its controller answers, and the process stays |
| Connect | The pasted profile connects and shows "Protection on". Android's VPN has the profile's address, DNS server, MTU and routes. The server answers the device |
| Blocking | A connection to this computer goes into the tunnel, and IPv6 nowhere |
| Lost server | The app reconnects by itself, and until then nothing leaves outside |
| Disconnect, and the system's own "Disconnect" | The VPN is gone, the app shows no session, and the network works again |
| `--names` | The saved routing map is still there after the process was ended right after it. A name resolves to an address of `198.18.0.0/15`, which leads to the real one |
| `--private-dns` | A session with a name is refused while Private DNS names a provider |

- **What it changes** it puts back, also after a failure or Ctrl+C; `--help` has the list. An app that was installed before stays, with its profiles.
- **After a failure** it prints a directory with its log, the app's logcat, page and status. A screenshot of the device shows the app black (`FLAG_SECURE`).
- **A phone** needs `--host-address` with this computer's address in a network that both are in, and a firewall that lets the printed ports in. It must stay unlocked. If it asks its user about each installation, install the APK once and pass `--installed`.
- **Android 17** reaches this computer, which is in its local network, only with `ACCESS_LOCAL_NETWORK` ([Known gaps](#known-gaps)). The test grants it; a build that does not ask for it is refused.
- **IPv6 outside the tunnel** is checked only while the emulator has a route for it. The Private DNS stage takes that route away, so restart the emulator before the next run, or the check says `[SKIP]`.
- **Not covered:** apps with their own exit, OpenVPN, SSTP, IKEv2, always-on VPN and a change of network.

A run that passes is evidence for judging MOB-2 to MOB-5, AND-4, AND-5, and with the options AND-20 and AND-21 of the [security checklist](security-checklist.md) again.

## Known gaps

- The process ends if the user closes a window in the instant in which it is being opened: wry then looks for an activity that is gone (`InnerWebView::new` in wry 0.57.4). A script for a destroyed window is dropped.
- wry asks the WebView for its version when the app starts, and panics if Android's main thread answers only after 10 seconds. No session exists yet.
- At a start by Android, traffic is held back only by "Block connections without VPN" until the session has its TUN.
- The end of the process, by a panic, for memory or by a force-stop, ends the TUN. Without "Block connections without VPN" traffic then goes outside.
- From Android 17 on the app reaches the [local network](https://developer.android.com/privacy-and-security/local-network-permission) only with the permission `ACCESS_LOCAL_NETWORK`, which it asks for at Connect. If the user refuses, Connect to a server in a private network that the phone is attached to is refused (`localNetworkDenied`), and Home leads to the app's page in Android's settings. Left out, as the app cannot tell: a private address beyond that network, which ends as `peerUnreachable`, and IKEv2, whose client is Android's own (`UNVERIFIED`).
- `protect` and the settings in force are what Android answered to the app's calls and `onRevoke`; Android has no query for them.
- The copies of a key that `NativeBridge` makes are wiped. The Keystore's cipher may keep others, and an imported profile crosses the WebView's bridge as a Java `String`, which nothing can wipe.
- The camera app sees the photo of a QR code, and some keep a copy of their own in the gallery or a cloud. Until the photo is deleted, Android 10 lets apps with the storage permission read it.
- An image from **Choose files** belongs to the user and is not deleted.
- The checksums of the Gradle plugins and libraries are those of the first download. No signature of theirs is checked.

- An [IKEv2](#ikev2) session blocks nothing while it connects, and after a final error traffic goes outside at once. Anyone on the network path can cause such an error: the answers that begin a connection prove nothing. "Block connections without VPN" cannot be combined with IKEv2, as it needs the always-on VPN.
- Android's IKEv2 client begins with Curve25519 and does not try again when the server asks for another group (seen on Android 17), so a server that takes only MODP 2048 cannot be reached. Nor does it ask for the server's certificate: strongSwan needs `send_cert = always`.
- An always-on VPN that the user turns on during an IKEv2 session ends that session at the next look at it.
- With a provider in Private DNS, lookups during an IKEv2 session go to that provider, for a split selection outside the tunnel.
- Clearing the app's data deletes its record of an IKEv2 session. What Android then keeps of the profile and its sign-in is `UNVERIFIED`.
- Android reports a refused IKEv2 sign-in and a certificate it did not accept with the same code. The app says that it was one of the two.
- An IKEv2 session for IPv4 networks only blocks all IPv6, also with a split selection.
- Android takes the IKEv2 password only as a Java `String`, which nothing can wipe, and keeps the profile in its own store for the session.
- With [names](#names), an app that asks a DNS server of its own is not caught: outside the tunnel unless the session carries that server's address. Nor is an address that an app knew before.
- The resolver answers over UDP only. An answer that does not fit loses addresses, or fails.
- At most 64 lookups are worked on at a time; one app can use them all up, and those of others then fail.
- After Disconnect, or the end of the process, a translated address that an app still holds leads outside. No host on the Internet has it, but a hostile local network can answer there. Its TTL is at most 60 s, which apps may ignore.
- A browser that guards local networks (Chrome's Local Network Access) may take a translated address for a local one and ask the user.

## Not built

IKEv2 with a client certificate or in the app's own TUN, protocols other than WireGuard, OpenVPN, SSTP and IKEv2 (their profiles can be imported and read, but not made), sign-ins at a web page, direct names in a full tunnel, replacements for the DNS servers a server assigns, trusted networks for the always-on profile (their names need the location permission), a release signature.

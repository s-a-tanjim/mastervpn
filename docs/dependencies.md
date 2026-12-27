# Dependency inventories

[`scripts/dependency_inventory.py`](../scripts/dependency_inventory.py) writes CycloneDX 1.5 inventories of build inputs. It needs Python 3.11+ and the cached Cargo/npm dependencies, runs offline and does not run build scripts.

```sh
python3 scripts/test_dependency_inventory.py
python3 scripts/dependency_inventory.py controller target/dependency-inventories/controller.cdx.json
python3 scripts/dependency_inventory.py desktop target/dependency-inventories/desktop.cdx.json
python3 scripts/dependency_inventory.py frontend target/dependency-inventories/frontend.cdx.json
python3 scripts/dependency_inventory.py openvpn target/dependency-inventories/openvpn.cdx.json
```

Output paths must be new; existing files are refused. Output is sorted and repeatable for the same inputs and tools. Rust inventories use the host triple unless `--target` is given. CI generates all four on Linux and does not publish them.

| Inventory | Source | Scope |
| --- | --- | --- |
| Controller | `mastervpn-service`, workspace `Cargo.lock` | Normal and build dependencies for the target |
| Desktop | `mastervpn-desktop`, workspace `Cargo.lock` | Native Rust side only |
| Frontend | npm lockfile SBOM | Includes development packages, not only shipped JavaScript |
| OpenVPN | `experiments/openvpn/Cargo.lock` and the pinned Core archive | Native libraries inside Core are not listed |

`fuzz/Cargo.lock` has no inventory: it adds `libfuzzer-sys` 0.4.13 (MIT or Apache-2.0, and NCSA) and `arbitrary` 1.5.0 (MIT or Apache-2.0) to the workspace's crates, and nothing from it ships.

What the inventories are not:

- Not a list of code in a binary. Cargo's workspace resolution unifies features, and build dependencies and macros may not ship.
- Not a license review. Declared SPDX expressions are copied; legacy `MIT/Apache-2.0` forms are marked for review; missing declarations stay missing.
- Not complete. OpenSSL, LZ4, Asio, system libraries, compiler runtimes, SDKs and drivers need separate evidence. On Windows, macOS, Android and iOS, OpenSSL, LZ4 and Asio come from vcpkg at commit `9eec002df1cd109f8f104cd966a763daf9751489` (OpenSSL 3.6.5, LZ4 1.10.0, Asio 1.32.0) and are linked statically into the engine library, on phones into the app and the extension. For a phone target the desktop inventory lists them and Core. The [OpenConnect helper](#openconnect-helper-windows-macos) has its own.

## OpenVPN Core

[`source-license.json`](../experiments/openvpn/source-license.json) records Core 3.11.8 at revision `4f3bdef73245d4ee9e8216c5d65baccc9568f6ef`, the archive SHA-256, the declared `AGPL-3.0-only OR MPL-2.0` license and the hash of its `LICENSE.md`. That file also grants an OpenSSL linking exception for AGPLv3. Generation fails if the CMake download pin no longer matches this record. When updating Core, verify the new archive and license, review the overlays, then update the record.

## OpenConnect helper (Windows, macOS)

[`helpers/openconnect`](../helpers/openconnect/README.md) links openconnect 9.21's library (LGPL-2.1) from `https://www.infradead.org/openconnect/download/openconnect-9.21.tar.gz`, SHA-256 `5b32369467db6e5f317aa1ed12cfcbb81ed00bdbc765450b6bfcbdc300944a58`, pinned in [`source.env`](../helpers/openconnect/source.env) and changed by [`patches/`](../helpers/openconnect/patches). It ships as a separate `libopenconnect-5.dll` or `libopenconnect.5.dylib` beside the helper, with its licence and a `SOURCE.txt` that names the source, the patches and the build script. No distribution updates it: watch openconnect's releases. Its signature is checked by hand when the pin changes.

Inside the library, static, from the vcpkg commit above: OpenSSL 3.6.5 (Apache-2.0) and, on Windows, libxml2 2.15.4 (MIT) and zlib 1.3.2 (Zlib). macOS uses its own libxml2 and zlib. The Windows files are built with WinLibs GCC 16.2.0 and mingw-w64 14.0.0 (SHA-256 `3c69305081e4a647144339a936244fcf7d3d9e558319e1ad7be2cd2886d4b6a1`) and contain parts of their runtimes, whose notices ship beside them.

## strongSwan (macOS)

[`build-strongswan.sh`](../packaging/macos/build-strongswan.sh) builds the IKEv2 daemon, a separate program that runs as root, from strongSwan 6.2.0 (GPL-2.0-or-later), `https://download.strongswan.org/strongswan-6.2.0.tar.bz2`, SHA-256 `d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c`, unmodified. Its source archive, licence and build record ship beside it.

Inside its libraries, static: OpenSSL 3.5.10 (Apache-2.0), `https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz`, SHA-256 `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`. 3.5 is the long-term support line, until April 2030.

No distribution updates either: watch [strongSwan's](https://www.strongswan.org/blog/) and [OpenSSL's](https://openssl-library.org/news/vulnerabilities/) advisories. The script checks the SHA-256 on every build. The upstream signatures are checked by hand when a pin changes, against the key fingerprints in the script.

## Frontend

[qr](https://github.com/paulmillr/qr) 0.7.2 (MIT or Apache-2.0), pinned exactly in `apps/desktop/package.json`, reads the QR code of a profile on phones. It is plain JavaScript without dependencies, WebAssembly, `eval` or network access, and loads only when an image is read. The same package makes the codes of the tests.

## Bundled data

[`domain-groups.json`](../apps/desktop/src/domain-groups.json) is generated by `npm run groups` from [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) at commit `51adeaf86cb21c3a32963d9f4a42e2e3d29f7f9c` (MIT). Its notice ships in [`domain-groups.LICENSE`](../apps/desktop/src/domain-groups.LICENSE). It is not an npm package, so the frontend inventory omits it. See [Routing groups](routing-groups.md).

## macOS controller dependencies

Declared for `cfg(target_os = "macos")` in `crates/service/Cargo.toml`. Linux-generated inventories omit them; regenerate on macOS with `--target aarch64-apple-darwin` to include them.

| Crate | Version | License | Use |
| --- | --- | --- | --- |
| `gotatun` | `=0.11.0` | MPL-2.0 | Userspace WireGuard on utun |
| `system-configuration` | 0.8 | MIT OR Apache-2.0 | DNS entry, console session list |
| `core-foundation` | 0.10 | MIT OR Apache-2.0 | Property lists and audit tokens |
| `security-framework` | 3 | MIT OR Apache-2.0 | Caller code-signature check |

## Phone controller dependencies

Direct dependencies declared for `cfg(any(target_os = "android", target_os = "ios"))` in `crates/service/Cargo.toml`. On Linux the feature `mobile`, which no package enables, adds the first two for the tests.

| Crate | Version | Licence | Used for |
| --- | --- | --- | --- |
| `gotatun` | `=0.11.0` | MPL-2.0 | Userspace WireGuard on the TUN the system hands over, without its `tun` feature |
| `ipnetwork` | 0.21 | MIT OR Apache-2.0 | gotatun's type for allowed addresses |
| `futures-util` | 0.3 | MIT OR Apache-2.0 | Waiting for all peers' handshakes at once |
| `libc` | 0.2 | MIT OR Apache-2.0 | Descriptor flags, address families, boot clock |

`nix`, which gotatun uses, must stay at 0.31.4 or later: 0.31.3 does not compile for iOS.

## Android app dependencies

`crates/mobile` and `crates/mobile-plugin` are dependencies of the desktop package for phones only, which leaves out its tray, autostart, single-instance, notification and, on Android, `keyring` parts. Linux-generated inventories omit them; use `--target aarch64-linux-android`.

| Dependency | Version | Licence | Used for |
| --- | --- | --- | --- |
| `jni` (crate) | 0.21 | MIT OR Apache-2.0 | Calls between Rust and Kotlin; Tauri's version |
| `androidx.appcompat:appcompat` | 1.7.1 | Apache-2.0 | The activity type of Tauri's plugin API; Tauri's app has it anyway |
| `junit:junit` | 4.13.2 | EPL-1.0 | Kotlin tests only |
| `org.json:json` | 20240303 | Public domain | Kotlin tests only, for the class that Android has built in |

The Gradle project that Tauri generates adds its own AndroidX, Material, Jackson and Kotlin libraries, which no inventory lists. All that Gradle downloads, build plugins included, is in [`verification-metadata.xml`](../scripts/android/verification-metadata.xml) with its version and SHA-256. There is no Google Play service and no analytics.

## iOS app dependencies

Use `--target aarch64-apple-ios` for an inventory.

| Dependency | Version | Licence | Used for |
| --- | --- | --- | --- |
| `core-foundation` (crate) | 0.10, `mac_os_10_8_features` | MIT OR Apache-2.0 | Leaving the app's directory out of backups |
| `keyring` (crate) | 3.6.3, `apple-native` | MIT OR Apache-2.0 | The app's keychain, through `security-framework` 2 |
| `libc` (crate) | 0.2 | MIT OR Apache-2.0 | Finding the extension's `utun` |
| `security-framework` (crate) | 3 | MIT OR Apache-2.0 | iOS's own check of an SSTP server's certificate; the macOS controller has it too |
| `swift-rs` (Swift package) | 1.0.9 or a later 1.x | MIT OR Apache-2.0 | Tauri's plugin API. Swift's package manager fetches it from GitHub during the build, by version and without a pinned hash |

`tauri ios init` installs XcodeGen and CocoaPods with Homebrew, unpinned; the app uses no pod. The extension links the Rust library, with the OpenVPN engine inside, and Apple's frameworks and libraries only.

## SSTP client

`crates/sstp` runs in the controllers of Linux, macOS and phones. TLS is `rustls` 0.23 (Apache-2.0 OR ISC OR MIT) with `aws-lc-rs` 1 (ISC AND (Apache-2.0 OR ISC)), which `crates/core` already uses to check keys; `aws-lc-rs` also makes the crypto binding's HMAC. PPP comes from `crates/pptp`, the macOS PPTP client, with `md4` 0.10, `des` 0.8, `rc4` 0.1 and `sha1` 0.10 (RustCrypto, MIT OR Apache-2.0), which MS-CHAPv2 and MPPE require.

## Desktop login item

`tauri-plugin-autostart` 2.7 (MIT OR Apache-2.0) writes the login entry: an XDG autostart file on Linux, a `Run` registry value on Windows, a LaunchAgent on macOS. It brings `auto-launch`, `dirs`, `os_info`, `windows-registry`, `smappservice-rs`, `objc2-security` and `objc2-service-management`. The WebView gets none of its commands.

## Known advisories

`npm audit` reports one picomatch ReDoS advisory ([GHSA-fc5q-39xc-vjpf](https://github.com/advisories/GHSA-fc5q-39xc-vjpf), versions through 4.0.7, no patched release) in the Vite/Vitest development chain. `npm audit --omit=dev`, which CI runs, is clean. The dev server binds to localhost and profiles are never used as glob patterns. Do not run `npm audit fix --force`: it downgrades the build stack.

CI runs `cargo audit` on `Cargo.lock`, `fuzz/Cargo.lock` and `experiments/openvpn/Cargo.lock`. It fails on a vulnerability or an unsound crate that [`.cargo/audit.toml`](../.cargo/audit.toml) does not list. That file holds exactly these, and an entry goes when its crate does:

| Advisory | Crate | Where | Why accepted |
| --- | --- | --- | --- |
| RUSTSEC-2024-0429 | `glib` 0.18.5 | Desktop, Linux | Unsound only in `VariantStrIter`, which `Variant::array_iter_str` returns. Nothing in this project or in the crates it builds calls either. The fix is in 0.20; Tauri 2's GTK 3 crates need 0.18. |
| RUSTSEC-2024-0370 | `proc-macro-error` 1.0.4 | Desktop, Linux, build time | Unmaintained. Used by the macros of `glib` 0.18 and GTK 3; it goes with them. |
| RUSTSEC-2026-0543 | `chrono` 0.4.45 | Lockfile only | Unmaintained. An optional dependency of `serde_with` (through `tauri-utils`) that no build enables. |
| RUSTSEC-2026-0370, RUSTSEC-2026-0371, RUSTSEC-2026-0372 | `zvariant`, `zbus_names`, `zvariant_derive` | Desktop, Linux (`zbus` 5, through Tauri's single-instance and notification plugins); lockfile only (`zbus` 4, through an optional dependency of `keyring` that no build enables) | Unmaintained as crates of their own: merged into `zbus` 6. No fault is known. The plugins and `keyring` choose their `zbus`. |

## Current evidence and release work

Before distribution:

- Validate inventories with the official CycloneDX schema and the intended consumer.
- Bind them to the source revision, toolchain and final artifact digests.
- Collect license and notice texts, including MPL-2.0 obligations for `gotatun`.
- Review native advisories (OpenSSL, LZ4, Asio, OpenVPN Core, strongSwan, openconnect).

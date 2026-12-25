# Development

## Prerequisites

| Platform | Install |
| --- | --- |
| All | Node.js from `.nvmrc` (24) with npm; Rust stable with rustfmt and Clippy (`rust-toolchain.toml`); Python 3.11+; CMake and a C/C++ compiler (AWS-LC builds from source) |
| Ubuntu 24.04 | `sudo apt-get install build-essential cmake pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev libdbus-1-dev libayatana-appindicator3-dev librsvg2-dev patchelf` |
| Windows | Microsoft C++ Build Tools with CMake, WebView2 |
| macOS | Xcode with its command-line tools, CMake |
| Android app | JDK 21, the Android SDK with platform 37 and NDK 29, `ANDROID_HOME` and `NDK_HOME`, `rustup target add aarch64-linux-android x86_64-linux-android`; see [Android](android.md#build) |
| iOS app | A Mac with Xcode and Homebrew, `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`; see [iOS](ios.md#build) |

See also the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/). Linux service tests also use `/bin/sh`, core utilities and `/usr/bin/python3`.

Install JavaScript dependencies with `npm ci` against the committed `package-lock.json`.

## Layout

| Path | Contents |
| --- | --- |
| `crates/core` | Profile parsing and validation, route/DNS planning, connection lifecycle, frontend data types |
| `crates/ipc` | Versioned controller messages and the desktop client |
| `crates/service` | `mastervpn-service`: the controller (`serve`, `serve-network`, `serve-lab`), `doctor`, adapters |
| `crates/mobile` | A phone's side of the controller: its one instance in the process, JNI for Android and a C interface for iOS |
| `crates/mobile-plugin` | Tauri plugin for phones, with the Android app's Kotlin in `android/` and the iOS app's Swift in `ios/` |
| `native/ios` | The tunnel extension of iOS |
| `crates/fuzz-targets` | The fuzz targets' bodies as ordinary functions, and the test that replays their inputs |
| `fuzz` | cargo-fuzz wrappers with their own Cargo lockfile, seed corpora and regressions |
| `apps/desktop/src-tauri` | Tauri host: commands, SQLite metadata, keychain access |
| `apps/desktop/src` | React UI. No routing, firewall or tunnel code runs in the WebView |
| `experiments/openvpn` | OpenVPN 3 Core adapter (`libmastervpn_openvpn`), built with CMake, with its own Cargo lockfile |
| `scripts/linux` | Release and package builders, privileged test harnesses, lab launchers |
| `packaging/` | Linux, macOS and Windows packaging |
| `tests/ui`, `tests/demo` | Playwright suites |
| `tests/fixtures` | Synthetic, publicly known keys. Never use them for a real VPN |

Architecture: [ARCHITECTURE.md](ARCHITECTURE.md). Platform controllers: [Linux](linux-controller.md), [Windows](windows.md), [macOS](macos.md), [Android](android.md), [iOS](ios.md).

## Run the app

```sh
npm run desktop   # Vite dev server and the native Tauri app
npm run dev       # browser-only preview on 127.0.0.1:1420, mock data, no import
```

`npm run desktop` starts Vite itself; do not start another server on port 1420 first. Connect is enabled only when a controller reports an available engine: the installed service or a lab controller.

## Build features

| Crate | Feature | Effect |
| --- | --- | --- |
| `mastervpn-desktop` | `network` (default) | Connection controls. `--no-default-features` builds a profile-only app |
| `mastervpn-desktop` | `linux-lab` | Old name for `network`, kept for lab scripts |
| `mastervpn-desktop` | `phone-controller` | For tests on Linux: builds the service with `mobile` |
| `mastervpn-desktop` | `openvpn-native` | OpenVPN in the phone apps, with the engine that `packaging/mobile/build-openvpn.sh` built for the target. No effect on desktops |
| `mastervpn-service` | `mobile` | The controller inside the Android and iOS apps |
| `mastervpn-service` | `openvpn-native` | Links `libmastervpn_openvpn`. Set `MASTERVPN_OPENVPN_LIB_DIR` to its directory; `MASTERVPN_OPENVPN_RPATH` overrides the runtime path (`$ORIGIN`). For a phone, a variable with the target in its name (`MASTERVPN_OPENVPN_LIB_DIR_aarch64_linux_android`) replaces the directory above |

## Commands

| Command | Purpose |
| --- | --- |
| `npm run build` | Type-check and build the frontend |
| `npm test` | Vitest unit and render tests (`apps/desktop/src/*.test.*`) |
| `npm run test:e2e` | Playwright browser tests |
| `npm run types` / `types:check` | Regenerate / check TypeScript types from Rust (ts-rs) |
| `npm run groups` / `groups:check` | Regenerate / check [routing groups](routing-groups.md) |
| `npm run format` / `format:check` | Prettier |
| `npm run desktop:build` | Tauri production build |
| `scripts/android/build.sh --debug --apk` | [Android app](android.md#build) |
| `packaging/mobile/build-openvpn.sh <android-arm64\|android-x64\|ios\|ios-sim>` | The OpenVPN engine for one phone target; the script above runs it |
| `scripts/android/pin-dependencies.sh` | [Checksums of what Gradle downloads](android.md#build) |
| `npm run demo` | Record `docs/images/demo.gif` |
| `cargo test --workspace --locked` | Rust tests, with the service as desktops ship it |
| `cargo test -p mastervpn-service -p mastervpn-desktop --features linux-lab,phone-controller --locked` | The same two crates with the phones' controller, on Linux |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Lints |
| `bash scripts/fuzz.sh <target\|all> [seconds]` | [Fuzz](#fuzzing) the Rust parsers (nightly Rust, cargo-fuzz) |
| `python3 scripts/linux/build_release.py OUT --unsigned` | Linux `.deb` and APT repository for this distribution |

The README lists the checks to run before a change. Run `npm run types` after changing a Rust type that the frontend uses.

New Tauri commands go in `apps/desktop/src-tauri/build.rs`, which generates their permissions, and in `capabilities/main.json`, which grants them to the main window.

## Tests

| Kind | Location | Run |
| --- | --- | --- |
| Rust unit | each crate; desktop integration in `src-tauri/tests` | `cargo test --workspace --locked` |
| Fuzz replay | `fuzz/corpus`, `fuzz/regressions` | `cargo test -p mastervpn-fuzz-targets --locked` (part of the workspace tests) |
| Frontend unit | `apps/desktop/src/*.test.ts(x)` | `npm test` |
| Browser | `tests/ui` | `npm run test:e2e` |
| Python fixtures, packaging and harness helpers | `scripts/test_*.py`, `scripts/linux/test_*.py`, `scripts/windows/test_*.py`, `scripts/android/test_*.py` | `python3 <file>` |
| OpenConnect helper | [`helpers/openconnect/tests`](../helpers/openconnect/README.md) | `make -C helpers/openconnect check`; `check-library` needs the built library and Python's `cryptography` |
| Android Kotlin | `crates/mobile-plugin/android/src/test` | [Android](android.md#build) |
| iOS Swift | `native/ios/SharedTests` | `swift test --package-path native/ios`, on a Mac |
| Native OpenVPN | `experiments/openvpn` (CTest) | see below |
| The phones' OpenVPN | `crates/service/src/mobile/openvpn/tests`; `live.rs` against a real server | `--features mobile`; [below](#privileged-tests-in-a-disposable-vm) |
| Privileged harnesses | `scripts/linux/*-smoke.sh`, `scripts/macos/*smoke.py` | disposable VM or CI only |

Tests use an injected credential store and never touch the real keychain.

### Browser tests

Playwright starts `npm run dev` and drives headless Chromium. Tauri commands are mocked, so there is no VPN, keychain or root.

```sh
npx playwright install chromium
npm run test:e2e
PLAYWRIGHT_CHROMIUM_EXECUTABLE=/usr/bin/google-chrome npm run test:e2e   # use an installed Chrome
```

If tests time out under load, run with `--workers=1` or `--workers=4`.

### Fuzzing

Each target in `crates/fuzz-targets` feeds bytes to one entry point that reads untrusted input and panics when the parser breaks its contract. Stable Rust replays every file in `fuzz/corpus/<target>` and `fuzz/regressions/<target>`.

| Target | Input |
| --- | --- |
| `ipc_request`, `ipc_reply` | A frame to the controller, and one to the desktop |
| `wireguard_profile`, `openvpn_profile`, `remote_access_profile` | A profile as imported, for OpenVPN with the selected files; the last also takes `.sswan` |
| `certificate_pem`, `certificate_der` | Certificates and private keys, in every role a profile gives them |
| `openvpn_tun_offer`, `openvpn_records` | What the engine reports: pushed settings, prompts, state, sockets |
| `openvpn_sign_in` | The page a server asks the user to open for a web sign-in |
| `openconnect_report` | What the relay beside `openconnect` reports: the server's settings and sign-in page |
| `openconnect_channel` | The messages of the OpenConnect helper of Windows and macOS, its stream in any pieces |
| `connect_map` | The routing map of a connect request: names, networks, resolvers and what is wired to them |
| `host_edit` | The wanted settings of one of this computer's connections |
| `claimed_names` | Domains that a VPN server, a DHCP server or another VPN claims |
| `app_rules` | Whose apps a session sets apart, as its journal keeps it |
| `other_vpns` | Interfaces and routes of other VPN software |
| `dns_query`, `dns_answer` | Messages the DNS forwarder reads |
| `vici_packet` | charon's replies and events |
| `pptp_control`, `pptp_packet`, `pptp_session` | Control stream, GRE with PPP and MPPE, and a hostile server from each phase on |
| `ppp_link` | PPP frames of a hostile server from each phase on, with MPPE or inside TLS |
| `sstp_reply`, `sstp_packet`, `sstp_session` | The HTTP reply, packets and control messages, and a hostile server from each phase on, its stream in any pieces |

```sh
rustup toolchain install nightly --profile minimal && cargo install cargo-fuzz --locked
bash scripts/fuzz.sh all 600
```

A failing input is minimised into `fuzz/regressions/<target>/`; commit it with the fix and a unit test. Seeds are small and synthetic. A new target needs an entry in `TARGETS`, in `tests/replay.rs` and in `fuzz/Cargo.toml`, a wrapper in `fuzz/fuzz_targets` and a corpus with an accepted and a refused seed. When `PROTOCOL_VERSION` changes, change it in the seeds of `ipc_request` and `ipc_reply` too.

OpenVPN Core's own profile parser, the filter for pushed options and Core's reader of HTTP proxy replies are C++: `openvpn_profile_fuzz`, `openvpn_push_fuzz` and `openvpn_proxy_fuzz` in `experiments/openvpn` ([Linux controller](linux-controller.md#openvpn-engine)).

### README demo

`npm run demo` runs `tests/demo/demo.spec.ts` against mocked data and converts the video with ffmpeg. It is not part of `test:e2e`. Rerun it after UI changes and commit the new GIF.

## Privileged tests in a disposable VM

The root harnesses change kernel networking. Run them only in a throwaway VM, never on a workstation: they refuse to start elsewhere (`systemd-detect-virt --vm`; on Windows the BIOS name) unless `MASTERVPN_LAB_ON_THIS_MACHINE=yes` is set (`sudo env MASTERVPN_LAB_ON_THIS_MACHINE=yes …`), as CI does on its throwaway runners. Setup and controller details: [Linux controller](linux-controller.md).

Example VM: `multipass launch 24.04 --name mvpn-lab --cpus 8 --memory 12G --disk 40G`, then install the packages from the `linux-lab` job in `.github/workflows/check.yml`, plus `xvfb webkit2gtk-driver dbus-x11`, Rust and Node 24. Build inside the VM, not from a host `target/`.

```sh
cargo build -p mastervpn-service --locked
sudo bash scripts/linux/wireguard-smoke.sh target/debug/mastervpn-service [service-test-binary]

cmake -S experiments/openvpn -B target/openvpn -DCMAKE_BUILD_TYPE=Debug && cmake --build target/openvpn --parallel
ctest --test-dir target/openvpn --output-on-failure
python3 scripts/linux/test_openvpn_session.py target/openvpn/libmastervpn_openvpn.so
sudo bash scripts/linux/openvpn-tun-smoke.sh target/openvpn/openvpn_tun_test
sudo bash scripts/linux/openvpn-guard-smoke.sh target/openvpn/openvpn_guard_lab
sudo bash scripts/linux/openvpn-session-smoke.sh target/openvpn/openvpn_guard_lab target/debug/mastervpn-service
```

`MASTERVPN_SMOKE_ONLY=domains` runs only the domain-rule cases of the WireGuard and OpenVPN session harnesses. `MASTERVPN_SMOKE_ONLY=advanced` runs only the profile-option and HTTP proxy cases of the OpenVPN one, `sign-in` its web sign-in cases, and `full` one full tunnel per transport and one through the controller. Their lockdown case is skipped unless the service has `openvpn-native`: build it with `MASTERVPN_OPENVPN_LIB_DIR=$PWD/target/openvpn` and without `MASTERVPN_OPENVPN_RPATH`. The packaged build (`target/network`) finds its engine only beside itself, so from there it does not start. To trace a harness inside its `unshare` child, use `sudo env SHELLOPTS=xtrace`.

**The phones' OpenVPN.** Builds the engine as the phone apps have it, for this computer, runs its tests, and connects the phones' controller to a real server in a network namespace. Android's part is played by a socket pair in place of the TUN.

```sh
cmake -S experiments/openvpn -B target/openvpn-phone -DMVP_OVPN_PHONE=ON -DCMAKE_BUILD_TYPE=Debug
cmake --build target/openvpn-phone --parallel --target mastervpn_openvpn openvpn_abi_test openvpn_lifecycle_test openvpn_tun_test
ctest --test-dir target/openvpn-phone --output-on-failure -R 'openvpn_(abi|lifecycle|tun)$'
export MASTERVPN_OPENVPN_LIB_DIR_x86_64_unknown_linux_gnu=$PWD/target/openvpn-phone
cargo test -p mastervpn-service --features mobile --lib --no-run --locked    # prints the path for the next line
sudo bash scripts/linux/openvpn-phone-smoke.sh target/debug/…/mastervpn_service-…
```

**Desktop end to end.** Drives a `linux-lab` desktop under Xvfb through `tauri-driver` against the WireGuard harness's peer: import, connect, disconnect, then controller kill and Restore networking. `MASTERVPN_DESKTOP_ARTIFACTS` keeps screenshots and the driver log.

```sh
cargo install tauri-driver --locked
(cd apps/desktop && npm run tauri -- build --debug --no-bundle --features linux-lab)
sudo env MASTERVPN_DESKTOP=target/debug/mastervpn-desktop MASTERVPN_TAURI_DRIVER=$HOME/.cargo/bin/tauri-driver \
  MASTERVPN_DESKTOP_ARTIFACTS=/var/tmp/mvpn-desktop bash scripts/linux/wireguard-smoke.sh target/debug/mastervpn-service
```

**Live OpenVPN server.** Connects to a server you choose from a NAT'd namespace and checks DNS, HTTPS, leaks and disconnect. Add `--dual-stack` only if the server assigns IPv6. Public servers such as VPN Gate reject repeated logins from one address with `AUTH_FAILED` for a few minutes; wait between runs.

```sh
sudo bash scripts/linux/openvpn-live-smoke.sh target/openvpn/openvpn_guard_lab profile.ovpn [--allow-legacy-crypto] [--dual-stack]
```

**The installed controller.** The harnesses below test the [package](../packaging/linux/README.md#networking-controller-in-mastervpn-or-mastervpn-controller-alone). Give each lab build `--build-id $(git log -1 --format=%ct.%h)`, so that it upgrades the one before; without it `apt` needs `--reinstall`.

**Other VPN software.** Runs the installed controller beside a tailnet of the VM's own (headscale, no account) and beside a plain WireGuard interface. `up --firewall nftables` runs the client's Tailscale in its other firewall mode. `dns override` makes the tailnet answer every name, which must refuse Connect; `dns split` undoes it. The output directory must be root's. `--probes` tries to send something outside a full tunnel by way of tailscaled or its mark and prints `LEFT` or `HELD` for each; it needs `dns doh` first. `--local-network` needs `network-manager` installed and joins a network whose router advertises itself for every name, before Connect and during a session; it prints how long each lookup took.

```sh
sudo scripts/linux/lab-headscale.py up
sudo scripts/linux/other-vpn-matrix.py /var/tmp/other-vpn-lab/tailscale.json --output /var/tmp/other-vpn-results
sudo scripts/linux/other-vpn-matrix.py /var/tmp/other-vpn-lab/unknown.json --output /var/tmp/other-vpn-results
sudo scripts/linux/other-vpn-matrix.py /var/tmp/other-vpn-lab/unknown.json --local-network --output /var/tmp/other-vpn-results
sudo scripts/linux/lab-headscale.py dns doh
sudo scripts/linux/other-vpn-matrix.py /var/tmp/other-vpn-lab/tailscale.json --probes --output /var/tmp/other-vpn-results
sudo scripts/linux/lab-headscale.py down
```

On Windows, [`other-vpn-matrix.py`](../scripts/windows/other-vpn-matrix.py) runs the same rows as LocalSystem in the VM; its docstring says what the lab file holds. [`other-vpn-server.py`](../scripts/linux/other-vpn-server.py) runs the servers on the lab server VM and writes the one file from which [`other-vpn-lab.py`](../scripts/windows/other-vpn-lab.py) installs WireGuard and Tailscale in the Windows VM and makes the lab files; `down` of each undoes it. `--probes` tries a copy of a program named `tailscaled.exe`, a dialled RAS connection and ways to a kept VPN's DNS servers; it prints `HELD` or `FAIL` for each, or `KNOWN` for an [accepted risk](security.md#accepted-risks), which does not fail the run.

The `suspend` case sleeps for a minute only after the kernel's suspend test (`/sys/power/pm_test`) showed that the clock's alarm wakes the VM; elsewhere it prints SKIP.

Servers for every protocol, a router with two uplinks, and what their cases cover: [remote access](remote-access.md#qualification). Not yet run:

| Script | Cases |
| --- | --- |
| [`remote-access-smoke.py`](../scripts/linux/remote-access-smoke.py) (Linux) | `neighbour`, `uplink-source`, `path-mtu-hints`, `ipv6-only`, `split-dns*`, `resolver-restart`, `plain-resolv-conf`, `router-*`, `roam-*`, `link-down-*`, `resume*`, `clock-jump`, `suspend`, `no-encryption`, `weak-encryption`, and every case over WireGuard, OpenVPN, SSTP and AnyConnect (needs `ocserv openconnect python3-cryptography`) |
| The same with `--server chr`, with `--router openwrt` and with both ([independent servers](remote-access.md#independent-servers)), on Linux and Windows | All |
| [`openvpn-session-smoke.sh`](../scripts/linux/openvpn-session-smoke.sh) | `one-time-code-reneg-0` (`MASTERVPN_SMOKE_ONLY=advanced`); all web sign-in cases, a frozen controller among them (`MASTERVPN_SMOKE_ONLY=sign-in`) |
| [`app-rules-smoke.py`](../scripts/linux/app-rules-smoke.py) (Linux) | All |
| [`remote-access-smoke.py`](../scripts/windows/remote-access-smoke.py) (Windows) | `neighbour`, `gateway-change`, `os-doh*`, `sign-in-*`, and every AnyConnect case (the server VM needs `ocserv python3-cryptography`, and `ocserv.service`, `ocserv.socket` and `dnsmasq.service` disabled) |
| [`smoke.py`](../scripts/macos/smoke.py), [`openvpn-smoke.py`](../scripts/macos/openvpn-smoke.py), [`pptp-smoke.py`](../scripts/macos/pptp-smoke.py), [`ikev2-smoke.py`](../scripts/macos/ikev2-smoke.py) (macOS CI) | The guard's rule for the tunnel's address, stateless passes, ending states on release, and recording host routes; in `smoke.py` also the Mac's own traffic to it; in `openvpn-smoke.py` web sign-in |
| [`openconnect-smoke.py`](../scripts/macos/openconnect-smoke.py) (macOS CI) | All |
| [`boot-smoke.py`](../scripts/windows/boot-smoke.py) (Windows) | All: `crash`, then `arm` and `after-boot` around a restart, Fast Startup and a power cut |
| [`forward-smoke.py`](../scripts/windows/forward-smoke.py) (Windows) | Another machine's packets through this computer: under lockdown, in sessions, after a kill |
| [`local-attacks-smoke.py`](../scripts/windows/local-attacks-smoke.py) (Windows) | All: the pipe, the data directory and the hosts file against other local users |
| [`smoke.py`](../scripts/android/smoke.py) ([Android](android.md#smoke-test)) | All |

**Independent servers.** On a Linux client VM, with `qemu-system-x86 freeradius openssh-client e2fsprogs wireguard-tools` installed and `freeradius` stopped:

```sh
sudo scripts/linux/independent-peer.py up --server chr --router openwrt
sudo scripts/linux/remote-access-smoke.py --server chr --router openwrt
sudo scripts/linux/independent-peer.py clean
```

For a Windows client VM, on the host and on the server VM (`RA_MODE=vm`):

```sh
scripts/windows/router-vms.py create chr && scripts/windows/router-vms.py start chr   # host
sudo RA_MODE=vm python3 independent-peer.py up --server chr > up.log 2>&1              # server VM
scripts/windows/router-vms.py clean                                                   # host, at the end
```

**App rules.** Runs the installed controller between two exits in namespaces, with apps of two test users, and reads from packet sockets which link each probe left by. It turns lockdown on for one case and kills the controller in another. `--desktop-tests` adds the desktop's own way to open an app, `--service-tests` a helper's tries at `bpf(2)` and at the controller's memory. The cases `engines` and `sign_in` start `remote-access-peer.sh` themselves; `list` names the cases and `clean` undoes a run that was interrupted.

```sh
cargo test -p mastervpn-desktop -p mastervpn-service --lib --locked --no-run   # prints the paths of the test programs
sudo scripts/linux/app-rules-smoke.py run --desktop-tests target/debug/deps/mastervpn_desktop_lib-<hash> \
  --service-tests target/debug/deps/mastervpn_service-<hash> --output /var/tmp/app-rules-results
```

Changes to these need the platform's other smokes too, since every session uses them:

| Changed | Rerun |
| --- | --- |
| WFP filters or weights, name resolution rules, web sign-in (`windows/wfp.rs`, `windows/name_rules.rs`, `windows/sign_in.rs`) | [`remote-access-smoke.py`](../scripts/windows/remote-access-smoke.py), every protocol and case, then with `--nat`; [`installer-smoke.py`](../scripts/windows/installer-smoke.py) for uninstall and upgrade; [`boot-smoke.py`](../scripts/windows/boot-smoke.py), every kind |
| Pipe, authorization, data directory (`windows/pipe.rs`, `pipe_windows.rs`, `slots.rs`, `windows/identity.rs`, `windows/authorization.rs`, `windows/store.rs`) | [`local-attacks-smoke.py`](../scripts/windows/local-attacks-smoke.py), then its `planted-*` cases with `--msi` |
| Linux routes, guard, split DNS, or what a session does when the network changes | [`remote-access-smoke.py`](../scripts/linux/remote-access-smoke.py), every protocol, the `neighbour`, `uplink-source`, `path-mtu-hints`, `ipv6-only`, `split-dns*`, `router-*`, `roam-*`, `link-down-*` and `resume*` cases |
| pf anchor, DNS entry (`macos/guard.rs`, `guard_macos.rs`, `macos/net.rs`) | [`smoke.py`](../scripts/macos/smoke.py), [`openvpn-smoke.py`](../scripts/macos/openvpn-smoke.py), [`pptp-smoke.py`](../scripts/macos/pptp-smoke.py), [`ikev2-smoke.py`](../scripts/macos/ikev2-smoke.py), [`openconnect-smoke.py`](../scripts/macos/openconnect-smoke.py), [`package-smoke.sh`](../scripts/macos/package-smoke.sh): all of `macos-smoke.yml` |
| IKEv2 selectors (`remote_access_macos.rs`) | [`ikev2-smoke.py`](../scripts/macos/ikev2-smoke.py) |
| OpenConnect helper or its channel (`helpers/openconnect`, `crates/core/src/remote_access/openconnect/channel.rs`, `openconnect_session.rs`) | `remote-access-smoke.py --protocol anyconnect` and `installer-smoke.py` on Windows; [`openconnect-smoke.py`](../scripts/macos/openconnect-smoke.py) and [`package-smoke.sh`](../scripts/macos/package-smoke.sh) on macOS |

**Interactive lab.** Runs the `linux-lab` desktop and a lab controller together in a NAT'd namespace. Start it as your ordinary user from the VM's graphical session; it asks for sudo. Quit disconnects and removes the namespace. Logs: `/var/tmp/mastervpn-desktop-lab/`.

```sh
bash scripts/linux/desktop-lab.sh target/openvpn/openvpn_guard_lab target/debug/mastervpn-desktop   # OpenVPN
bash scripts/linux/desktop-lab.sh target/debug/mastervpn-service target/debug/mastervpn-desktop     # WireGuard
bash scripts/linux/lab-bundle.sh   # target/mastervpn-lab.tar.gz for a VM on the same Ubuntu release; run ./run.sh inside
```

## CI

| Workflow | Trigger | Does |
| --- | --- | --- |
| `check.yml` | pull requests (not docs), manual | Format, build, types, unit tests, Clippy, `npm audit --omit=dev` on Linux/Windows/macOS. Linux adds `linux-lab` desktop tests, dependency inventories, the packaging and harness helpers' own tests, controller IPC smoke, package checks and Playwright. `windows-packages` builds the OpenVPN DLL, the OpenConnect helper and the unsigned MSI when an engine, Windows packaging or release build inputs change (always on manual runs). The Linux and macOS legs also build the phone apps, with their OpenVPN engine. `linux-lab` runs the privileged WireGuard and OpenVPN harnesses, the phones' OpenVPN against a real server, fuzzing and sanitizers |
| `macos-smoke.yml` | PRs touching controller code | `smoke`: `scripts/macos/smoke.py` under sudo against a loopback WireGuard peer, then the OpenConnect helper with its own tests and package install/update/uninstall. `protocols`: builds the OpenVPN dylib, charon and the OpenConnect helper, then runs `openvpn-smoke.py`, `pptp-smoke.py`, `openconnect-smoke.py` and `ikev2-smoke.py` in turn against loopback servers. `MASTERVPN_EXPECT_FEATURES` and `MASTERVPN_EXPECT_PROTOCOLS` make a feature or protocol that is not offered a failure, not a skip |
| `release.yml` | `v*` tags, manual | Linux packages and APT repositories, macOS package, Windows MSI, install tests, signing, GitHub release |

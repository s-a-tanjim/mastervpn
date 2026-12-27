# Linux packages

A release is one package, **`mastervpn`**, built on the target distribution.
It contains the desktop app (built by Tauri) and the networking controller
(a system service, built as `mastervpn-controller` and then merged). The two
speak one IPC protocol version, so shipping them together means they always
install and upgrade as a pair: when the controller refuses an upgrade during a
connection, the app is not replaced either.

`scripts/linux/build_release.py` builds it and an APT repository;
`scripts/linux/build_controller_package.py` builds the controller alone
(`mastervpn-controller`), for a headless machine that needs no GUI libraries.
The two replace each other: installing one removes the other. `mastervpn` also
replaces the earlier separate desktop package (`master-vpn`). A read-only
**`mastervpn-controller-dev`** package for development is described at the end.

To install a local build directly:

```sh
nvm use   # if Node comes from nvm: the build needs npm on PATH
python3 scripts/linux/build_release.py ~/mastervpn-release --unsigned
sudo apt install ~/mastervpn-release/$(. /etc/os-release; echo "$VERSION_CODENAME")/mastervpn_*.deb
```

The package version is the controller's (`<workspace version>~<NETWORK_REVISION>`
from `build_controller_package.py`); raise one of them for every release so
`apt` sees an upgrade.

## Release builds and the APT repository

Run on each target distribution (Ubuntu 24.04, Ubuntu 26.04, Debian 13); the
OpenSSL and libc dependencies follow the build host. Besides the Rust and Node
toolchains it needs cmake, a C++ compiler, the OpenSSL, LZ4 and Asio
development packages, the Tauri GTK/WebKit development packages, dpkg-dev,
apt-utils (for `apt-ftparchive`) and gnupg (see `.github/workflows/release.yml`):

```sh
export GNUPGHOME=/path/to/release-gnupg MASTERVPN_SIGNING_KEY=<fingerprint>
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) python3 scripts/linux/build_release.py target/release
```

It builds the Release OpenVPN library, the controller and the desktop app,
merges them into `mastervpn_<version>_<arch>.deb`, and writes
`target/release/<codename>/apt/` with
`InRelease`, `Release.gpg` and `mastervpn-archive-keyring.gpg` (the public key,
checked with `gpgv` before the build finishes), plus `SHA256SUMS` and
`release.json`. Without a key, `--unsigned` builds an unsigned repository for
local testing only. Nothing is uploaded. `--sign-existing <codename directory>`
signs such an unsigned build in place, building nothing.

`.github/workflows/release.yml` runs the build for all three distributions
without the key, on version tags or on demand, and installs the Ubuntu 24.04
package with `scripts/install.sh` on a runner
(`scripts/release/install-test.sh`). Job `sign`, the only one that sees the
key, runs no npm or cargo: it signs each repository with `--sign-existing`,
assembles the release assets (with `install.sh` and `install.ps1`), and signs
their `SHA256SUMS` as `SHA256SUMS.asc` beside the public key
`mastervpn-release-key.gpg`. It uploads the workflow artifacts
`release-assets` and `linux-repositories` (`linux-repositories-unsigned`
without a key). On a version tag `publish` attaches the assets to the GitHub
release; each `.deb` is `mastervpn-<codename>-<arch>.deb`, which
`scripts/install.sh` downloads. Set the repository secrets
`MASTERVPN_SIGNING_PRIVATE_KEY` (armored secret key) and `MASTERVPN_SIGNING_KEY`
(fingerprint) to sign, and the fingerprint as `RELEASE_FINGERPRINT` in
`scripts/install.sh` so it requires the signature.

Users then install from your hosted repository:

```sh
sudo install -m 0644 mastervpn-archive-keyring.gpg /usr/share/keyrings/
echo "deb [signed-by=/usr/share/keyrings/mastervpn-archive-keyring.gpg] https://<your-host>/apt <codename> main" \
  | sudo tee /etc/apt/sources.list.d/mastervpn.list
sudo apt update && sudo apt install mastervpn
```

## Networking controller (in `mastervpn`, or `mastervpn-controller` alone)

This package installs `/usr/lib/mastervpn/mastervpn-service` built with the
`openvpn-native` feature, the OpenVPN 3 Core adapter
`/usr/lib/mastervpn/libmastervpn_openvpn.so` beside it, a `mastervpn.service`
unit that runs `serve-network`, and the polkit action
`/usr/share/polkit-1/actions/app.mastervpn.network-control.policy`, which also
holds `app.mastervpn.host-network`. Connections
change **this computer's** routes, DNS and firewall. It depends on
wireguard-tools, nftables, systemd-resolved, dbus, polkitd and iproute2. It
only suggests strongSwan (`charon-systemd` and its plugins), xl2tpd, ppp,
pptp-linux and openconnect, because `charon-systemd` and `xl2tpd` start system daemons on
installation that MasterVPN does not use. The controller offers IKEv2, L2TP,
PPTP, AnyConnect, GlobalProtect and Fortinet when they are installed; for the others the app shows the install command
(see [remote access](../../docs/remote-access.md#linux)). SSTP needs none of them.
`/usr/lib/mastervpn/remote-hook` reports those links to the controller.

`/usr/lib/sysusers.d/mastervpn.conf` creates the system user
`mastervpn-openconnect`, which `openconnect` runs as
([why](../../docs/remote-access.md#openconnect)). It has no home and no shell,
and stays when the package is purged, so its number is never given to another
user. `/usr/lib/mastervpn/openconnect-report` is a link to the controller's
binary.

Ubuntu uses systemd-resolved already. A Debian desktop usually does not:
installing the package there pulls it in, it takes over `/etc/resolv.conf`
(as a link to its local stub), and NetworkManager hands it the network's DNS
servers. Name resolution keeps working; tools that read `/etc/resolv.conf`
directly see `127.0.0.53`. The controller needs systemd-resolved to send a
connection's DNS through the tunnel. To build only
this package:

```sh
cmake -S experiments/openvpn -B target/openvpn-release -DCMAKE_BUILD_TYPE=Release
cmake --build target/openvpn-release --target mastervpn_openvpn
MASTERVPN_OPENVPN_LIB_DIR=$PWD/target/openvpn-release MASTERVPN_OPENVPN_RPATH='$ORIGIN' \
  cargo build -p mastervpn-service --release --locked --features openvpn-native --target-dir target/network
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) python3 scripts/linux/build_controller_package.py \
  target/network/release/mastervpn-service target/packages/mastervpn-controller.deb \
  --openvpn-library target/openvpn-release/libmastervpn_openvpn.so
```

The builder requires the library to have the ABI version the controller expects,
the controller's build information to list both protocols and its runtime search
path to be exactly `$ORIGIN`, so it loads only the library installed beside it.

**Who can connect.** There is nothing to configure. polkit decides per request:
users signed in at the active local session may connect, disconnect and answer
sign-in prompts; remote (SSH) and inactive users are refused, and root is always
allowed. Any local user can read status. Any authorized user can disconnect the
current connection, whoever started it. To allow others, for example a group on
a headless machine, add a rule as shown in
[the controller guide](../../docs/linux-controller.md#shared-access-through-polkit).
Editing this computer's connections takes an administrator's password at the
active local session; no rule opens it to remote users.

**Install, upgrade, remove.** Installation enables and starts
`mastervpn.service`; a later `systemctl disable` by an administrator survives
upgrades. Upgrades and removal stop an idle controller themselves and the new
one starts afterwards. While a connection owns networking they are refused
before anything is stopped or unpacked, so the Internet and the app keep
working: disconnect in MasterVPN, then retry (`sudo apt-get install -f` or
the same `apt` command). While connected, system DNS goes through the tunnel,
so `apt` can only reach mirrors the VPN's DNS server resolves. If a connection starts during the stop, the operation is
refused and the controller is started again.
Upgrades keep "Block traffic without VPN" on, and its guard holds while they run. Removal turns it off
(`mastervpn-service lockdown off --offline`) and fails, leaving the package in
place, if that does not work. Removal leaves [edits of this computer's connections](../../docs/host-network.md)
in place, except one that nobody kept yet. Purge deletes `/var/lib/mastervpn`,
but keeps the originals of such edits in `/var/lib/mastervpn/host-network` and
says so. `sudo /usr/lib/mastervpn/mastervpn-service restore-host-network` undoes
the edits, before the removal or after installing the package again; a purge
then leaves nothing.

**Switching between `mastervpn` and `mastervpn-controller`.** Install the other
package with `apt install` or `dpkg -i`; like an upgrade it is refused while a
connection owns networking, and an administrator's `systemctl disable`
survives. "Block traffic without VPN" stays on. With `dpkg -i` its guard holds
throughout. apt removes the old package completely before it unpacks the new
one, so traffic is not blocked for those seconds; the new package puts the
setting and guard back when it is configured in the same apt run. Purging the
old package afterwards leaves the installed one alone.

A first installation refuses files no MasterVPN package owns: a binary at
`/usr/lib/mastervpn/mastervpn-service`, `/etc/systemd/system/mastervpn.service`
(an administrator's mask too) or its `.d` directory. Remove them first.

`mastervpn-lockdown.service` is enabled on installation and puts the saved
guard back at boot before any network is up.

The unit keeps `CAP_NET_ADMIN` (links, routes, rules, nftables, TUN, socket
marks) and `CAP_SYS_PTRACE` (reading the resolver's and bus daemon's namespace
links in `/proc` to prove they serve this namespace), plus
`CAP_NET_BIND_SERVICE` for the domain-rule DNS forwarder on port 53 of a
per-session loopback address, `CAP_NET_RAW` for PPTP, `CAP_SETUID`, `CAP_SETGID`
and `CAP_KILL` to start `openconnect` as its own user and end it, `CAP_BPF` for
app rules, and `CAP_SETPCAP` to take capabilities from helpers. No unit sets
`User=`, in a drop-in either: with it systemd takes `CAP_SETUID` from the
controller, and `openconnect` cannot start. The unit allows only
`/dev/net/tun`, `/dev/ppp` and pseudo-terminals, and otherwise keeps the
read-only unit's sandboxing. A system call deny-list (`@clock @cpu-emulation
@debug @module @mount @obsolete @raw-io @reboot @swap`, failing with `EPERM`)
also binds the helpers it starts: charon, pppd, xl2tpd, pptp, openconnect, nft,
ip and wg. Those keep only the capabilities they need and get a further filter
([helpers](../../docs/linux-controller.md)). Recovery journals live in
`/run/mastervpn/{wireguard,openvpn,remote-access}`, so they last exactly as long
as the kernel objects they describe. `Restart=on-failure` brings a crashed
controller back; it reports the saved session as needing cleanup, and a user's
Disconnect releases protection after verified cleanup. Stopping the service
while connected removes the tunnel but keeps the blocking guard until the next
start and Disconnect, or a reboot.

## Read-only controller development package (`mastervpn-controller-dev`)

This unsigned local package installs `/usr/lib/mastervpn/mastervpn-service`,
`/usr/lib/systemd/system/mastervpn.service` and the dpkg-managed configuration
file `/etc/mastervpn/controller.env`. It does not include the desktop or native
OpenVPN library. Project licensing, production packaging and live installation
qualification remain pending; this is not a distribution-ready VPN release.

Build the release binary on the intended target distribution, then run:

```sh
cargo build -p mastervpn-service --release --locked
SOURCE_DATE_EPOCH=1795046400 python3 scripts/linux/build_controller_package.py \
  target/release/mastervpn-service target/packages/mastervpn-controller-dev.deb
```

Use the source revision's timestamp for `SOURCE_DATE_EPOCH` when source control is
available. Without it, archive timestamps default to zero. The builder needs
Python 3.11+, dpkg, dpkg-dev and the installed dependency symbol metadata. It
supports native amd64/arm64 builds and derives library dependencies using
`dpkg-shlibdeps`; building on a newer distribution can make the package unsuitable
for an older target. The binary's build information must match the workspace
version, read-only serve mode and startup coordination protocol 1. Revision
`0.1.0~dev4` refuses binaries that do not implement that protocol. Input
executables must be trusted local builds.

The archive records root ownership without requiring a privileged build. Its
build-info JSON records the input executable's SHA-256, version, IPC version and
archive epoch. This is identification, not a signature or provenance attestation.
Identical inputs and packaging tools produce identical archives. Existing output
files, including symlinks, are never replaced.
Chrootless package script execution (`DPKG_ROOT`) is refused before accessing host
state; installing into offline images needs a separately qualified workflow.

Only after the isolated controller checks pass on a disposable target VM:

```sh
sudo apt install ./target/packages/mastervpn-controller-dev.deb
id -u
sudoedit /etc/mastervpn/controller.env
sudo systemctl start mastervpn.service
/usr/lib/mastervpn/mastervpn-service status
```

Set `MASTERVPN_ALLOWED_UID` to the ordinary user's numeric UID. Run `status` as that
user. Blank, root or invalid UID values refuse startup. Installation never starts
or enables the unit. The supplied unit grants no networking capabilities and
normal `serve` refuses connection requests. The desktop remains a separate package.

Before upgrading or removing this package, explicitly stop the read-only service.
If an experimental controller owns protection, complete its authorized disconnect
or recovery first. Package scripts refuse lab recovery directories, dangling
paths, controller sockets, unexpected runtime files, and a systemd service that
is not inactive or failed. The shared runtime directory may contain only the
coordination lock and maintenance marker. No package script releases networking
protection or removes a VPN journal. Fresh installs also refuse a prior manual
executable/unit installation. Migrate those files explicitly after verifying the
old process is stopped, and preserve the UID configuration when dpkg asks about it.

The controller holds a shared kernel lock on `/run/mastervpn/startup.lock` from
startup through joined request and executor cleanup. Package preflight obtains
an exclusive lock before checking stopped state, then creates the empty root-only
`/run/mastervpn/package-maintenance` directory. The lock prevents a concurrent
controller from starting during the script; the marker blocks startup between
scripts, including after an interrupted package process. Successful configuration
or completed removal/purge removes only that verified empty marker while holding
the exclusive lock. The lock inode is never replaced or removed.

Error-unwind paths keep the marker. Retry or repair the package operation using
the package manager before starting the service. Do not remove coordination files
or the runtime directory to bypass an error. The unit uses
[`RuntimeDirectoryPreserve=yes`](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#RuntimeDirectoryPreserve=)
so a failed startup cannot erase the gate. A controller crash leaves its socket;
the next controller to obtain `/run/mastervpn/control.lock` replaces it. The gate
is local to this boot: `/run` is cleared on reboot, so finish interrupted package
repair before starting after a reboot.

The earlier `0.1.0~dev1` package has neither the lock protocol nor a preserving
unit. On a running systemd host, upgrade preflight requires its old unit to be
masked or absent before changing files. For that one-time transition:

```sh
sudo systemctl stop mastervpn.service
sudo systemctl mask --runtime mastervpn.service
sudo apt install ./path/to/mastervpn-controller-dev_0.1.0~dev4_amd64.deb
# Only after successful package configuration:
sudo systemctl unmask --runtime mastervpn.service
sudo systemctl start mastervpn.service
```

The package preserves that administrator-created mask; it never unmasks it
automatically. An offline host without a running service manager needs no runtime
mask. Fresh manual installations still require the explicit migration above.

```sh
sudo systemctl stop mastervpn.service
sudo apt remove mastervpn-controller-dev
# Optional: remove the controller UID configuration and its service enablement state.
sudo apt purge mastervpn-controller-dev
```

Removal retains the UID configuration; purge removes that conffile. Neither
operation deletes user profiles or keychain credentials. Standard Debian helper
state preserves administrator enablement across reinstall, without enabling the
service on initial install. Upgrade error-unwind scripts do not start a service.
This protocol coordinates participating controllers and package scripts within
one boot; it does not defend against privileged deletion of the lock/marker or
an overridden unit. Actual dpkg/systemd lifecycle qualification, signing and
production networking remain outstanding.

The implementation follows the [Debian maintainer-script lifecycle](https://www.debian.org/doc/debian-policy/ch-maintainerscripts.html)
and [dpkg-deb archive options](https://manpages.debian.org/trixie/dpkg/dpkg-deb.1.en.html).

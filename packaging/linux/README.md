# Read-only controller development package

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
so a failed startup cannot erase the gate. A controller crash also preserves its
stale socket; an administrator must verify the owner process is gone before
removing that exact socket. The gate is local to this boot: `/run` is cleared on
reboot, so finish interrupted package repair before starting after a reboot.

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

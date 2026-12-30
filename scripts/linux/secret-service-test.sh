#!/bin/sh
# Runs the desktop's Secret Service test with a bus, a home and a gnome-keyring of
# its own, so that nobody's keyring is touched. Arguments go to `cargo test`.
set -eu
cargo test -p mastervpn-desktop --lib --locked --no-run "$@"
home=$(mktemp -d)
trap 'rm -rf "$home"' EXIT
mkdir -m 700 "$home/run"
# Cargo and rustup keep their own directories.
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
env -u DISPLAY -u WAYLAND_DISPLAY -u GNOME_KEYRING_CONTROL HOME="$home" XDG_RUNTIME_DIR="$home/run" \
  XDG_DATA_HOME="$home/data" XDG_CONFIG_HOME="$home/config" XDG_CACHE_HOME="$home/cache" \
  dbus-run-session -- sh -eu -c '
    printf synthetic | gnome-keyring-daemon --unlock --components=secrets >/dev/null
    cargo test -p mastervpn-desktop --lib --locked "$@" -- --ignored --exact \
      store::secret_service::tests::secrets_cross_the_bus_encrypted_and_keyring_finds_the_same_items
  ' sh "$@"

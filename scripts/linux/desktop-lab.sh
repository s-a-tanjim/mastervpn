#!/usr/bin/env bash
# Interactive lab: the linux-lab desktop and a lab controller, together in an
# isolated namespace that reaches the internet through NAT. Disposable VM only.
set -euo pipefail
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }

if [[ ${1:-} == --help ]] || { [[ ${1:-} != --root && ${1:-} != --inner ]] && (( $# < 1 || $# > 2 )); }; then
  printf '%s\n' 'Usage: bash scripts/linux/desktop-lab.sh path/to/controller [path/to/mastervpn-desktop]' \
    'Run as your ordinary desktop user inside a disposable VM; it asks for sudo.' \
    'The controller is target/openvpn/openvpn_guard_lab (OpenVPN) or target/debug/mastervpn-service (WireGuard).' \
    'The desktop must be built with --features linux-lab; the default is mastervpn-desktop on PATH.' \
    'Both run in a new network namespace that reaches the internet only through a NAT veth, so connections' \
    'change that namespace, never the VM'"'"'s own routes, firewall or resolver. Close the app to stop and clean up.' \
    'Logs: /var/tmp/mastervpn-desktop-lab/'
  [[ ${1:-} == --help ]] && exit 0 || exit 2
fi

root=$(readlink -f -- "$(dirname -- "${BASH_SOURCE[0]}")/../..")
script=$(readlink -f -- "${BASH_SOURCE[0]}")
logs=/var/tmp/mastervpn-desktop-lab

python3 "$root/scripts/linux/lab_machine.py" "$script"

# Stage 1, ordinary user: remember how to reach this user's display and session bus.
if [[ $1 != --root && $1 != --inner ]]; then
  [[ $(id -u) != 0 ]] || fail 'Run this as your ordinary desktop user, not with sudo; it asks for sudo itself.'
  controller=$(readlink -f -- "$1")
  desktop=$(command -v -- "${2:-mastervpn-desktop}" || true)
  [[ -n $desktop ]] || fail 'mastervpn-desktop is not on PATH; pass the path of a linux-lab desktop build.'
  desktop=$(readlink -f -- "$desktop")
  [[ -x $controller ]] || fail "The controller is not executable: $controller"
  [[ -x $desktop ]] || fail "The desktop is not executable: $desktop"
  [[ -n ${DISPLAY:-}${WAYLAND_DISPLAY:-} ]] || fail 'No DISPLAY or WAYLAND_DISPLAY; run this from a terminal in the VM'"'"'s graphical session.'
  [[ ${DBUS_SESSION_BUS_ADDRESS:-unix:path=} == unix:path=* ]] \
    || fail 'The session bus must be a filesystem socket (unix:path=...); abstract sockets are not reachable from the lab namespace.'
  exec sudo env MASTERVPN_LAB_ON_THIS_MACHINE="${MASTERVPN_LAB_ON_THIS_MACHINE:-}" /bin/bash "$script" --root "$(id -u)" "$controller" "$desktop" \
    "${DISPLAY:-}" "${WAYLAND_DISPLAY:-}" "${XAUTHORITY:-}" "${XDG_RUNTIME_DIR:-}" "${DBUS_SESSION_BUS_ADDRESS:-}"
fi

. "$root/scripts/linux/lab-namespace.sh"
[[ $(id -u) == 0 ]] || fail 'The namespace stages need root.'

# Stage 2, root: the NAT'd namespace.
if [[ $1 == --root ]]; then
  [[ $# == 9 ]] || fail 'Unexpected arguments.'
  lab_require_tools setpriv
  upstream=$(lab_upstream_dns)
  # Any user can make this directory first.
  mkdir -m 0700 -- "$logs" 2>/dev/null || true
  python3 "$root/scripts/linux/lab_machine.py" "$script" "$logs"
  trap lab_outer_down EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  lab_outer_up mvdesk mvdesk0 100.64.79.1 100.64.79.2
  printf '%s\n' "Lab namespace ready; logs in $logs. Close MasterVPN (Quit) to stop."
  status=0
  lab_enter "$script" --inner "$upstream" "${@:2}" || status=$?
  exit "$status"
fi

# Stage 3, inside the namespace: private /run, bus and resolver, then controller and desktop.
[[ $1 == --inner && $# == 10 ]] || fail 'Unexpected inner arguments.'
upstream=$2 uid=$3 controller=$4 desktop=$5
display=$6 wayland=$7 xauthority=$8 runtime=$9 session_bus=${10}
cleanup() {
  if [[ -n ${desktop_pid:-} ]]; then
    kill -TERM "$desktop_pid" >/dev/null 2>&1 || true
    wait "$desktop_pid" >/dev/null 2>&1 || true
  fi
  if [[ -n ${controller_pid:-} ]]; then
    # SIGTERM lets the controller disconnect and release its guard.
    kill -TERM "$controller_pid" >/dev/null 2>&1 || true
    for _ in {1..150}; do kill -0 "$controller_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$controller_pid" >/dev/null 2>&1 || true
    wait "$controller_pid" >/dev/null 2>&1 || true
  fi
  lab_inner_down
  if [[ -n ${held:-} ]]; then
    umount -- "$held" >/dev/null 2>&1 || true
    rmdir -- "$held" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# The private /run would hide the user's runtime directory (Wayland, session
# bus, X authority): hold it outside /run first, then move it back in.
held=
if [[ -n $runtime ]]; then
  [[ $runtime == /run/user/$uid && -d $runtime ]] || fail "XDG_RUNTIME_DIR must be /run/user/$uid."
  held=$(mktemp -d /tmp/mastervpn-desktop-runtime.XXXXXX)
  mount --bind "$runtime" "$held"
fi
lab_inner_up mastervpn-desktop-lab "$upstream"
if [[ -n $held ]]; then
  install -d -m 0755 /run/user
  install -d -m 0700 -o "$uid" "$runtime"
  lab_mount_owned --move "$held" "$runtime"
  rmdir -- "$held"
  held=
fi

case $(basename -- "$controller") in
  openvpn_guard_lab*) command=("$controller" --serve --owner "$uid") ;;
  mastervpn-service*) command=("$controller" serve-lab --allow-uid "$uid") ;;
  *) fail 'The controller must be openvpn_guard_lab or mastervpn-service.' ;;
esac
"${command[@]}" < /dev/null > "$logs/controller.log" 2>&1 &
controller_pid=$!
for _ in {1..100}; do
  [[ -S /run/mastervpn/control.sock ]] && break
  kill -0 "$controller_pid" 2>/dev/null || fail "The controller exited; see $logs/controller.log"
  sleep 0.1
done
[[ -S /run/mastervpn/control.sock ]] || fail "The controller did not listen; see $logs/controller.log"

home=$(getent passwd "$uid" | cut -d: -f6)
user=$(getent passwd "$uid" | cut -d: -f1)
environment=(HOME="$home" USER="$user" LOGNAME="$user" PATH=/usr/local/bin:/usr/bin:/bin)
for pair in DISPLAY="$display" WAYLAND_DISPLAY="$wayland" XAUTHORITY="$xauthority" \
            XDG_RUNTIME_DIR="$runtime" DBUS_SESSION_BUS_ADDRESS="$session_bus"; do
  [[ -z ${pair#*=} ]] || environment+=("$pair")
done
setpriv --reuid="$uid" --regid="$(id -g "$uid")" --init-groups --reset-env \
  env -i "${environment[@]}" "$desktop" > "$logs/desktop.log" 2>&1 &
desktop_pid=$!
wait "$desktop_pid" || true
desktop_pid=

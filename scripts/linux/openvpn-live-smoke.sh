#!/usr/bin/env bash
# Live OpenVPN qualification against a real server. Disposable VM only.
set -euo pipefail
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }

if [[ ${1:-} == --help || $# -lt 2 ]]; then
  printf '%s\n' 'Usage: sudo bash scripts/linux/openvpn-live-smoke.sh path/to/openvpn_guard_lab profile.ovpn [--allow-legacy-crypto] [--dual-stack]' \
    'Connects the OpenVPN controller to the real server in profile.ovpn and checks tunnel traffic, DNS, leaks and cleanup.' \
    'Run only on a disposable VM with internet access. The client runs in a new network namespace that reaches the' \
    'internet only through a NAT veth, so the VM'"'"'s own routes, firewall and resolver are never changed by the controller.' \
    'Only the profile'"'"'s server and its approved hostname lookup may be contacted outside the tunnel; anything else fails.' \
    'Pass --allow-legacy-crypto only for a profile you have chosen to trust with AES-CBC/SHA1 data channels.' \
    'All IPv4 traffic is protected; add --dual-stack when the server also assigns IPv6 (routes must match exactly).'
  [[ ${1:-} == --help ]] && exit 0 || exit 2
fi

python3 "$(dirname -- "${BASH_SOURCE[0]}")/lab_machine.py" "${BASH_SOURCE[0]}"
root=$(readlink -f -- "$(dirname -- "${BASH_SOURCE[0]}")/../..")
. "$root/scripts/linux/lab-namespace.sh"

if [[ $1 != --inner ]]; then
  [[ $(id -u) == 0 ]] || fail 'Run as root on the disposable VM.'
  [[ $# -le 4 ]] || fail 'Unexpected arguments. See --help.'
  binary=$(readlink -f -- "$1")
  profile=$(readlink -f -- "$2")
  legacy=strict family=ipv4
  for option in "${@:3}"; do
    case $option in
      --allow-legacy-crypto) legacy=$option ;;
      --dual-stack) family=dual ;;
      *) fail 'Unexpected option. See --help.' ;;
    esac
  done
  [[ -x $binary ]] || fail 'Build openvpn_guard_lab first.'
  [[ -f $profile && -r $profile ]] || fail 'The profile is not readable.'
  lab_require_tools python3
  upstream=$(lab_upstream_dns)
  trap lab_outer_down EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  lab_outer_up mvlive mvlive0 100.64.77.1 100.64.77.2
  status=0
  lab_enter "$(readlink -f -- "${BASH_SOURCE[0]}")" --inner "$binary" "$profile" "$upstream" "$legacy" "$family" || status=$?
  exit "$status"
fi

# Inner stage: the live namespace, with private /run, /etc, bus and resolver.
[[ $# == 6 ]] || fail 'Unexpected inner arguments.'
binary=$2 profile=$3 upstream=$4 legacy=$5 family=$6
cleanup() {
  if [[ -n ${runner_pid:-} ]]; then
    kill -TERM "$runner_pid" >/dev/null 2>&1 || true
    wait "$runner_pid" >/dev/null 2>&1 || true
  fi
  lab_inner_down
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
lab_inner_up mastervpn-openvpn-live "$upstream"
workdir=$lab_workdir
python3 "$root/scripts/linux/openvpn-live-smoke.py" "$binary" "$profile" "$workdir" "$upstream" "$legacy" "$family" &
runner_pid=$!
wait "$runner_pid"
runner_pid=

# Included in each generated maintainer script; no package files are sourced by root.
present() { [ -e "$1" ] || [ -L "$1" ]; }

idle_journal() {
    # Verified cleanup keeps a system journal directory with only its lock file.
    # A record (device.json) or an uncommitted replacement means owned networking.
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    for entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
        present "$entry" || continue
        [ "${entry##*/}" = device.lock ] && [ -f "$entry" ] && [ ! -L "$entry" ] || return 1
    done
}

session_name() {
    # s and the session UUID's 32 lowercase hex digits.
    hex=${1#s}
    [ "$hex" != "$1" ] && [ "${#hex}" -eq 32 ] || return 1
    case $hex in *[!0123456789abcdef]*) return 1 ;; esac
}

idle_remote_journal() {
    # As idle_journal; the remote-access journal also holds each session's
    # private directory, which the controller removes before the record.
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    for entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
        present "$entry" || continue
        [ ! -L "$entry" ] || return 1
        if [ "${entry##*/}" = device.lock ]; then
            [ -f "$entry" ] || return 1
        else
            session_name "${entry##*/}" && [ -d "$entry" ] || return 1
        fi
    done
}

used_password_entries() {
    # What the controller keeps of unlocks for editing this computer's network.
    # It says nothing of a session, and goes with the next restart.
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    for entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
        present "$entry" || continue
        [ -f "$entry" ] && [ ! -L "$entry" ] || return 1
        case "${entry##*/}" in spent.json|spent.json.new) ;; *) return 1 ;; esac
    done
}

require_idle() {
    # No session owns networking. The argument is an internal test seam;
    # installed scripts always pass /run.
    for name in mastervpn-wireguard-lab mastervpn-openvpn-transport-lab mastervpn-remote-access-lab; do
        if present "$1/$name"; then
            printf '%s\n' 'MasterVPN runtime state remains. Disconnect, finish owned recovery, and stop the controller before changing this package.' >&2
            return 1
        fi
    done
    if present "$1/mastervpn"; then
        if [ ! -d "$1/mastervpn" ] || [ -L "$1/mastervpn" ]; then
            printf '%s\n' 'MasterVPN runtime state remains in an unsafe path.' >&2
            return 1
        fi
        for entry in "$1/mastervpn"/* "$1/mastervpn"/.[!.]* "$1/mastervpn"/..?*; do
            present "$entry" || continue
            case "${entry##*/}" in
                startup.lock|control.lock|control.sock|package-maintenance) ;;
                wireguard|openvpn)
                    idle_journal "$entry" || {
                        printf '%s\n' 'A MasterVPN connection still owns networking. Disconnect it in MasterVPN, then retry.' >&2
                        return 1
                    } ;;
                remote-access)
                    idle_remote_journal "$entry" || {
                        printf '%s\n' 'A MasterVPN connection still owns networking. Disconnect it in MasterVPN, then retry.' >&2
                        return 1
                    } ;;
                host-network)
                    used_password_entries "$entry" || {
                        printf '%s\n' 'MasterVPN runtime state remains in an unsafe path.' >&2
                        return 1
                    } ;;
                *) printf '%s\n' 'MasterVPN runtime state remains. Stop the controller and finish recovery first.' >&2; return 1 ;;
            esac
        done
    fi
}

service_state() {
    timeout 10 systemctl show --property=ActiveState --value mastervpn.service
}

require_stopped() {
    require_idle "$1" || return
    if present "$1/mastervpn/control.sock"; then
        # A live socket means a running controller; a stale one is replaced on start.
        if [ ! -d "$1/systemd/system" ]; then
            printf '%s\n' 'Stop the MasterVPN controller before changing this package.' >&2
            return 1
        fi
    fi
    if [ -d "$1/systemd/system" ]; then
        state=$(service_state) || {
            printf '%s\n' 'Cannot establish that the MasterVPN service is stopped.' >&2
            return 1
        }
        case "$state" in
            inactive|failed) ;;
            *) printf '%s\n' 'Stop mastervpn.service before changing this package.' >&2; return 1 ;;
        esac
    fi
}

stop_idle_service() {
    # Refuse before stopping: a controller stopped while connected keeps
    # blocking the Internet until a user disconnects through a running one.
    require_idle "$1" || return
    [ -d "$1/systemd/system" ] || return 0
    timeout 60 systemctl stop mastervpn.service || return
    # A connection may have started between the check and the stop.
    if ! require_idle "$1"; then
        timeout 30 systemctl start mastervpn.service || :
        return 1
    fi
}

start_service() {
    if [ -d /run/systemd/system ] && [ "$(timeout 10 systemctl is-enabled mastervpn.service 2>/dev/null || :)" = enabled ]; then
        timeout 60 systemctl start mastervpn.service || {
            printf '%s\n' 'mastervpn.service did not start. See: journalctl -u mastervpn.service' >&2
            return 0
        }
    fi
}

maintenance_lock() {
    # The optional UID is an internal rootless-test seam; installed callers use 0.
    directory=$1/mastervpn
    owner=${2:-0}
    if ! present "$directory"; then
        mkdir -m 0755 -- "$directory" 2>/dev/null || :
    fi
    if [ ! -d "$directory" ] || [ -L "$directory" ] || [ "$(stat -c '%u:%a' -- "$directory")" != "$owner:755" ]; then
        printf '%s\n' 'Unsafe controller runtime directory; no package maintenance started.' >&2
        return 1
    fi
    lock=$directory/startup.lock
    if ! present "$lock"; then
        (umask 077; set -C; : > "$lock") 2>/dev/null || :
    fi
    if [ ! -f "$lock" ] || [ -L "$lock" ] || [ "$(stat -c '%u:%a:%h:%s' -- "$lock")" != "$owner:600:1:0" ]; then
        printf '%s\n' 'Unsafe controller startup lock; no package maintenance started.' >&2
        return 1
    fi
    exec 9<> "$lock"
    flock -xn 9 || {
        printf '%s\n' 'A controller or maintenance operation holds the startup lock. Stop it before changing this package.' >&2
        return 1
    }
    if [ "$(stat -c '%d:%i' -- "$lock")" != "$(stat -Lc '%d:%i' -- /proc/self/fd/9)" ]; then
        printf '%s\n' 'The controller startup lock changed.' >&2
        return 1
    fi
}

validate_marker() {
    if [ ! -d "$1" ] || [ -L "$1" ] || [ "$(stat -c '%u:%a' -- "$1")" != "${2:-0}:700" ]; then
        printf '%s\n' 'Unsafe package maintenance marker; manual investigation is required.' >&2
        return 1
    fi
    for entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
        if present "$entry"; then
            printf '%s\n' 'Unexpected package maintenance contents; nothing was removed.' >&2
            return 1
        fi
    done
}

begin_maintenance() {
    maintenance_lock "$1" "${2:-0}" || return
    require_stopped "$1" || return
    marker=$1/mastervpn/package-maintenance
    if ! present "$marker"; then
        mkdir -m 0700 -- "$marker" || return
    fi
    validate_marker "$marker" "${2:-0}" || return
    # fd 9 protects this script. The marker protects the gaps between dpkg scripts.
}

finish_maintenance() {
    marker=$1/mastervpn/package-maintenance
    present "$marker" || return 0
    maintenance_lock "$1" "${2:-0}" || return
    require_stopped "$1" || return
    validate_marker "$marker" "${2:-0}" || return
    rmdir -- "$marker"
    # Keep startup.lock forever within this boot: unlinking it would split ownership.
}

packaged_controller() {
    # The controller at its installed path belongs to a MasterVPN package. While
    # one package replaces another, dpkg runs scripts of the package being
    # installed before it deletes the other's files, and the other way round.
    present "$1/usr/lib/mastervpn/mastervpn-service" || return 1
    owner=$(dpkg-query --search /usr/lib/mastervpn/mastervpn-service 2>/dev/null) || return 1
    case ${owner%%: *} in
        mastervpn|mastervpn-controller|mastervpn-controller-dev) ;;
        *) return 1 ;;
    esac
}

removal_mask() {
    # The mask a removed package leaves until its purge. deb-systemd-helper
    # records its own masks, so an administrator's is told apart and kept.
    [ -L "$1/etc/systemd/system/mastervpn.service" ] &&
        [ "$(readlink "$1/etc/systemd/system/mastervpn.service")" = /dev/null ] &&
        [ -f "$1/var/lib/systemd/deb-systemd-helper-masked/mastervpn.service" ]
}

require_no_manual_install() {
    for name in usr/lib/mastervpn/mastervpn-service etc/systemd/system/mastervpn.service etc/systemd/system/mastervpn.service.d; do
        if present "$1/$name"; then
            case $name in
                */mastervpn-service) ! packaged_controller "$1" || continue ;;
                */mastervpn.service) ! removal_mask "$1" || continue ;;
            esac
            printf '%s\n' 'An unmanaged MasterVPN installation exists. Migrate it explicitly before installing this package.' >&2
            return 1
        fi
    done
}

require_upgrade_coordination() {
    [ -n "$2" ] || return 0
    if dpkg --compare-versions "$2" ge '0.1.0~dev2'; then
        return 0
    fi
    # Older units delete their runtime directory on exit and older binaries do
    # not participate in the lock. Their systemd startup must first be masked.
    if [ -d "$1/systemd/system" ]; then
        state=$(timeout 10 systemctl show --property=LoadState --value mastervpn.service) || return 1
        case "$state" in
            masked|not-found) ;;
            *) printf '%s\n' 'The old controller lacks startup coordination. Stop and runtime-mask mastervpn.service before upgrading; unmask it explicitly after successful configuration.' >&2; return 1 ;;
        esac
    fi
}

replaced_by_other_package() {
    # prerm's arguments: dpkg itself replaces this package with the other one
    # that carries lockdown.
    [ "$1" = remove ] && [ "${2:-}" = in-favour ] || return 1
    case ${3:-} in mastervpn|mastervpn-controller) ;; *) return 1 ;; esac
}

package_run() {
    # Names the program that started dpkg, by process, start time and boot. apt
    # starts dpkg several times in one run.
    runner=$(sed -n 's/^PPid:[[:space:]]*//p' "/proc/$PPID/status") || return 1
    started=$(sed 's/.*) //' "/proc/$runner/stat" | cut -d ' ' -f 20) || return 1
    [ -n "$started" ] || return 1
    printf '%s %s %s\n' "$(cat /proc/sys/kernel/random/boot_id)" "$runner" "$started"
}

hand_over_lockdown() {
    # apt removes the old package completely before it unpacks the new one, and
    # tells neither. Keep a copy of the lockdown setting that only a package
    # configured in the same run takes over; after any other removal it is void.
    rm -rf -- "$1/switch"
    present "$1/lockdown.json" || return 0
    (umask 077; mkdir -- "$1/switch"; package_run > "$1/switch/run") &&
        cp -pP -- "$1/lockdown.json" "$1/switch/lockdown.json"
}

take_over_lockdown() {
    present "$1/switch" || return 0
    if ! present "$1/lockdown.json" && present "$1/switch/lockdown.json" &&
        run=$(package_run) && [ "$run" = "$(cat "$1/switch/run")" ]; then
        mv -- "$1/switch/lockdown.json" "$1/lockdown.json"
        /usr/lib/mastervpn/mastervpn-service lockdown restore ||
            printf '%s\n' 'Blocking traffic without VPN could not start yet; mastervpn.service tries again.' >&2
    fi
    rm -rf -- "$1/switch"
}

network_edits() {
    # Edits of this computer's connections that can still be undone.
    present "$1/host-network/original.json" || present "$1/host-network/pending.json"
}

revert_unkept_network_change() {
    # The stopping controller reverts it. This is for one that was not running,
    # or could not: nothing would revert it after the removal.
    present "$1/host-network/pending.json" || return 0
    timeout 60 "$2/mastervpn-service" restore-host-network --unkept 2>/dev/null ||
        printf '%s\n' "A network change that was not kept could not be reverted. Its previous settings are in $1/host-network/pending.json" >&2
}

forget_state() {
    # A kept edit is the user's own. What undoes it outlives the package.
    if ! network_edits "$1"; then
        rm -rf -- "$1"
        return
    fi
    for entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
        [ "${entry##*/}" = host-network ] || rm -rf -- "$entry"
    done
    printf '%s\n' "The original settings of this computer's edited connections stay in $1/host-network. To undo the edits, install MasterVPN again and run: sudo /usr/lib/mastervpn/mastervpn-service restore-host-network"
}

reload_manager() {
    if [ -d /run/systemd/system ]; then
        timeout 10 systemctl daemon-reload
    fi
}

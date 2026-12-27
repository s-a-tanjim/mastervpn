#!/usr/bin/env python3
"""VirtualBox VMs of MikroTik CHR and OpenWrt beside the Windows lab's client and server VMs.

Run on the host as the user who owns those VMs; nothing here needs root:

    router-vms.py create chr
    router-vms.py create openwrt --key KEY.pub    # what `independent-peer.py key` prints on the server VM
    router-vms.py start|stop|delete chr|openwrt   # delete removes the VM and its disk
    router-vms.py status
    router-vms.py clean                           # deletes both, and the downloaded images

It creates and changes only the VMs mastervpn-lab-chr and mastervpn-lab-openwrt. Their only network
is the lab's internal one (`ranet`): no bridge, no NAT, nothing of the host's. Images are downloaded
from their vendors into DIRECTORY (default ~/.local/share/mastervpn-lab) and used only when their
SHA-256 is the published one. 60 MB of downloads, about 400 MB of disk, 640 MB of memory with both.

A CHR takes its configuration once, from `independent-peer.py up` on the server VM: delete and
create it again after each `down`. VirtualBox VMs do not start while a Multipass VM runs."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "linux"))
import independent_servers as servers  # noqa: E402

NETWORK = "ranet"
DIRECTORY = Path.home() / ".local/share/mastervpn-lab"
VMS = {"chr": "mastervpn-lab-chr", "openwrt": "mastervpn-lab-openwrt"}
CARDS = {"chr": [servers.MACS["lab"]], "openwrt": [servers.OPENWRT_MACS[name] for name in servers.OPENWRT_VM]}
MEMORY = {"chr": 384, "openwrt": 256}


def manage(*arguments):
    done = subprocess.run(["VBoxManage", *map(str, arguments)], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if done.returncode:
        raise RuntimeError(f"VBoxManage {arguments[0]}: {done.stderr.strip()[-400:]}")
    return done.stdout


def listed(which="vms"):
    return set(re.findall(r'^"(.*)" \{', manage("list", which), re.MULTILINE))


def creation(kind, disk, folder):
    """The VBoxManage commands that make the VM."""
    name = VMS[kind]
    cards = [part for number, mac in enumerate(CARDS[kind], 1) for part in (
        f"--nic{number}=intnet", f"--intnet{number}={NETWORK}", f"--nic-type{number}=virtio", f"--mac-address{number}={mac.replace(':', '').upper()}")]
    return [["createvm", f"--name={name}", "--ostype=Linux26_64", "--register", f"--basefolder={folder}"],
            ["modifyvm", name, f"--memory={MEMORY[kind]}", "--cpus=1", "--firmware=bios", "--audio-enabled=off", "--rtc-use-utc=on", *cards],
            ["storagectl", name, "--name=disk", "--add=ide"],
            ["storageattach", name, "--storagectl=disk", "--port=0", "--device=0", "--type=hdd", f"--medium={disk}"]]


def create(kind, folder, key):
    if VMS[kind] in listed():
        raise RuntimeError(f"{VMS[kind]} exists: delete it first")
    if kind == "openwrt" and not key:
        raise RuntimeError("--key is needed: OpenWrt takes no password")
    image = servers.fetch_image(kind, folder)
    raw, disk = folder / f"{VMS[kind]}.img", folder / f"{VMS[kind]}.vdi"
    disk.unlink(missing_ok=True)
    shutil.copyfile(image, raw)
    try:
        if kind == "openwrt":
            servers.put_files(raw, {"/etc/uci-defaults/99-lab": servers.openwrt_setup(servers.OPENWRT_VM),
                                    "/etc/dropbear/authorized_keys": key.read_text()})
        manage("convertfromraw", raw, disk, "--format=VDI")
    finally:
        raw.unlink()
    for command in creation(kind, disk, folder):
        manage(*command)


def stop(kind):
    if VMS[kind] in listed("runningvms"):
        manage("controlvm", VMS[kind], "poweroff")
        # VirtualBox holds the VM's lock a little longer.
        time.sleep(2)


def delete(kind):
    stop(kind)
    if VMS[kind] in listed():
        manage("unregistervm", VMS[kind], "--delete")


def main():
    parser = argparse.ArgumentParser(description="Router VMs for the Windows lab; see the docstring.")
    parser.add_argument("command", choices=["create", "start", "stop", "delete", "status", "clean"])
    parser.add_argument("kind", nargs="?", choices=list(VMS))
    parser.add_argument("--key", type=Path, help="the public SSH key that may sign in to OpenWrt")
    parser.add_argument("--directory", type=Path, default=DIRECTORY)
    args = parser.parse_args()
    if args.command not in ("status", "clean") and not args.kind:
        parser.error("which one: chr or openwrt?")
    if not shutil.which("VBoxManage"):
        print("SKIP: VBoxManage is not installed")
        return 3
    folder = args.directory.resolve()
    try:
        if args.command == "create":
            create(args.kind, folder, args.key)
        elif args.command == "start":
            manage("startvm", VMS[args.kind], "--type=headless")
        elif args.command == "stop":
            stop(args.kind)
        elif args.command == "delete":
            delete(args.kind)
        elif args.command == "clean":
            for kind in VMS:
                delete(kind)
                (folder / servers.IMAGES[kind].name).unlink(missing_ok=True)
        all_vms, running = listed(), listed("runningvms")
    except servers.Unavailable as reason:
        print(f"SKIP: {reason}")
        return 3
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"router-vms.py {args.command}: {error}")
    for name in VMS.values():
        print(f"{name}: {'running' if name in running else 'stopped' if name in all_vms else 'absent'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Offline checks of what keeps root's lab scripts off a computer somebody uses; no root required."""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import lab_evidence
import lab_machine
import root_directory

HERE = Path(__file__).resolve().parent
# Each demands root, and is started by hand or by CI. The other files that do are started by these.
ENTRIES = {"app-rules-smoke.py", "controller-smoke.py", "desktop-lab.sh", "host-network-smoke.py", "independent-peer.py", "lab-headscale.py",
           "openvpn-guard-smoke.sh", "openvpn-live-smoke.sh", "openvpn-phone-smoke.sh", "openvpn-session-smoke.sh", "openvpn-tun-smoke.sh", "other-vpn-matrix.py", "other-vpn-server.py",
           "remote-access-peer.sh", "remote-access-smoke.py", "wireguard-smoke.sh"}
STARTED_BY_THEM = {"desktop-smoke.py", "domain-rules-smoke.py", "network-controller-smoke.py", "openvpn-live-smoke.py", "openvpn-session-smoke.py"}


class Machine(unittest.TestCase):
    def guard(self, answer, status, *directories, override=""):
        """lab_machine.py as a shell script runs it, with a systemd-detect-virt that answers this; None: there is none."""
        with tempfile.TemporaryDirectory() as programs:
            if answer is not None:
                fake = Path(programs, "systemd-detect-virt")
                fake.write_text(f'#!/bin/sh\n[ "$*" = --vm ] || exit 9\necho {answer}\nexit {status}\n')
                fake.chmod(0o755)
            return subprocess.run([sys.executable, "-B", HERE / "lab_machine.py", "/lab/some-smoke.sh", *directories], capture_output=True, text=True,
                                  env={"PATH": programs, lab_machine.OVERRIDE: override})

    def test_only_a_virtual_machine_will_do(self):
        for vm in ("kvm", "oracle", "microsoft"):
            done = self.guard(vm, 0)
            self.assertEqual((done.returncode, done.stderr), (0, ""), vm)
        for answer, status in (("none", 1), ("none", 0), ("", 0), ("kvm", 1), (None, None)):
            with self.subTest(answer=answer, status=status):
                done = self.guard(answer, status)
                self.assertEqual(done.returncode, 1)
                self.assertRegex(done.stderr, "^some-smoke.sh .*sudo env MASTERVPN_LAB_ON_THIS_MACHINE=yes")

    def test_the_override_is_one_word(self):
        self.assertEqual(self.guard("none", 1, override="yes").returncode, 0)
        for other in ("1", "no", "YES"):
            self.assertEqual(self.guard("none", 1, override=other).returncode, 1, other)

    def test_a_planted_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            real, link = Path(folder, "real"), Path(folder, "link")
            real.mkdir(mode=0o755)
            link.symlink_to(real)
            self.assertEqual(self.guard("kvm", 0, real, Path(folder, "missing")).returncode, 0)
            self.assertIn("link must be a directory", self.guard("kvm", 0, real, link).stderr)
            # The override is about the machine alone.
            self.assertEqual(self.guard("none", 1, link, override="yes").returncode, 1)

    def test_every_root_script_asks(self):
        demands_root = re.compile(r"geteuid\(\)|\$EUID|\$\(id -u\) == 0")
        scripts = [path for path in HERE.iterdir() if path.suffix in (".py", ".sh") and not path.name.startswith("test_")]
        # root_directory.py compares owners.
        self.assertEqual({path.name for path in scripts if demands_root.search(path.read_text())} - {"root_directory.py"}, ENTRIES | STARTED_BY_THEM)
        for name in ENTRIES:
            text = (HERE / name).read_text()
            asks = re.search(r"^ *lab_machine\.require_vm\(__file__\)$" if name.endswith(".py") else r'^.*python3 "\S*(.*BASH_SOURCE.*)?/?lab_machine\.py" ',
                             text, re.MULTILINE)
            self.assertTrue(asks, name)


class Directories(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name, "lab")

    def refused(self, create=True):
        with self.assertRaisesRegex(SystemExit, "must be a directory of root's"):
            root_directory.claim(self.path, create)

    def test_a_new_one_is_closed_to_others(self):
        self.assertEqual(root_directory.claim(self.path), self.path)
        self.assertEqual(self.path.stat().st_mode & 0o022, 0)
        self.assertEqual(root_directory.claim(self.path), self.path)

    def test_nothing_is_made_unless_asked(self):
        root_directory.claim(self.path, create=False)
        self.assertFalse(self.path.exists())

    def test_a_planted_link_is_refused(self):
        for target in (self.path.parent, self.path.parent / "missing"):
            self.path.symlink_to(target)
            self.refused()
            self.refused(create=False)
            self.path.unlink()
        self.assertFalse((self.path.parent / "missing").exists())

    def test_what_others_own_or_can_write_is_refused(self):
        self.path.mkdir()
        for mode in (0o775, 0o757, 0o1777):
            self.path.chmod(mode)
            self.refused()
        self.path.chmod(0o755)
        with mock.patch.object(root_directory.os, "geteuid", return_value=os.geteuid() + 1):
            self.refused()

    def test_a_file_is_refused(self):
        self.path.touch()
        self.refused()

    def test_evidence_is_not_written_through_a_planted_link(self):
        self.path.symlink_to(self.path.parent)
        with mock.patch.object(lab_evidence, "DIRECTORY", self.path / "logs"), self.assertRaisesRegex(RuntimeError, "must be a directory"):
            lab_evidence.save("case", [], [], [])


class Serving(unittest.TestCase):
    def test_it_says_what_is_up(self):
        spec = importlib.util.spec_from_file_location("independent_peer", HERE / "independent-peer.py")
        peer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(peer)
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            with mock.patch.multiple(peer, PEER=folder / "peer", STATE=folder / "peer/independent", NAMESPACE=folder / "rasrv", VM=False):
                self.assertEqual(peer.serving(), "nothing")
                peer.PEER.mkdir()
                self.assertEqual(peer.serving(), "nothing", "The VM was restarted.")
                peer.NAMESPACE.touch()
                self.assertEqual(peer.serving(), "peer peer")
                peer.STATE.write_text('{"server": "chr", "router": "openwrt"}')
                self.assertEqual(peer.serving(), "chr openwrt")


if __name__ == "__main__":
    unittest.main()

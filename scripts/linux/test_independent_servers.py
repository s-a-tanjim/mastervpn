#!/usr/bin/env python3
"""Offline checks of the servers and routers that are not ours: their images' checksums, the
configurations written for them and what the cases expect of them; no root required."""
import contextlib
import dataclasses
import gzip
import hashlib
import importlib.util
import io
import itertools
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

import independent_cases
import independent_servers as servers

HERE = Path(__file__).resolve().parent


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


smoke = load(HERE / "remote-access-smoke.py")
router_vms = load(HERE.parent / "windows/router-vms.py")
peer = load(HERE / "independent-peer.py")


class Images(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.cache = Path(directory.name)

    def fetch(self, packed, sha256):
        """fetch_image("chr") with `packed` as what the vendor's server sends."""
        source = self.cache / "vendor"
        source.write_bytes(packed)
        image = dataclasses.replace(servers.IMAGES["chr"], url=source.as_uri() + ".zip", sha256=sha256)
        source.rename(self.cache / "vendor.zip")
        with mock.patch.dict(servers.IMAGES, chr=image), mock.patch("builtins.print"):
            return servers.fetch_image("chr", self.cache / "images")

    def packed(self):
        with zipfile.ZipFile(self.cache / "made", "w") as archive:
            archive.writestr("chr.img", b"disk")
        return (self.cache / "made").read_bytes()

    def test_the_published_file_is_unpacked(self):
        packed = self.packed()
        disk = self.fetch(packed, hashlib.sha256(packed).hexdigest())
        self.assertEqual(disk.read_bytes(), b"disk")
        self.assertEqual([path.name for path in disk.parent.iterdir()], [disk.name])

    def test_another_file_or_no_checksum_is_refused(self):
        for sha256 in ("0" * 64, "", "RECORD-THE-CHECKSUM"):
            with self.subTest(sha256=sha256), self.assertRaises(servers.Unavailable):
                self.fetch(self.packed(), sha256)
            self.assertFalse((self.cache / "images" / servers.IMAGES["chr"].name).exists())

    def test_every_image_is_pinned_and_from_its_vendor(self):
        for image in servers.IMAGES.values():
            self.assertRegex(image.sha256, r"^[0-9a-f]{64}$")
            self.assertRegex(image.url, r"^https://(download\.mikrotik\.com|downloads\.openwrt\.org)/")

    def test_a_signature_after_the_compressed_image_is_ignored(self):
        packed, target = self.cache / "image.gz", self.cache / "image"
        packed.write_bytes(gzip.compress(b"disk" * 1000) + b"signature")
        servers.unpack(packed, target)
        self.assertEqual(target.read_bytes(), b"disk" * 1000)
        packed.write_bytes(gzip.compress(b"disk" * 1000)[:-12])
        with self.assertRaises(servers.Unavailable):
            servers.unpack(packed, target)


# What RouterOS 7.25 takes, from https://manual.mikrotik.com/docs/7.25/cli-reference/ and the path.
DOCUMENTED = {
    "/interface/sstp-server/server/set": {"enabled", "port", "certificate", "authentication", "tls-version", "pfs", "ciphers", "default-profile"},
    "/interface/ovpn-server/server/add": {"name", "protocol", "port", "mode", "netmask", "certificate", "auth", "cipher", "tls-version",
                                          "require-client-certificate", "default-profile", "disabled"},
    "/interface/l2tp-server/server/set": {"enabled", "use-ipsec", "ipsec-secret", "authentication", "default-profile"},
    "/interface/pptp-server/server/set": {"enabled", "authentication", "default-profile"},
    "/ip/ipsec/mode-config/add": {"name", "address-pool", "address-prefix-length", "system-dns", "static-dns"},
    "/ip/ipsec/profile/add": {"name", "hash-algorithm", "enc-algorithm", "dh-group", "dpd-interval"},
    "/ip/ipsec/proposal/add": {"name", "auth-algorithm", "enc-algorithm", "pfs-group"},
    "/ip/ipsec/peer/add": {"name", "address", "exchange-mode", "passive", "profile", "disabled"},
    "/ip/ipsec/identity/add": {"peer", "auth-method", "certificate", "secret", "my-id", "remote-id", "generate-policy", "mode-config",
                               "policy-template-group"},
    "/ip/ipsec/policy/add": {"template", "group", "proposal", "src-address", "dst-address"},
    "/certificate/import": {"file-name", "name", "passphrase", "trusted"},
    "/radius/add": {"service", "address", "secret", "timeout"},
}


class RouterOs(unittest.TestCase):
    def parts(self, site):
        return servers.routeros_script(site, smoke.NAME, "alice", 'pa"s$', "psk", "radius", "PRIVATE=", "PUBLIC=")

    def script(self, site):
        imported, with_certificate = self.parts(site)
        return imported + "\n".join(with_certificate)

    def test_secrets_are_quoted(self):
        self.assertIn(r'password="pa\"s\$"', self.script(servers.NAMESPACE_SITE))
        self.assertEqual(servers.quoted("a\\?"), r'"a\\\?"')

    def test_only_the_harness_can_sign_in(self):
        script = self.script(servers.NAMESPACE_SITE)
        self.assertIn("/ip/firewall/filter/add chain=input protocol=tcp dst-port=22 action=drop", script)
        self.assertIn("dst-port=22 src-address=!fe80::1/128 action=drop", script)
        self.assertIn("/ip/service/disable [find dynamic=no name!=ssh]", script)

    def test_the_import_keeps_its_own_session(self):
        lines = self.parts(servers.NAMESPACE_SITE)[0].splitlines()
        established, ssh = lines[-2:]
        self.assertIn("connection-state=established action=accept", established)
        self.assertIn("dst-port=22", ssh)
        self.assertFalse([line for line in lines[:-3] if "chain=input" in line])

    def test_management_leaves_from_the_address_the_chr_lets_in(self):
        with mock.patch.object(peer, "run") as run, mock.patch.object(peer.time, "sleep"), \
                mock.patch.object(peer.subprocess, "run"):
            run.return_value = ""
            peer.chr_topology()
        orders = [" ".join(map(str, call.args)) for call in run.call_args_list]
        added, silent, up = (orders.index(f"ip -n rasrv {order}") for order in (
            "tuntap add dev tmanagement mode tap", "link set tmanagement addrgenmode none", "link set tmanagement up"))
        self.assertTrue(added < silent < up)
        self.assertIn(f"ip -n rasrv -6 addr add {servers.NAMESPACE_SITE.manager}/64 dev tmanagement nodad", orders)

    def test_only_what_this_release_documents(self):
        for site in (servers.NAMESPACE_SITE, servers.vm_site("fe80::2")):
            seen = set()
            for line in self.script(site).splitlines():
                command, *parameters = shlex.split(line)
                if command in DOCUMENTED:
                    seen.add(command)
                    self.assertLessEqual({parameter.partition("=")[0] for parameter in parameters}, DOCUMENTED[command], line)
            self.assertEqual(seen, set(DOCUMENTED))
            # A floor of TLS 1.2 has one spelling: `any` is TLS 1.0 to 1.2.
            self.assertEqual(re.findall(r"tls-version=(\S+)", self.script(site)), ["only-1.2"] * 3)

    def test_a_refusal_names_the_line_without_its_secrets(self):
        script = 'one\n/ppp/secret/add name="alice" password="pa\\"s" service=any\n'
        self.assertEqual(servers.refusal(script, "syntax error (line 2 column 9)\r\n"),
                         'syntax error (line 2 column 9)\n  line 2: /ppp/secret/add name="alice" password=... service=any')
        # The trace ends with the import's own line; what it printed before is noise.
        self.assertEqual(servers.refusal(script, "  files-imported: 1\r\nScript Error: no such item (/ppp/secret/add (service); line 2) (:import; line 1)\r\n"),
                         "Script Error: no such item (/ppp/secret/add (service); line 2) (:import; line 1)\n"
                         '  line 2: /ppp/secret/add name="alice" password=... service=any')
        for unknown in ("bad command name", "syntax error (line 9 column 1)"):
            self.assertEqual(servers.refusal(script, unknown), unknown)

    def test_the_import_names_no_certificate(self):
        for site, commands in ((servers.NAMESPACE_SITE, 7), (servers.vm_site("fe80::2"), 5)):
            imported, with_certificate = self.parts(site)
            self.assertNotIn(" certificate=", imported)
            self.assertEqual(len(with_certificate), commands)
            for command in with_certificate:
                self.assertIn(" certificate=server ", command)
                # Sent over SSH and shown in errors.
                self.assertNotRegex(command, r'["$;\[]|secret|password')

    def test_a_certificate_is_waited_for_and_nothing_else_is(self):
        unknown = RuntimeError(f"ssh: {servers.CERTIFICATE_UNKNOWN} (/interface/sstp-server/server/set (certificate); line 1)")
        clock = itertools.count()
        with mock.patch.object(peer, "chr_run") as run, mock.patch.object(peer.time, "sleep"), \
                mock.patch.object(peer.time, "time", side_effect=lambda: next(clock)), contextlib.redirect_stdout(io.StringIO()):
            run.side_effect = [unknown, unknown, ""]
            peer.chr_with_certificate("/x certificate=server")
            self.assertEqual(run.call_count, 3)
            # Printed with exit status 0.
            run.side_effect = [f"{servers.CERTIFICATE_UNKNOWN}\r\n", ""]
            peer.chr_with_certificate("/x certificate=server")
            for answer in (RuntimeError("ssh: syntax error"), ["bad command name"]):
                run.side_effect = answer
                run.reset_mock()
                with self.assertRaisesRegex(RuntimeError, "syntax error|bad command"):
                    peer.chr_with_certificate("/x certificate=server")
                self.assertEqual(run.call_count, 1)
            run.side_effect = unknown
            with self.assertRaisesRegex(RuntimeError, "/x certificate=server.*does not match any value"):
                peer.chr_with_certificate("/x certificate=server")

    @contextlib.contextmanager
    def chr(self, *answers):
        """A CHR's folder, and the commands that `answers` answer."""
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            with mock.patch.object(peer, "PEER", folder), mock.patch.object(peer, "CHR_SOCKET", folder / "chr.mux"), \
                    mock.patch.object(peer, "run", side_effect=answers) as run:
                yield run

    def test_commands_share_one_login(self):
        shared, fresh = peer.chr_options(True), peer.chr_options(False)
        self.assertLessEqual({"ControlMaster=auto", f"ControlPath={peer.CHR_SOCKET}"}, set(shared))
        self.assertEqual([option for option in fresh if option.startswith("Control")], ["ControlPath=none"])
        for options in (shared, fresh):
            self.assertLessEqual({"ServerAliveInterval=5", "ServerAliveCountMax=3", "NumberOfPasswordPrompts=1"}, set(options))
            self.assertEqual(options[::2], ["-o"] * (len(options) // 2))
        # What ssh binds first is this and "." with 16 characters; sun_path has 108 bytes with its end.
        self.assertLess(len(str(peer.CHR_SOCKET)) + 17, 108)
        for program in ("ssh", "scp"):
            with self.chr("ready") as run:
                peer.chr_login("password", program, "x")
                self.assertIn(f"ControlPath={peer.CHR_SOCKET}", run.call_args.args)

    def test_the_new_password_is_tried_by_a_login_of_its_own(self):
        with self.chr("ready", "", "ready") as run, mock.patch.object(peer, "private", side_effect=lambda path, text: path.write_text(text) and path):
            peer.chr_first_login()
            paths = [next(part for part in call.args if str(part).startswith("ControlPath=")) for call in run.call_args_list]
            self.assertEqual(paths, ["ControlPath=none", "ControlPath=none", f"ControlPath={peer.CHR_SOCKET}"])

    def test_a_refused_login_says_why_and_is_not_repeated(self):
        with self.chr(peer.Failed("admin@chr: Permission denied (publickey,password).", 255)) as run:
            peer.CHR_SOCKET.touch()
            with self.assertRaisesRegex(RuntimeError, "Permission denied.*RouterOS refuses logins that follow each other closely"):
                peer.chr_run(":put ready")
            self.assertEqual(run.call_count, 1)

    def test_a_lost_connection_is_replaced_once(self):
        lost = peer.Failed("ssh: ", 255)
        with self.chr(lost, "", "ready") as run:
            peer.CHR_SOCKET.touch()
            self.assertEqual(peer.chr_run(":put ready"), "ready")
            self.assertIn("exit", run.call_args_list[1].args)
        with self.chr(lost, "", lost) as run:
            peer.CHR_SOCKET.touch()
            self.assertRaises(peer.Failed, peer.chr_run, ":put ready")
            self.assertEqual(run.call_count, 3)
        # RouterOS refused the command, or there was no connection to lose.
        for error, connected in ((peer.Failed("bad command name", 1), True), (lost, False)):
            with self.chr(error) as run:
                if connected:
                    peer.CHR_SOCKET.touch()
                self.assertRaises(peer.Failed, peer.chr_run, "x")
                self.assertEqual(run.call_count, 1)

    def test_what_ssh_says_about_its_connection_is_no_answer(self):
        with self.chr("mux_client_request_session: read from master failed: Broken pipe\r\n"):
            peer.chr_order("/x")

    def test_down_ends_the_shared_connection_and_a_stale_socket(self):
        for answer in ("Exit request sent.", "Control socket connect: Connection refused", subprocess.TimeoutExpired("ssh", 10)):
            with self.subTest(answer=answer), self.chr(answer, "") as run, mock.patch.object(peer, "base") as base:
                peer.CHR_SOCKET.touch()
                base.side_effect = lambda *_: self.assertFalse(peer.CHR_SOCKET.exists())
                peer.down()
                base.assert_called_once_with("down")
                self.assertEqual(run.call_args_list[0].args, ("ssh", "-o", f"ControlPath={peer.CHR_SOCKET}", "-O", "exit", "chr"))
        with self.chr() as run:
            peer.chr_close()
            run.assert_not_called()

    def test_every_name_it_uses_exists(self):
        for site in (servers.NAMESPACE_SITE, servers.vm_site("fe80::2")):
            script = self.script(site)
            links = {*site.links, "servers", "wireguard"}
            self.assertEqual({name for name in re.findall(r"interface=(\S+)", script)} - links, set())
            pools = set(re.findall(r"pool/add name=(\S+)", script))
            self.assertLessEqual(set(re.findall(r"(?:remote-address|address-pool)=(\S+)", script)), pools)
            peers = re.findall(r"ipsec/peer/add name=(\S+)", script)
            self.assertCountEqual(peers, re.findall(r"identity/add peer=(\S+)", script))
            self.assertEqual(any(":" in line.split("address=")[1].split()[0] for line in script.splitlines() if "/address/add" in line),
                             site.carries_ipv6)

    def test_one_ike_server_at_a_time(self):
        for protocol in smoke.PROFILES:
            order = servers.routeros_command("select", f"{protocol} connect")
            self.assertEqual("/ip/ipsec/peer/enable" in order, protocol.startswith("ikev2"))
            self.assertIn(f"l2tp-server/server/set enabled={'yes' if protocol == 'l2tp' else 'no'}", order)
        self.assertIn("lifetime=3m", servers.routeros_command("select", "l2tp rekey"))
        # No protocol's name begins another's, or `select` would enable both.
        self.assertFalse([(a, b) for a in servers.IDENTITIES for b in servers.IDENTITIES if a != b and b.startswith(a)])

    def test_unknown_commands_are_refused(self):
        for verb, argument in (("outage", "maybe"), ("mppe", "40"), ("certificate", "ca"), ("sstp-tls", "min-1.2"), ("reboot", "")):
            with self.subTest(verb=verb), self.assertRaises((ValueError, KeyError)):
                servers.routeros_command(verb, argument)

    def test_answers(self):
        self.assertEqual(servers.spis("spi 0x2\r\nspi 0x1\r\nnatt true\r\n"), "spi 0x1 spi 0x2 espinudp")
        self.assertEqual(servers.spis("spi 0x2\nnatt true\nnatt false\n"), "spi 0x2")
        self.assertEqual(servers.spis(""), "")
        self.assertEqual(servers.since_mark(f"old\n{servers.LOG_MARK} a b\nold\n{servers.LOG_MARK} c d\nnew"), f"{servers.LOG_MARK} c d\nnew")

    def test_link_local(self):
        self.assertEqual(servers.link_local("52:54:00:12:34:56"), "fe80::5054:ff:fe12:3456")


class OpenWrt(unittest.TestCase):
    def test_each_place_sets_up_its_own_cards(self):
        namespace, vm = (servers.openwrt_setup(place) for place in (servers.OPENWRT_NAMESPACE, servers.OPENWRT_VM))
        for mac in servers.OPENWRT_MACS.values():
            self.assertIn(mac, namespace)
        self.assertNotIn("management", vm)
        self.assertNotIn("ip6", vm)
        self.assertNotIn("nf_conntrack", namespace + vm)

    def test_the_port_of_a_flow_is_the_one_the_server_sees(self):
        flow = ("ipv4 2 udp 17 58 src=172.31.5.2 dst=198.18.0.2 sport=4500 dport=4500 packets=1 bytes=9 "
                "src=198.18.0.2 dst=172.31.9.2 sport=4500 dport=61000 packets=1 bytes=9 mark=0 use=2\n")
        self.assertEqual(servers.nat_ports(flow + flow.replace(" udp 17", " tcp 6"), "198.18.0.2"), {61000})
        self.assertEqual(servers.nat_ports(flow, "198.18.0.20"), set())

    def test_the_usual_timeouts_are_restored(self):
        self.assertRegex(servers.openwrt_command("udp-timeout", "60 180"), r"udp_timeout=60 .*timeout_stream=180$")
        self.assertRegex(servers.openwrt_command("udp-timeout", "10"), r"udp_timeout=10 .*timeout_stream=10$")
        with self.assertRaises(ValueError):
            servers.openwrt_command("wan-mtu", "1400; reboot")


class Expectations(unittest.TestCase):
    def test_every_limit_names_a_case(self):
        windows = load(HERE.parent / "windows/remote-access-smoke.py")
        known = {*smoke.CASES, *windows.CASES}
        for kind, limits in servers.LIMITS.items():
            self.assertEqual(set(limits) - known, set(), kind)
        self.assertLessEqual(servers.CHR_TCP_CASES | servers.NEEDS_OPENWRT, known)

    def test_what_the_servers_cannot_do_is_skipped(self):
        limit = servers.limit
        self.assertIsNone(limit("peer", "peer", "sstp", "relay"))
        self.assertIsNone(limit("chr", "peer", "sstp", "other-name"))
        self.assertIsNone(limit("chr", "openwrt", "ikev2-eap", "split-dns"))
        self.assertIsNone(limit("chr", "peer", "wireguard", "split-dns-v6"))
        for skipped in (("chr", "peer", "sstp", "relay"), ("chr", "peer", "openvpn", "split-dns"), ("chr", "peer", "sstp", "tls-versions"),
                        ("chr", "peer", "ikev2-psk", "split-dns-v6"), ("chr", "peer", "openvpn-tcp", "clock-jump"),
                        ("peer", "openwrt", "pptp", "router-full"), ("peer", "peer", "wireguard", "hairpin"), ("chr", "openwrt", "wireguard", "hairpin"),
                        ("chr", "peer", "anyconnect", "connect")):
            with self.subTest(skipped=skipped):
                self.assertTrue(limit(*skipped))

    def test_the_labs_agree(self):
        self.assertEqual((peer.NAME, peer.USER, peer.PASSWORD, peer.PSK), (smoke.NAME, smoke.USER, smoke.PASSWORD, smoke.PSK))
        self.assertEqual(independent_cases.OPENWRT, servers.OPENWRT_NAMESPACE["wan"][0])
        self.assertIn(f"{smoke.SERVER}/24", [address for address, _ in servers.NAMESPACE_SITE.addresses])
        self.assertEqual({address.split("/")[0] for address in servers.NAMESPACE_SITE.far}, {smoke.FAR_SERVER, smoke.FAR_SERVER6})


class RouterVms(unittest.TestCase):
    def test_only_the_labs_network_and_its_own_names(self):
        for kind, name in router_vms.VMS.items():
            commands = router_vms.creation(kind, Path("/disk.vdi"), Path("/folder"))
            text = " ".join(part for command in commands for part in command)
            self.assertEqual(set(re.findall(r"--nic\d=(\S+)", text)), {"intnet"})
            self.assertEqual(set(re.findall(r"--intnet\d=(\S+)", text)), {"ranet"})
            self.assertTrue(all(command[1] in (name, f"--name={name}") for command in commands))


if __name__ == "__main__":
    unittest.main()

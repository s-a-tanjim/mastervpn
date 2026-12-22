#!/usr/bin/env python3
"""Offline checks of the servers and routers that are not ours: their images' checksums, the
configurations written for them and what the cases expect of them; no root required."""
import dataclasses
import gzip
import hashlib
import importlib.util
from pathlib import Path
import re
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


class RouterOs(unittest.TestCase):
    def script(self, site):
        return servers.routeros_script(site, smoke.NAME, "alice", 'pa"s$', "psk", "radius", "PRIVATE=", "PUBLIC=")

    def test_secrets_are_quoted(self):
        self.assertIn(r'password="pa\"s\$"', self.script(servers.NAMESPACE_SITE))
        self.assertEqual(servers.quoted("a\\?"), r'"a\\\?"')

    def test_only_the_harness_can_sign_in(self):
        script = self.script(servers.NAMESPACE_SITE)
        self.assertIn("/ip/firewall/filter/add chain=input protocol=tcp dst-port=22 action=drop", script)
        self.assertIn("dst-port=22 src-address=!fe80::1/128 action=drop", script)
        self.assertIn("/ip/service/disable telnet,ftp,www,api,api-ssl,winbox", script)

    def test_every_name_it_uses_exists(self):
        for site in (servers.NAMESPACE_SITE, servers.vm_site("fe80::2")):
            script = self.script(site)
            links = {*site.links, "servers", "wireguard"}
            self.assertEqual({name for name in re.findall(r"interface=(\S+)", script)} - links, set())
            pools = set(re.findall(r"pool/add name=(\S+)", script))
            self.assertLessEqual(set(re.findall(r"(?:remote-address|address-pool|address6-pool)=(\S+)", script)), pools)
            peers = re.findall(r"ipsec/peer/add name=(\S+)", script)
            self.assertEqual(peers, re.findall(r"identity/add peer=(\S+)", script))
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
        for verb, argument in (("outage", "maybe"), ("mppe", "40"), ("certificate", "ca"), ("sstp-tls", "any"), ("reboot", "")):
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
        for skipped in (("chr", "peer", "sstp", "relay"), ("chr", "peer", "openvpn", "split-dns"), ("chr", "peer", "openvpn-tcp", "clock-jump"),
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

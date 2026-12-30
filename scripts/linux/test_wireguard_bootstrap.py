#!/usr/bin/env python3
"""Offline checks of WireGuard VM fixture evidence; no network or root required."""
import asyncio
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, patch


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dns = load("dns_fixture", "dns-fixture.py")
controller = load("network_controller_smoke", "network-controller-smoke.py")


def packet(name, kind=1):
    return struct.pack("!6H", 42, 0x0100, 1, 0, 0, 0) + dns.question(kind, name)


class CounterFiles(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "counts.json"

    def test_real_dns_answers_preserve_transaction_family_and_fixed_counters(self):
        counts = dns.Counts(self.path)
        for name, addresses in dns.RECORDS.items():
            for kind in addresses:
                query = packet(name.upper(), kind)
                reply = dns.response(query, counts)
                dns.validate_reply(reply, query, kind, addresses)
        # Domain-rule probe names count as "other": only probe/endpoint are named.
        other = sum(len(addresses) for name, addresses in dns.RECORDS.items()
                    if name not in (dns.NAME, dns.ENDPOINT_NAME))
        self.assertEqual(controller.dns_counts(self.path), {"probe": 2, "endpoint": 2, "prefixed": 0, "other": other})
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        with self.assertRaises(FileExistsError):
            dns.Counts(self.path)

    def test_nxdomain_is_observable_without_recording_the_name(self):
        counts = dns.Counts(self.path)
        reply = dns.response(packet("missing.mastervpn.test"), counts)
        ident, flags, questions, answers, _, _ = struct.unpack("!6H", reply[:12])
        self.assertEqual((ident, flags & 0x800F, questions, answers), (42, 0x8003, 1, 0))
        self.assertEqual(controller.dns_counts(self.path), {"probe": 0, "endpoint": 0, "prefixed": 0, "other": 1})
        self.assertNotIn("missing", self.path.read_text())

    def test_only_the_endpoint_under_a_random_label_counts_as_prefixed(self):
        counts = dns.Counts(self.path)
        query = packet("0123456789ab." + dns.ENDPOINT_NAME)
        dns.validate_reply(dns.response(query, counts), query, 1, dns.ENDPOINT_ADDRESSES)
        for name in ("0123456789a." + dns.ENDPOINT_NAME, "0123456789ab." + dns.NAME):
            dns.response(packet(name), counts)
        self.assertEqual(controller.dns_counts(self.path), {"probe": 0, "endpoint": 0, "prefixed": 1, "other": 2})

    def test_a_hosts_file_adds_ipv4_names_and_is_read_for_each_query(self):
        hosts = self.path.with_name("hosts")
        name, look = "vpn.lab.test", lambda name: dns.hosted(hosts, name)
        for address in ("198.51.100.7", "198.51.100.8"):
            hosts.write_text(f"{address} {name}\n")
            query = packet(name)
            dns.validate_reply(dns.response(query, hosts=look), query, 1, {1: address})
        for asked, code in ((packet(name, 28), 0), (packet(f"other.{name}"), 3)):
            _, flags, _, answers, _, _ = struct.unpack("!6H", dns.response(asked, hosts=look)[:12])
            self.assertEqual((flags & 15, answers), (code, 0))

    def test_malformed_packets_cannot_invent_observed_queries(self):
        counts = dns.Counts(self.path)
        header = struct.pack("!6H", 42, 0x0100, 1, 0, 0, 0)
        for data in (b"", b"\0" * 12, b"\0" * 4097, header + b"\xc0\x0c\0\1\0\1",
                     packet(dns.NAME)[:-1], dns.response(packet(dns.NAME))):
            with self.subTest(data=data[:16]):
                self.assertIsNone(dns.response(data, counts))
        self.assertEqual(controller.dns_counts(self.path), {"probe": 0, "endpoint": 0, "prefixed": 0, "other": 0})

    def test_udp_callback_counts_before_sending_the_reply(self):
        counts = dns.Counts(self.path)
        protocol = dns.Datagram(counts)
        transport = Mock()
        protocol.connection_made(transport)
        query = packet(dns.ENDPOINT_NAME)

        def sent(reply, address):
            self.assertEqual(controller.dns_counts(self.path)["endpoint"], 1)
            dns.validate_reply(reply, query, 1, dns.ENDPOINT_ADDRESSES)
            self.assertEqual(address, ("192.0.2.1", 1024))

        transport.sendto.side_effect = sent
        protocol.datagram_received(query, ("192.0.2.1", 1024))
        transport.sendto.assert_called_once()

    def test_counter_reader_rejects_incomplete_or_unbounded_evidence(self):
        valid = {"probe": 0, "endpoint": 0, "prefixed": 0, "other": 0}
        for value in ([], {"probe": 0}, {**valid, "rawQuery": "secret"},
                      {**valid, "endpoint": -1}, {**valid, "endpoint": True},
                      {**valid, "endpoint": 2**63}, {**valid, "endpoint": "1"}):
            with self.subTest(value=value):
                self.path.write_text(json.dumps(value))
                with self.assertRaises(RuntimeError):
                    controller.dns_counts(self.path)
        self.path.write_text(" " * 1025 + json.dumps(valid))
        with self.assertRaisesRegex(RuntimeError, "Oversized"):
            controller.dns_counts(self.path)

    def test_counter_writer_rejects_query_text_and_overflow(self):
        counts = dns.Counts(self.path)
        with self.assertRaisesRegex(RuntimeError, "category"):
            counts.record("unexpected.secret.query")
        self.assertNotIn("secret", self.path.read_text())
        counts.values['endpoint'] = 2**63 - 1
        with self.assertRaisesRegex(RuntimeError, "overflow"):
            counts.record('endpoint')

    def test_blocked_probes_cover_both_families_and_transports(self):
        with patch.object(controller, "run") as probe, \
                patch.object(controller, "underlay_dns_packets", return_value=0):
            controller.check_dns_blocked()
        calls = [call.args for call in probe.call_args_list]
        self.assertEqual([(args[3], "--tcp" in args) for args in calls], [
            ("192.0.2.2", False), ("192.0.2.2", True),
            ("2001:db8:0::2", False), ("2001:db8:0::2", True)])
        self.assertTrue(all("--blocked" in args for args in calls))

    def test_underlay_observation_rejects_a_false_client_timeout_success(self):
        # Every client probe reports a block, yet one packet reached the underlay
        # after the guard: the observer's evidence must still reject it.
        with patch.object(controller, "run"), \
                patch.object(controller, "underlay_dns_packets", side_effect=[3, 4]):
            with self.assertRaisesRegex(RuntimeError, "escaped onto the underlay"):
                controller.check_dns_blocked()

    def test_answers_through_the_tunnel_are_not_leaks(self):
        # Under full routing the peer may answer a probe through the tunnel.
        answered = subprocess.CalledProcessError(1, "query")
        with patch.object(controller, "run", side_effect=answered) as probe, \
                patch.object(controller, "underlay_dns_packets", side_effect=[5, 5]):
            controller.check_dns_blocked()
        self.assertEqual(probe.call_count, 4)


class StreamFixture(unittest.IsolatedAsyncioTestCase):
    async def test_tcp_frame_is_counted_before_reply_and_writer_closes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "counts.json"
            counts = dns.Counts(path)
            query = packet(dns.ENDPOINT_NAME, 28)
            reader = asyncio.StreamReader()
            reader.feed_data(struct.pack("!H", len(query)) + query)
            reader.feed_eof()
            writer = Mock(drain=AsyncMock())

            def written(frame):
                self.assertEqual(controller.dns_counts(path)["endpoint"], 1)
                self.assertEqual(struct.unpack("!H", frame[:2])[0], len(frame) - 2)
                dns.validate_reply(frame[2:], query, 28, dns.ENDPOINT_ADDRESSES)

            writer.write.side_effect = written
            await dns.stream(reader, writer, counts)
            writer.write.assert_called_once()
            writer.drain.assert_awaited_once()
            writer.close.assert_called_once()


class ControllerAssertions(unittest.TestCase):
    def test_selected_scope_requires_matching_summary_journal_and_guard(self):
        destinations = ["10.200.0.2/32", "fdc0:200::2/128"]
        snapshot = {"routing": {"mode": "split", "destinationCount": 2, "localNetworksExcluded": False, "incomingAllowed": False}}
        record = {"routing": True, "guard": {"destinations": destinations}}
        controller.check_selected_policy(snapshot, record, destinations)
        for summary in [None, {"mode": "full", "destinationCount": 2}, {"mode": "split", "destinationCount": 1}]:
            with self.subTest(summary=summary), self.assertRaises(RuntimeError):
                controller.check_selected_policy({"routing": summary}, record, destinations)
        for changed in [{**record, "routing": False}, {**record, "guard": {"destinations": ["0.0.0.0/0", "::/0"]}}]:
            with self.subTest(record=changed), self.assertRaises(RuntimeError):
                controller.check_selected_policy(snapshot, changed, destinations)

    def test_retry_requires_a_new_observed_attempt(self):
        old = {"phase": "connected", "retryCount": 0}
        new = {"phase": "connected", "retryCount": 1}
        process = Mock()
        process.poll.return_value = None
        with patch.object(controller, "accepted", side_effect=[old, new]) as status, \
                patch.object(controller.time, "sleep"):
            self.assertIs(controller.wait_phase(process, "connected", minimum_retry=1), new)
        self.assertEqual(status.call_count, 2)

    def test_retry_policy_rejects_endpoint_guard_or_ownership_changes(self):
        before = {"deviceId": "owner", "interfaceId": None,
                  "guard": {"endpoints": ["192.0.2.2:51820"], "destinations": ["0.0.0.0/0"]}}
        after = {**before, "interfaceId": "new-generation"}
        controller.check_retry_policy(before, after)
        for field, value in (("deviceId", "other"), ("interfaceId", None),
                             ("guard", {"endpoints": ["192.0.2.3:51820"], "destinations": ["0.0.0.0/0"]}),
                             ("guard", {"endpoints": ["192.0.2.2:51820"], "destinations": []})):
            changed = deepcopy(after)
            changed[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(RuntimeError):
                controller.check_retry_policy(before, changed)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for raw-socket ICMP traceroute with TTL manipulation."""

from __future__ import annotations

import socket
import unittest

from netdiag.icmp.packet import ICMPCode, ICMPPacket, ICMPType, build_echo_request
from netdiag.icmp.traceroute import TracerouteClient
from tests.test_icmp_packet import make_ipv4_packet
from tests.test_ping import FakeClock, FakeICMPSocket


class TracerouteTests(unittest.TestCase):
    def test_multi_hop_trace_stops_at_destination(self) -> None:
        ident = 0x5555

        # Hop 1 (TTL=1): Router 192.168.1.1 returns Time Exceeded for seq 1, timeout for seq 2
        orig_seq1 = build_echo_request(identifier=ident, sequence=1, payload_size=32, timestamp=0.0)
        quoted_1 = make_ipv4_packet("10.0.0.5", "8.8.8.8", orig_seq1[:8], ttl=1)
        hop1_reply = make_ipv4_packet(
            "192.168.1.1",
            "10.0.0.5",
            ICMPPacket(ICMPType.TIME_EXCEEDED, ICMPCode.TTL_EXCEEDED, 0, 0, 0, quoted_1).to_bytes(),
            ttl=64,
        )

        # Hop 2 (TTL=2): Destination 8.8.8.8 returns Echo Reply for seq 3 and seq 4
        hop2_reply1 = make_ipv4_packet(
            "8.8.8.8",
            "10.0.0.5",
            ICMPPacket(ICMPType.ECHO_REPLY, ICMPCode.ZERO, 0, ident, 3, b"z" * 32).to_bytes(),
            ttl=57,
        )
        hop2_reply2 = make_ipv4_packet(
            "8.8.8.8",
            "10.0.0.5",
            ICMPPacket(ICMPType.ECHO_REPLY, ICMPCode.ZERO, 0, ident, 4, b"z" * 32).to_bytes(),
            ttl=57,
        )

        fake_sock = FakeICMPSocket(
            [
                (hop1_reply, ("192.168.1.1", 0)),
                socket.timeout("timeout"),
                (hop2_reply1, ("8.8.8.8", 0)),
                (hop2_reply2, ("8.8.8.8", 0)),
            ]
        )
        clock = FakeClock(
            [
                # Hop 1 probe 1: send=1.0, check=1.001, recv=1.004 (4ms)
                1.000, 1.001, 1.004,
                # Hop 1 probe 2: send=2.0, check=2.001 -> timeout
                2.000, 2.001,
                # Hop 2 probe 1: send=3.0, check=3.001, recv=3.012 (12ms)
                3.000, 3.001, 3.012,
                # Hop 2 probe 2: send=4.0, check=4.001, recv=4.016 (16ms)
                4.000, 4.001, 4.016,
            ]
        )

        client = TracerouteClient(
            socket_factory=lambda: fake_sock,
            clock=clock,
            resolver=lambda _h: "8.8.8.8",
            reverse_resolver=lambda ip: "dns.google" if ip == "8.8.8.8" else None,
        )
        result = client.trace(
            host="dns.google",
            max_hops=10,
            probes_per_hop=2,
            timeout=1.0,
            identifier=ident,
        )

        self.assertTrue(result.reached_destination)
        self.assertEqual(len(result.hops), 2)
        self.assertEqual(
            fake_sock.sockopts,
            [
                (socket.IPPROTO_IP, socket.IP_TTL, 1),
                (socket.IPPROTO_IP, socket.IP_TTL, 2),
            ],
        )

        hop1 = result.hops[0]
        self.assertEqual(hop1.ttl, 1)
        self.assertEqual(hop1.responder_ips, ["192.168.1.1"])
        self.assertAlmostEqual(hop1.loss_pct, 50.0)
        self.assertAlmostEqual(hop1.avg_rtt_ms, 4.0, places=3)

        hop2 = result.hops[1]
        self.assertEqual(hop2.ttl, 2)
        self.assertEqual(hop2.hostname, "dns.google")
        self.assertTrue(hop2.reached_destination)
        self.assertAlmostEqual(hop2.loss_pct, 0.0)
        self.assertAlmostEqual(hop2.min_rtt_ms, 12.0, places=3)
        self.assertAlmostEqual(hop2.max_rtt_ms, 16.0, places=3)
        self.assertAlmostEqual(hop2.avg_rtt_ms, 14.0, places=3)


if __name__ == "__main__":
    unittest.main()

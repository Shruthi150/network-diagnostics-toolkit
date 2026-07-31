"""Unit tests for the raw-socket ICMP ping client and statistics calculator."""

from __future__ import annotations

import socket
import unittest

from netdiag.icmp.packet import ICMPCode, ICMPPacket, ICMPType
from netdiag.icmp.ping import PingClient, PingReply, compute_ping_statistics
from tests.test_icmp_packet import make_ipv4_packet


class FakeClock:
    def __init__(self, values: list[float]) -> None:
        self._values = list(values)
        self._last = values[-1] if values else 0.0

    def __call__(self) -> float:
        if self._values:
            self._last = self._values.pop(0)
        return self._last


class FakeICMPSocket:
    """In-memory mock of a raw ICMP socket for deterministic testing."""

    def __init__(self, responses: list[tuple[bytes, tuple[str, int]] | Exception]) -> None:
        self._responses = list(responses)
        self.sent_packets: list[tuple[bytes, tuple[str, int]]] = []
        self.sockopts: list[tuple[int, int, int]] = []
        self.closed = False

    def fileno(self) -> int:
        return -1

    def setsockopt(self, level: int, optname: int, value: int) -> None:
        self.sockopts.append((level, optname, value))

    def settimeout(self, timeout: float) -> None:
        pass

    def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
        self.sent_packets.append((data, addr))
        return len(data)

    def recvfrom(self, _bufsize: int) -> tuple[bytes, tuple[str, int]]:
        if not self._responses:
            raise socket.timeout("timed out")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def close(self) -> None:
        self.closed = True


class PingTests(unittest.TestCase):
    def test_statistics_with_partial_loss(self) -> None:
        replies = [
            PingReply(sequence=1, status="ok", responder_ip="1.1.1.1", bytes_received=64, ttl=57, rtt_ms=10.0),
            PingReply(sequence=2, status="timeout"),
            PingReply(sequence=3, status="ok", responder_ip="1.1.1.1", bytes_received=64, ttl=57, rtt_ms=20.0),
            PingReply(sequence=4, status="ok", responder_ip="1.1.1.1", bytes_received=64, ttl=57, rtt_ms=30.0),
        ]
        stats = compute_ping_statistics("one.one.one.one", "1.1.1.1", 56, replies)
        self.assertEqual(stats.transmitted, 4)
        self.assertEqual(stats.received, 3)
        self.assertAlmostEqual(stats.packet_loss_pct, 25.0)
        self.assertAlmostEqual(stats.min_rtt_ms, 10.0)
        self.assertAlmostEqual(stats.avg_rtt_ms, 20.0)
        self.assertAlmostEqual(stats.max_rtt_ms, 30.0)
        self.assertAlmostEqual(stats.stddev_rtt_ms, 8.1649658, places=5)

    def test_ping_filters_unrelated_packets_and_measures_rtt(self) -> None:
        unrelated = make_ipv4_packet(
            "9.9.9.9",
            "10.0.0.1",
            ICMPPacket(ICMPType.ECHO_REPLY, ICMPCode.ZERO, 0, identifier=9999, sequence=1, payload=b"x" * 16).to_bytes(),
            ttl=50,
        )
        reply1 = make_ipv4_packet(
            "1.1.1.1",
            "10.0.0.1",
            ICMPPacket(ICMPType.ECHO_REPLY, ICMPCode.ZERO, 0, identifier=42, sequence=1, payload=b"a" * 56).to_bytes(),
            ttl=57,
        )
        fake_sock = FakeICMPSocket(
            [
                (unrelated, ("9.9.9.9", 0)),
                (reply1, ("1.1.1.1", 0)),
                socket.timeout("timeout"),
            ]
        )
        # Timestamps: seq1 send=1.0, check1=1.002, recv1=1.005 (unrelated), check2=1.006, recv2=1.015 (match -> 15ms)
        # seq2 send=2.0, check=2.001, timeout
        clock = FakeClock([1.000, 1.002, 1.005, 1.006, 1.015, 2.000, 2.001])

        client = PingClient(
            socket_factory=lambda: fake_sock,
            clock=clock,
            sleep=lambda _s: None,
            resolver=lambda _h: "1.1.1.1",
        )
        stats = client.ping("example.com", count=2, interval=0.0, timeout=1.0, ttl=64, identifier=42)

        self.assertTrue(fake_sock.closed)
        self.assertIn((socket.IPPROTO_IP, socket.IP_TTL, 64), fake_sock.sockopts)
        self.assertEqual(stats.transmitted, 2)
        self.assertEqual(stats.received, 1)
        self.assertAlmostEqual(stats.packet_loss_pct, 50.0)
        self.assertEqual(stats.replies[0].status, "ok")
        self.assertAlmostEqual(stats.replies[0].rtt_ms, 15.0, places=3)
        self.assertEqual(stats.replies[0].ttl, 57)
        self.assertEqual(stats.replies[1].status, "timeout")


if __name__ == "__main__":
    unittest.main()

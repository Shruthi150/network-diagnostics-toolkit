"""Tests for RFC 1071 Internet checksum and IPv4/ICMP packet encoding & decoding."""

from __future__ import annotations

import socket
import struct
import unittest

from netdiag.icmp.checksum import internet_checksum, verify_checksum
from netdiag.icmp.packet import (
    ICMPCode,
    ICMPPacket,
    ICMPType,
    PacketParseError,
    build_echo_request,
    parse_icmp_error_payload,
    parse_ipv4_header,
)


def make_ipv4_packet(
    src_ip: str,
    dst_ip: str,
    payload: bytes,
    ttl: int = 64,
    protocol: int = socket.IPPROTO_ICMP,
) -> bytes:
    """Helper to construct a valid IPv4 header + payload."""
    ver_ihl = (4 << 4) | 5
    total_len = 20 + len(payload)
    header_zero = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        0,
        total_len,
        0x1234,
        0,
        ttl,
        protocol,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    csum = internet_checksum(header_zero)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        0,
        total_len,
        0x1234,
        0,
        ttl,
        protocol,
        csum,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return header + payload


class ChecksumTests(unittest.TestCase):
    def test_rfc1071_reference_vector(self) -> None:
        # RFC 1071 Section 3 example: 0001 f203 f4f5 f6f7 -> sum = 0x2ddf0 -> folded 0xddf2 -> ~ = 0x220d
        data = bytes.fromhex("0001f203f4f5f6f7")
        self.assertEqual(internet_checksum(data), 0x220D)

    def test_odd_length_payload(self) -> None:
        raw = b"\x08\x00\x00\x00\x00\x01\x00\x01abc"
        csum = internet_checksum(raw)
        with_csum = raw[:2] + struct.pack("!H", csum) + raw[4:]
        self.assertTrue(verify_checksum(with_csum))

    def test_corrupted_packet_fails_verification(self) -> None:
        pkt = build_echo_request(identifier=42, sequence=1, payload_size=32, timestamp=1.5)
        self.assertTrue(verify_checksum(pkt))
        corrupted = bytearray(pkt)
        corrupted[-1] ^= 0xFF
        self.assertFalse(verify_checksum(bytes(corrupted)))


class ICMPPacketTests(unittest.TestCase):
    def test_echo_request_roundtrip(self) -> None:
        raw = build_echo_request(identifier=0x1A2B, sequence=7, payload_size=40, timestamp=123.456)
        self.assertEqual(len(raw), 8 + 40)

        decoded = ICMPPacket.from_bytes(raw, verify=True)
        self.assertEqual(decoded.type, ICMPType.ECHO_REQUEST)
        self.assertEqual(decoded.code, ICMPCode.ZERO)
        self.assertEqual(decoded.identifier, 0x1A2B)
        self.assertEqual(decoded.sequence, 7)
        self.assertEqual(len(decoded.payload), 40)

        embedded_ts = struct.unpack("!d", decoded.payload[:8])[0]
        self.assertAlmostEqual(embedded_ts, 123.456, places=6)

    def test_short_icmp_raises(self) -> None:
        with self.assertRaises(PacketParseError):
            ICMPPacket.from_bytes(b"\x08\x00\x00", verify=False)

    def test_ipv4_header_parsing(self) -> None:
        icmp_raw = build_echo_request(identifier=10, sequence=2, payload_size=16, timestamp=0.0)
        ip_raw = make_ipv4_packet("8.8.8.8", "192.168.1.5", icmp_raw, ttl=57)
        header, payload = parse_ipv4_header(ip_raw)
        self.assertEqual(header.version, 4)
        self.assertEqual(header.ihl_bytes, 20)
        self.assertEqual(header.ttl, 57)
        self.assertEqual(header.src_ip, "8.8.8.8")
        self.assertEqual(header.dst_ip, "192.168.1.5")
        self.assertEqual(payload, icmp_raw)

    def test_time_exceeded_quoted_echo_parsing(self) -> None:
        orig_echo = build_echo_request(identifier=999, sequence=12, payload_size=16, timestamp=0.0)
        quoted_ip = make_ipv4_packet("10.0.0.2", "1.1.1.1", orig_echo[:8], ttl=1)
        time_exceeded = ICMPPacket(
            type=ICMPType.TIME_EXCEEDED,
            code=ICMPCode.TTL_EXCEEDED,
            checksum=0,
            identifier=0,
            sequence=0,
            payload=quoted_ip,
        ).to_bytes()

        decoded = ICMPPacket.from_bytes(time_exceeded, verify=True)
        embedded = parse_icmp_error_payload(decoded.payload)
        self.assertEqual(embedded.original_ip.dst_ip, "1.1.1.1")
        self.assertEqual(embedded.original_type, ICMPType.ECHO_REQUEST)
        self.assertEqual(embedded.original_identifier, 999)
        self.assertEqual(embedded.original_sequence, 12)


if __name__ == "__main__":
    unittest.main()

"""Tests for DNS wire-format encoding, decoding, RDATA parsing, and name compression."""

from __future__ import annotations

import socket
import struct
import unittest

from netdiag.dns.constants import OpCode, QClass, QType, RCode
from netdiag.dns.wire import (
    DNSFlags,
    DNSHeader,
    DNSMessage,
    DNSQuestion,
    DNSRecord,
    DNSWireError,
    build_query,
    decode_message,
    decode_name,
    encode_message,
    encode_name,
)


class DNSWireTests(unittest.TestCase):
    def test_flags_pack_unpack_roundtrip(self) -> None:
        flags = DNSFlags(qr=1, opcode=OpCode.QUERY, aa=1, tc=0, rd=1, ra=1, z=0, rcode=RCode.NXDOMAIN)
        packed = flags.pack()
        unpacked = DNSFlags.unpack(packed)
        self.assertEqual(unpacked, flags)
        self.assertEqual(unpacked.active_flag_names(), ["qr", "aa", "rd", "ra"])

    def test_build_and_decode_query(self) -> None:
        tx_id, wire = build_query("www.example.com", qtype=QType.AAAA, rd=False, query_id=0xABCD)
        self.assertEqual(tx_id, 0xABCD)

        decoded = decode_message(wire)
        self.assertEqual(decoded.header.id, 0xABCD)
        self.assertEqual(decoded.header.flags.qr, 0)
        self.assertEqual(decoded.header.flags.rd, 0)
        self.assertEqual(len(decoded.questions), 1)
        self.assertEqual(decoded.questions[0].name, "www.example.com")
        self.assertEqual(decoded.questions[0].qtype, QType.AAAA)
        self.assertEqual(decoded.questions[0].qclass, QClass.IN)

    def test_name_compression_roundtrip(self) -> None:
        msg = DNSMessage(
            header=DNSHeader(
                id=0x1122,
                flags=DNSFlags(qr=1, aa=1, rcode=RCode.NOERROR),
            ),
            questions=[DNSQuestion("www.example.com", QType.A, QClass.IN)],
            answers=[
                DNSRecord("www.example.com", QType.CNAME, QClass.IN, 300, b"", "cdn.example.com"),
                DNSRecord("cdn.example.com", QType.A, QClass.IN, 300, b"", "93.184.216.34"),
            ],
            authorities=[
                DNSRecord("example.com", QType.NS, QClass.IN, 172800, b"", "ns1.example.com"),
            ],
            additionals=[
                DNSRecord("ns1.example.com", QType.A, QClass.IN, 172800, b"", "198.51.100.10"),
            ],
        )

        compressed = encode_message(msg, compress=True)
        uncompressed = encode_message(msg, compress=False)
        self.assertLess(len(compressed), len(uncompressed))

        decoded = decode_message(compressed)
        self.assertEqual(decoded.questions[0].name, "www.example.com")
        self.assertEqual(decoded.answers[0].name, "www.example.com")
        self.assertEqual(decoded.answers[0].parsed_rdata, "cdn.example.com")
        self.assertEqual(decoded.answers[1].name, "cdn.example.com")
        self.assertEqual(decoded.answers[1].parsed_rdata, "93.184.216.34")
        self.assertEqual(decoded.authorities[0].name, "example.com")
        self.assertEqual(decoded.authorities[0].parsed_rdata, "ns1.example.com")
        self.assertEqual(decoded.additionals[0].name, "ns1.example.com")
        self.assertEqual(decoded.additionals[0].parsed_rdata, "198.51.100.10")

    def test_pointer_loop_raises_wire_error(self) -> None:
        # 12-byte header followed by a self-referencing compression pointer at offset 12 (0xC00C)
        malicious = b"\x00" * 12 + struct.pack("!H", 0xC00C)
        with self.assertRaises(DNSWireError):
            decode_name(malicious, 12)

    def test_label_length_validation(self) -> None:
        too_long = "a" * 64 + ".example.com"
        with self.assertRaises(DNSWireError):
            encode_name(too_long)

    def test_mx_txt_aaaa_soa_record_decoding(self) -> None:
        msg = DNSMessage(
            header=DNSHeader(id=0x2233, flags=DNSFlags(qr=1, aa=1)),
            questions=[DNSQuestion("example.com", QType.ANY, QClass.IN)],
            answers=[
                DNSRecord("example.com", QType.AAAA, QClass.IN, 600, socket.inet_pton(socket.AF_INET6, "2606:2800:220:1:248:1893:25c8:1946")),
                DNSRecord("example.com", QType.MX, QClass.IN, 600, b"", {"preference": 10, "exchange": "mail.example.com"}),
                DNSRecord("example.com", QType.TXT, QClass.IN, 600, b"", "v=spf1 -all"),
                DNSRecord(
                    "example.com",
                    QType.SOA,
                    QClass.IN,
                    600,
                    b"",
                    {
                        "mname": "ns1.example.com",
                        "rname": "hostmaster.example.com",
                        "serial": 2026072501,
                        "refresh": 7200,
                        "retry": 3600,
                        "expire": 1209600,
                        "minimum": 3600,
                    },
                ),
            ],
        )

        wire = encode_message(msg, compress=True)
        decoded = decode_message(wire)
        self.assertEqual(decoded.answers[0].parsed_rdata, "2606:2800:220:1:248:1893:25c8:1946")
        self.assertEqual(decoded.answers[1].parsed_rdata, {"preference": 10, "exchange": "mail.example.com"})
        self.assertEqual(decoded.answers[2].parsed_rdata, "v=spf1 -all")
        self.assertEqual(decoded.answers[3].parsed_rdata["mname"], "ns1.example.com")
        self.assertEqual(decoded.answers[3].parsed_rdata["serial"], 2026072501)


if __name__ == "__main__":
    unittest.main()

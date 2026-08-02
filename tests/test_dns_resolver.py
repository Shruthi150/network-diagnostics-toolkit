"""Unit tests for the recursive DNS resolver (referrals, glue, out-of-bailiwick NS, CNAME, NXDOMAIN)."""

from __future__ import annotations

import unittest

from netdiag.dns.constants import QClass, QType, RCode
from netdiag.dns.resolver import DNSResolutionError, RecursiveResolver
from netdiag.dns.wire import (
    DNSFlags,
    DNSHeader,
    DNSMessage,
    DNSQuestion,
    DNSRecord,
    decode_message,
    encode_message,
)


def _wire_roundtrip(msg: DNSMessage) -> DNSMessage:
    """Serialize with compression and decode back so tests exercise the full wire codec."""
    return decode_message(encode_message(msg, compress=True))


class RecursiveResolverTests(unittest.TestCase):
    def test_root_to_tld_to_authoritative_with_glue(self) -> None:
        def fake_transport(server_ip, wire_query, expected_id, port, timeout, tcp_fb):
            query = decode_message(wire_query)
            qname = query.questions[0].name
            qtype = query.questions[0].qtype

            if server_ip == "198.41.0.4":  # Root -> refers to .com TLD with glue
                resp = DNSMessage(
                    header=DNSHeader(id=expected_id, flags=DNSFlags(qr=1, rcode=RCode.NOERROR)),
                    questions=query.questions,
                    authorities=[DNSRecord("com", QType.NS, QClass.IN, 172800, b"", "a.gtld-servers.net")],
                    additionals=[DNSRecord("a.gtld-servers.net", QType.A, QClass.IN, 172800, b"", "192.5.6.30")],
                )
                return _wire_roundtrip(resp), "udp", 12.0

            if server_ip == "192.5.6.30":  # .com TLD -> refers to example.com NS with glue
                resp = DNSMessage(
                    header=DNSHeader(id=expected_id, flags=DNSFlags(qr=1, rcode=RCode.NOERROR)),
                    questions=query.questions,
                    authorities=[DNSRecord("example.com", QType.NS, QClass.IN, 172800, b"", "ns1.example.com")],
                    additionals=[DNSRecord("ns1.example.com", QType.A, QClass.IN, 172800, b"", "198.51.100.1")],
                )
                return _wire_roundtrip(resp), "udp", 18.0

            if server_ip == "198.51.100.1" and qname == "example.com" and qtype == QType.A:
                resp = DNSMessage(
                    header=DNSHeader(id=expected_id, flags=DNSFlags(qr=1, aa=1, rcode=RCode.NOERROR)),
                    questions=query.questions,
                    answers=[DNSRecord("example.com", QType.A, QClass.IN, 3600, b"", "93.184.216.34")],
                )
                return _wire_roundtrip(resp), "udp", 9.5

            raise AssertionError(f"Unexpected query to {server_ip} for {qname}")

        resolver = RecursiveResolver(root_server="198.41.0.4", transport=fake_transport)
        result = resolver.resolve("example.com", "A")

        self.assertEqual(result.rcode, RCode.NOERROR)
        self.assertEqual(result.authoritative_server, "198.51.100.1")
        self.assertEqual(len(result.answers), 1)
        self.assertEqual(result.answers[0].parsed_rdata, "93.184.216.34")
        self.assertEqual(len(result.trace), 3)
        self.assertAlmostEqual(result.total_rtt_ms, 39.5)

    def test_glueless_ns_referral_and_cname_chasing(self) -> None:
        def fake_transport(server_ip, wire_query, expected_id, port, timeout, tcp_fb):
            query = decode_message(wire_query)
            qname = query.questions[0].name

            # Root server
            if server_ip == "198.41.0.4":
                if qname.endswith(".net"):
                    resp = DNSMessage(
                        header=DNSHeader(id=expected_id, flags=DNSFlags(qr=1)),
                        questions=query.questions,
                        authorities=[DNSRecord("net", QType.NS, QClass.IN, 172800, b"", "a.gtld-servers.net")],
                        additionals=[DNSRecord("a.gtld-servers.net", QType.A, QClass.IN, 172800, b"", "192.5.6.30")],
                    )
                else:
                    resp = DNSMessage(
                        header=DNSHeader(id=expected_id, flags=DNSFlags(qr=1)),
                        questions=query.questions,
                        authorities=[DNSRecord("org", QType.NS, QClass.IN, 172800, b"", "a0.org.afilias-nst.info")],
                        additionals=[DNSRecord("a0.org.afilias-nst.info", QType.A, QClass.IN, 172800, b"", "199.19.56.1")],
                    )
                return _wire_roundtrip(resp), "udp", 10.0

            # .org TLD returns an out-of-bailiwick NS with NO glue record
            if server_ip == "199.19.56.1":
                resp = DNSMessage(
                    header=DNSHeader(id=expected_id, flags=DNSFlags(qr=1)),
                    questions=query.questions,
                    authorities=[DNSRecord("demo.org", QType.NS, QClass.IN, 172800, b"", "ns1.hoster.net")],
                )
                return _wire_roundtrip(resp), "udp", 10.0

            # .net TLD resolves ns1.hoster.net directly (simulated authoritative)
            if server_ip == "192.5.6.30" and qname == "ns1.hoster.net":
                resp = DNSMessage(
                    header=DNSHeader(id=expected_id, flags=DNSFlags(qr=1, aa=1)),
                    questions=query.questions,
                    answers=[DNSRecord("ns1.hoster.net", QType.A, QClass.IN, 3600, b"", "203.0.113.53")],
                )
                return _wire_roundtrip(resp), "udp", 10.0

            # Authoritative NS for demo.org returns CNAME for www.demo.org -> target.demo.org
            if server_ip == "203.0.113.53":
                if qname == "www.demo.org":
                    resp = DNSMessage(
                        header=DNSHeader(id=expected_id, flags=DNSFlags(qr=1, aa=1)),
                        questions=query.questions,
                        answers=[DNSRecord("www.demo.org", QType.CNAME, QClass.IN, 300, b"", "target.demo.org")],
                    )
                    return _wire_roundtrip(resp), "udp", 10.0
                if qname == "target.demo.org":
                    resp = DNSMessage(
                        header=DNSHeader(id=expected_id, flags=DNSFlags(qr=1, aa=1)),
                        questions=query.questions,
                        answers=[DNSRecord("target.demo.org", QType.A, QClass.IN, 300, b"", "203.0.113.99")],
                    )
                    return _wire_roundtrip(resp), "udp", 10.0

            raise AssertionError(f"Unexpected query to {server_ip} for {qname}")

        resolver = RecursiveResolver(root_server="198.41.0.4", transport=fake_transport)
        result = resolver.resolve("www.demo.org", QType.A)

        self.assertEqual(result.rcode, RCode.NOERROR)
        self.assertEqual(result.cname_chain, ["target.demo.org"])
        self.assertEqual(result.answers[0].parsed_rdata, "203.0.113.99")

    def test_nxdomain_returns_cleanly(self) -> None:
        def fake_transport(server_ip, wire_query, expected_id, port, timeout, tcp_fb):
            query = decode_message(wire_query)
            resp = DNSMessage(
                header=DNSHeader(id=expected_id, flags=DNSFlags(qr=1, aa=1, rcode=RCode.NXDOMAIN)),
                questions=query.questions,
            )
            return _wire_roundtrip(resp), "udp", 5.0

        resolver = RecursiveResolver(root_server="198.41.0.4", transport=fake_transport)
        result = resolver.resolve("doesnotexist.invalid", QType.A)
        self.assertEqual(result.rcode, RCode.NXDOMAIN)
        self.assertEqual(result.answers, [])

    def test_cname_loop_raises_error(self) -> None:
        def fake_transport(server_ip, wire_query, expected_id, port, timeout, tcp_fb):
            query = decode_message(wire_query)
            qname = query.questions[0].name
            target = "b.example" if qname == "a.example" else "a.example"
            resp = DNSMessage(
                header=DNSHeader(id=expected_id, flags=DNSFlags(qr=1, aa=1)),
                questions=query.questions,
                answers=[DNSRecord(qname, QType.CNAME, QClass.IN, 60, b"", target)],
            )
            return _wire_roundtrip(resp), "udp", 2.0

        resolver = RecursiveResolver(root_server="198.41.0.4", transport=fake_transport)
        with self.assertRaises(DNSResolutionError):
            resolver.resolve("a.example", QType.A)


if __name__ == "__main__":
    unittest.main()

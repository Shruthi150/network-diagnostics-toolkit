"""Unit tests for the CLI argument parser and output formatters."""

from __future__ import annotations

import unittest

from netdiag.cli import build_parser
from netdiag.dns.constants import QClass, QType, RCode
from netdiag.dns.resolver import ResolutionHop, ResolutionResult
from netdiag.dns.wire import DNSRecord
from netdiag.formatting import (
    format_dns_result,
    format_ping_reply,
    format_ping_summary,
    format_traceroute_hop,
)
from netdiag.icmp.ping import PingReply, compute_ping_statistics
from netdiag.icmp.traceroute import ProbeResult, summarize_hop


class CLITests(unittest.TestCase):
    def test_parser_subcommands(self) -> None:
        parser = build_parser()

        ping_args = parser.parse_args(["ping", "1.1.1.1", "-c", "5", "-t", "64", "-s", "32"])
        self.assertEqual(ping_args.command, "ping")
        self.assertEqual(ping_args.host, "1.1.1.1")
        self.assertEqual(ping_args.count, 5)
        self.assertEqual(ping_args.ttl, 64)
        self.assertEqual(ping_args.size, 32)

        trace_args = parser.parse_args(["traceroute", "example.com", "-m", "15", "-q", "2", "-n"])
        self.assertEqual(trace_args.command, "traceroute")
        self.assertEqual(trace_args.max_hops, 15)
        self.assertEqual(trace_args.probes, 2)
        self.assertTrue(trace_args.numeric)

        dns_args = parser.parse_args(
            ["dns", "example.com", "-t", "MX", "--root", "192.33.4.12", "--trace"]
        )
        self.assertEqual(dns_args.command, "dns")
        self.assertEqual(dns_args.qtype, "MX")
        self.assertEqual(dns_args.root, "192.33.4.12")
        self.assertTrue(dns_args.trace)

    def test_formatting_outputs(self) -> None:
        reply = PingReply(sequence=1, status="ok", responder_ip="8.8.8.8", bytes_received=64, ttl=57, rtt_ms=11.25)
        self.assertIn("icmp_seq=1 ttl=57 time=11.25 ms", format_ping_reply(reply))

        stats = compute_ping_statistics("dns.google", "8.8.8.8", 56, [reply])
        summary = format_ping_summary(stats)
        self.assertIn("1 packets transmitted, 1 received, 0.0% packet loss", summary)

        hop = summarize_hop(
            ttl=1,
            probes=[
                ProbeResult(probe_num=1, responder_ip="192.168.1.1", rtt_ms=2.1),
                ProbeResult(probe_num=2),
            ],
        )
        line = format_traceroute_hop(hop)
        self.assertIn("192.168.1.1", line)
        self.assertIn("50% loss", line)

        dns_res = ResolutionResult(
            query_name="example.com",
            query_type=QType.A,
            rcode=RCode.NOERROR,
            answers=[DNSRecord("example.com", QType.A, QClass.IN, 3600, b"", "93.184.216.34")],
            authoritative_server="199.43.135.53",
            trace=[
                ResolutionHop(
                    server_ip="198.41.0.4",
                    server_name="root",
                    query_name="example.com",
                    query_type=QType.A,
                    transport="udp",
                    rtt_ms=14.2,
                    rcode=RCode.NOERROR,
                    answer_count=0,
                    authority_count=13,
                    additional_count=13,
                    note="referral (13 NS)",
                )
            ],
            total_rtt_ms=14.2,
        )
        rendered = format_dns_result(dns_res, show_trace=True)
        self.assertIn("93.184.216.34", rendered)
        self.assertIn("RESOLUTION TRACE", rendered)


if __name__ == "__main__":
    unittest.main()

"""Unified command-line interface for the Network Diagnostics Toolkit."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from netdiag import __version__
from netdiag.dns.constants import DEFAULT_ROOT_SERVER, DNS_PORT, QType, RCode
from netdiag.dns.resolver import DNSResolutionError, RecursiveResolver
from netdiag.formatting import (
    format_dns_result,
    format_ping_reply,
    format_ping_summary,
    format_rdata,
    format_traceroute_hop,
)
from netdiag.icmp.ping import PingClient, RawSocketPermissionError
from netdiag.icmp.traceroute import TracerouteClient


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netdiag",
        description=(
            "Network Diagnostics Toolkit: raw-socket ICMP ping & traceroute "
            "and recursive DNS wire-format resolver."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # ping subcommand
    ping_p = subparsers.add_parser(
        "ping", help="Send ICMP Echo Requests using raw sockets"
    )
    ping_p.add_argument("host", help="Target hostname or IPv4 address")
    ping_p.add_argument(
        "-c", "--count", type=int, default=4, help="Number of echo requests (default: 4)"
    )
    ping_p.add_argument(
        "-i",
        "--interval",
        type=float,
        default=1.0,
        help="Interval between packets in seconds (default: 1.0)",
    )
    ping_p.add_argument(
        "-W",
        "--timeout",
        type=float,
        default=2.0,
        help="Per-packet reply timeout in seconds (default: 2.0)",
    )
    ping_p.add_argument(
        "-t", "--ttl", type=int, default=None, help="Custom IP Time-To-Live (1-255)"
    )
    ping_p.add_argument(
        "-s",
        "--size",
        type=int,
        default=56,
        help="ICMP payload size in bytes (default: 56)",
    )

    # traceroute subcommand
    trace_p = subparsers.add_parser(
        "traceroute", help="Trace IPv4 route using raw-socket ICMP and TTL manipulation"
    )
    trace_p.add_argument("host", help="Target hostname or IPv4 address")
    trace_p.add_argument(
        "-m", "--max-hops", type=int, default=30, help="Maximum TTL hops (default: 30)"
    )
    trace_p.add_argument(
        "-f", "--first-ttl", type=int, default=1, help="Starting TTL value (default: 1)"
    )
    trace_p.add_argument(
        "-q",
        "--probes",
        type=int,
        default=3,
        help="Number of probes per hop (default: 3)",
    )
    trace_p.add_argument(
        "-W",
        "--timeout",
        type=float,
        default=2.0,
        help="Per-probe timeout in seconds (default: 2.0)",
    )
    trace_p.add_argument(
        "-n",
        "--numeric",
        action="store_true",
        help="Do not perform reverse DNS lookups on hop IPs",
    )

    # dns subcommand
    dns_p = subparsers.add_parser(
        "dns", help="Recursively resolve a domain starting from a root nameserver"
    )
    dns_p.add_argument("domain", help="Domain name to resolve (e.g., example.com)")
    dns_p.add_argument(
        "-t",
        "--type",
        dest="qtype",
        default="A",
        help="DNS record type: A, AAAA, NS, CNAME, MX, TXT, SOA, PTR, SRV (default: A)",
    )
    dns_p.add_argument(
        "--root",
        default=DEFAULT_ROOT_SERVER,
        help=f"Configured root nameserver IPv4 address (default: {DEFAULT_ROOT_SERVER})",
    )
    dns_p.add_argument(
        "-p", "--port", type=int, default=DNS_PORT, help="DNS server port (default: 53)"
    )
    dns_p.add_argument(
        "-W",
        "--timeout",
        type=float,
        default=3.0,
        help="Per-query network timeout in seconds (default: 3.0)",
    )
    dns_p.add_argument(
        "--no-tcp",
        action="store_true",
        help="Disable automatic TCP fallback when the TC (truncated) flag is set",
    )
    dns_p.add_argument(
        "--trace",
        action="store_true",
        help="Print every iterative query/referral hop from root to authoritative server",
    )
    dns_p.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output resolution result as JSON",
    )

    return parser


def _run_ping(args: argparse.Namespace) -> int:
    client = PingClient()
    print(f"PING {args.host}: {args.size} data bytes")
    stats = client.ping(
        host=args.host,
        count=args.count,
        interval=args.interval,
        timeout=args.timeout,
        ttl=args.ttl,
        payload_size=args.size,
        on_reply=lambda r: print(format_ping_reply(r)),
    )
    print(format_ping_summary(stats))
    return 0 if stats.received > 0 else 1


def _run_traceroute(args: argparse.Namespace) -> int:
    client = TracerouteClient()
    print(
        f"traceroute to {args.host}, {args.max_hops} hops max, "
        f"{args.probes} probes per hop"
    )
    result = client.trace(
        host=args.host,
        max_hops=args.max_hops,
        first_ttl=args.first_ttl,
        probes_per_hop=args.probes,
        timeout=args.timeout,
        resolve_hostnames=not args.numeric,
        on_hop=lambda h: print(format_traceroute_hop(h)),
    )
    return 0 if result.reached_destination else 1


def _run_dns(args: argparse.Namespace) -> int:
    qtype = QType.from_name(args.qtype)
    resolver = RecursiveResolver(
        root_server=args.root,
        port=args.port,
        timeout=args.timeout,
        use_tcp_fallback=not args.no_tcp,
    )
    result = resolver.resolve(args.domain, qtype=qtype)

    if args.as_json:
        payload = {
            "query_name": result.query_name,
            "query_type": qtype.name,
            "rcode": RCode(result.rcode).name
            if result.rcode in RCode._value2member_map_
            else result.rcode,
            "authoritative_server": result.authoritative_server,
            "cname_chain": result.cname_chain,
            "total_rtt_ms": round(result.total_rtt_ms, 2),
            "answers": [
                {
                    "name": rr.name,
                    "type": rr.type_name,
                    "class": rr.class_name,
                    "ttl": rr.ttl,
                    "data": format_rdata(rr),
                }
                for rr in result.answers
            ],
            "trace": [
                {
                    "server_ip": h.server_ip,
                    "server_name": h.server_name,
                    "query_name": h.query_name,
                    "transport": h.transport,
                    "rtt_ms": round(h.rtt_ms, 2),
                    "note": h.note,
                }
                for h in result.trace
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(format_dns_result(result, show_trace=args.trace))

    return 0 if result.rcode == RCode.NOERROR else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "ping":
            return _run_ping(args)
        if args.command == "traceroute":
            return _run_traceroute(args)
        if args.command == "dns":
            return _run_dns(args)
    except (RawSocketPermissionError, DNSResolutionError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

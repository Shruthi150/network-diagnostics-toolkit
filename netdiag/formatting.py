"""Human-readable formatters for ping, traceroute, and DNS resolver outputs."""

from __future__ import annotations

from netdiag.dns.constants import QType, RCode
from netdiag.dns.resolver import ResolutionResult
from netdiag.dns.wire import DNSRecord
from netdiag.icmp.ping import PingReply, PingStatistics
from netdiag.icmp.traceroute import HopResult


def format_ping_reply(reply: PingReply) -> str:
    """Format a single ICMP ping reply line."""
    if reply.status == "ok":
        return (
            f"{reply.bytes_received} bytes from {reply.responder_ip}: "
            f"icmp_seq={reply.sequence} ttl={reply.ttl} time={reply.rtt_ms:.2f} ms"
        )
    if reply.status == "timeout":
        return f"Request timeout for icmp_seq={reply.sequence}"
    return (
        f"From {reply.responder_ip} icmp_seq={reply.sequence} "
        f"{reply.error_detail or reply.status}"
    )


def format_ping_summary(stats: PingStatistics) -> str:
    """Format the summary block for a completed ping session."""
    lines = [
        f"\n--- {stats.target_host} ({stats.target_ip}) ping statistics ---",
        (
            f"{stats.transmitted} packets transmitted, {stats.received} received, "
            f"{stats.packet_loss_pct:.1f}% packet loss"
        ),
    ]
    if stats.min_rtt_ms is not None:
        lines.append(
            "rtt min/avg/max/mdev = "
            f"{stats.min_rtt_ms:.3f}/{stats.avg_rtt_ms:.3f}/"
            f"{stats.max_rtt_ms:.3f}/{stats.stddev_rtt_ms:.3f} ms"
        )
    return "\n".join(lines)


def format_traceroute_hop(hop: HopResult) -> str:
    """Format a single traceroute TTL hop line."""
    if not hop.responder_ips:
        stars = "  ".join("*" for _ in hop.probes)
        return f"{hop.ttl:>2}  {stars}  (100.0% loss)"

    primary_ip = hop.responder_ips[0]
    if hop.hostname and hop.hostname != primary_ip:
        host_label = f"{hop.hostname} ({primary_ip})"
    else:
        host_label = primary_ip

    probe_strs: list[str] = []
    for probe in hop.probes:
        if probe.rtt_ms is None:
            probe_strs.append("*")
        else:
            suffix = f" {probe.annotation}" if probe.annotation else ""
            probe_strs.append(f"{probe.rtt_ms:.2f} ms{suffix}")

    loss_note = f"  [{hop.loss_pct:.0f}% loss]" if hop.loss_pct > 0 else ""
    return f"{hop.ttl:>2}  {host_label:<42}  {'  '.join(probe_strs)}{loss_note}"


def format_rdata(record: DNSRecord) -> str:
    """Format parsed RDATA for display."""
    parsed = record.parsed_rdata
    if isinstance(parsed, dict):
        if record.rtype == QType.MX:
            return f"{parsed['preference']} {parsed['exchange']}."
        if record.rtype == QType.SOA:
            return (
                f"{parsed['mname']}. {parsed['rname']}. "
                f"{parsed['serial']} {parsed['refresh']} {parsed['retry']} "
                f"{parsed['expire']} {parsed['minimum']}"
            )
        if record.rtype == QType.SRV:
            return (
                f"{parsed['priority']} {parsed['weight']} "
                f"{parsed['port']} {parsed['target']}."
            )
    if record.rtype == QType.TXT:
        return f'"{parsed}"'
    return str(parsed)


def format_dns_result(result: ResolutionResult, show_trace: bool = False) -> str:
    """Format a recursive DNS resolution result."""
    try:
        rcode_name = RCode(result.rcode).name
    except ValueError:
        rcode_name = f"RCODE({result.rcode})"

    try:
        qtype_name = QType(result.query_type).name
    except ValueError:
        qtype_name = f"TYPE{result.query_type}"

    lines = [
        f"; <<>> netdiag recursive DNS resolver <<>> {result.query_name} {qtype_name}",
        (
            f";; status: {rcode_name}, authoritative: {result.authoritative_server or 'N/A'}, "
            f"queries: {len(result.trace)}, total time: {result.total_rtt_ms:.1f} ms"
        ),
    ]

    if result.cname_chain:
        lines.append(f";; CNAME chain: {' -> '.join(result.cname_chain)}")

    if show_trace and result.trace:
        lines.append("\n;; RESOLUTION TRACE:")
        for idx, hop in enumerate(result.trace, start=1):
            hop_qtype = (
                QType(hop.query_type).name
                if hop.query_type in QType._value2member_map_
                else str(hop.query_type)
            )
            lines.append(
                f"  {idx:>2}. [{hop.transport.upper()}] {hop.server_name} ({hop.server_ip}) "
                f"<- {hop.query_name} {hop_qtype} | {hop.note} ({hop.rtt_ms:.1f} ms)"
            )

    lines.append("\n;; ANSWER SECTION:")
    if result.answers:
        for rr in result.answers:
            lines.append(
                f"{rr.name:<32} {rr.ttl:<8} {rr.class_name:<4} {rr.type_name:<6} {format_rdata(rr)}"
            )
    else:
        lines.append("  (no answer records)")

    return "\n".join(lines)

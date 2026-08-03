"""Raw-socket ICMP traceroute with TTL manipulation and per-hop RTT statistics."""

from __future__ import annotations

import os
import socket
import time
from dataclasses import dataclass, field
from typing import Callable

from netdiag.icmp.packet import (
    ICMPCode,
    ICMPPacket,
    ICMPType,
    PacketParseError,
    build_echo_request,
    parse_icmp_error_payload,
    parse_ipv4_header,
)
from netdiag.icmp.ping import _create_icmp_socket, _wait_readable

__all__ = [
    "HopResult",
    "ProbeResult",
    "TracerouteClient",
    "TracerouteResult",
    "summarize_hop",
]

_UNREACHABLE_ANNOTATIONS: dict[int, str] = {
    ICMPCode.NET_UNREACHABLE: "!N",
    ICMPCode.HOST_UNREACHABLE: "!H",
    ICMPCode.PROTOCOL_UNREACHABLE: "!P",
    ICMPCode.FRAGMENTATION_NEEDED: "!F",
    ICMPCode.SOURCE_ROUTE_FAILED: "!S",
    13: "!X",
}


@dataclass(frozen=True)
class ProbeResult:
    """Result of a single traceroute probe at a given TTL."""

    probe_num: int
    responder_ip: str | None = None
    rtt_ms: float | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    reached_destination: bool = False
    annotation: str | None = None


@dataclass(frozen=True)
class HopResult:
    """Aggregated results across all probes for one TTL hop."""

    ttl: int
    probes: list[ProbeResult] = field(default_factory=list)
    responder_ips: list[str] = field(default_factory=list)
    hostname: str | None = None
    loss_pct: float = 0.0
    min_rtt_ms: float | None = None
    avg_rtt_ms: float | None = None
    max_rtt_ms: float | None = None
    reached_destination: bool = False


@dataclass(frozen=True)
class TracerouteResult:
    """Complete traceroute output from source to destination."""

    target_host: str
    target_ip: str
    max_hops: int
    probes_per_hop: int
    hops: list[HopResult] = field(default_factory=list)
    reached_destination: bool = False


def summarize_hop(
    ttl: int,
    probes: list[ProbeResult],
    hostname: str | None = None,
) -> HopResult:
    """Aggregate per-probe outcomes into a single ``HopResult``."""
    responder_ips: list[str] = []
    rtts: list[float] = []
    reached = False

    for probe in probes:
        if probe.responder_ip and probe.responder_ip not in responder_ips:
            responder_ips.append(probe.responder_ip)
        if probe.rtt_ms is not None:
            rtts.append(probe.rtt_ms)
        if probe.reached_destination:
            reached = True

    total = len(probes)
    received = len(rtts)
    loss_pct = ((total - received) / total) * 100.0 if total > 0 else 0.0

    return HopResult(
        ttl=ttl,
        probes=list(probes),
        responder_ips=responder_ips,
        hostname=hostname,
        loss_pct=loss_pct,
        min_rtt_ms=min(rtts) if rtts else None,
        avg_rtt_ms=(sum(rtts) / len(rtts)) if rtts else None,
        max_rtt_ms=max(rtts) if rtts else None,
        reached_destination=reached,
    )


def _reverse_dns(ip: str) -> str | None:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except (socket.herror, socket.gaierror, OSError):
        return None


class TracerouteClient:
    """ICMP Echo-based traceroute using raw sockets and progressive IP TTL."""

    def __init__(
        self,
        socket_factory: Callable[[], socket.socket] = _create_icmp_socket,
        clock: Callable[[], float] = time.perf_counter,
        resolver: Callable[[str], str] = socket.gethostbyname,
        reverse_resolver: Callable[[str], str | None] = _reverse_dns,
    ) -> None:
        self._socket_factory = socket_factory
        self._clock = clock
        self._resolver = resolver
        self._reverse_resolver = reverse_resolver

    def trace(
        self,
        host: str,
        max_hops: int = 30,
        first_ttl: int = 1,
        probes_per_hop: int = 3,
        timeout: float = 2.0,
        payload_size: int = 32,
        resolve_hostnames: bool = True,
        identifier: int | None = None,
        on_hop: Callable[[HopResult], None] | None = None,
    ) -> TracerouteResult:
        """Trace the IPv4 route to ``host`` by incrementing TTL from ``first_ttl`` to ``max_hops``."""
        if not (1 <= first_ttl <= 255):
            raise ValueError("first_ttl must be between 1 and 255")
        if not (first_ttl <= max_hops <= 255):
            raise ValueError("max_hops must be between first_ttl and 255")
        if probes_per_hop <= 0:
            raise ValueError("probes_per_hop must be positive")
        if timeout <= 0:
            raise ValueError("timeout must be positive")

        target_ip = self._resolver(host)
        ident = (os.getpid() & 0xFFFF) if identifier is None else (identifier & 0xFFFF)
        hops: list[HopResult] = []
        reached = False
        seq = 0

        sock = self._socket_factory()
        try:
            for ttl in range(first_ttl, max_hops + 1):
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                probes: list[ProbeResult] = []

                for probe_num in range(1, probes_per_hop + 1):
                    seq = (seq + 1) & 0xFFFF
                    probe = self._send_probe(
                        sock=sock,
                        target_ip=target_ip,
                        identifier=ident,
                        sequence=seq,
                        probe_num=probe_num,
                        payload_size=payload_size,
                        timeout=timeout,
                    )
                    probes.append(probe)

                primary_ip = next(
                    (p.responder_ip for p in probes if p.responder_ip is not None),
                    None,
                )
                hostname = (
                    self._reverse_resolver(primary_ip)
                    if (resolve_hostnames and primary_ip is not None)
                    else None
                )
                hop = summarize_hop(ttl=ttl, probes=probes, hostname=hostname)
                hops.append(hop)

                if on_hop is not None:
                    on_hop(hop)

                if hop.reached_destination:
                    reached = True
                    break
        finally:
            sock.close()

        return TracerouteResult(
            target_host=host,
            target_ip=target_ip,
            max_hops=max_hops,
            probes_per_hop=probes_per_hop,
            hops=hops,
            reached_destination=reached,
        )

    def _send_probe(
        self,
        sock: socket.socket,
        target_ip: str,
        identifier: int,
        sequence: int,
        probe_num: int,
        payload_size: int,
        timeout: float,
    ) -> ProbeResult:
        send_time = self._clock()
        packet = build_echo_request(
            identifier=identifier,
            sequence=sequence,
            payload_size=payload_size,
            timestamp=send_time,
        )
        sock.sendto(packet, (target_ip, 0))
        deadline = send_time + timeout

        while True:
            remaining = deadline - self._clock()
            if remaining <= 0:
                return ProbeResult(probe_num=probe_num)

            if not _wait_readable(sock, remaining):
                return ProbeResult(probe_num=probe_num)

            sock.settimeout(remaining)
            try:
                raw_data, addr = sock.recvfrom(4096)
            except (socket.timeout, TimeoutError):
                return ProbeResult(probe_num=probe_num)

            recv_time = self._clock()
            rtt_ms = (recv_time - send_time) * 1000.0

            try:
                ip_header, icmp_bytes = parse_ipv4_header(raw_data)
                icmp_pkt = ICMPPacket.from_bytes(icmp_bytes, verify=True)
            except PacketParseError:
                continue

            responder_ip = addr[0] if addr else ip_header.src_ip

            if (
                icmp_pkt.type == ICMPType.ECHO_REPLY
                and icmp_pkt.identifier == identifier
                and icmp_pkt.sequence == sequence
            ):
                return ProbeResult(
                    probe_num=probe_num,
                    responder_ip=responder_ip,
                    rtt_ms=rtt_ms,
                    icmp_type=icmp_pkt.type,
                    icmp_code=icmp_pkt.code,
                    reached_destination=True,
                )

            if icmp_pkt.type in (ICMPType.TIME_EXCEEDED, ICMPType.DEST_UNREACHABLE):
                try:
                    quoted = parse_icmp_error_payload(icmp_pkt.payload)
                except PacketParseError:
                    continue

                if (
                    quoted.original_type == ICMPType.ECHO_REQUEST
                    and quoted.original_identifier == identifier
                    and quoted.original_sequence == sequence
                ):
                    is_dest_unreach = icmp_pkt.type == ICMPType.DEST_UNREACHABLE
                    annotation = (
                        _UNREACHABLE_ANNOTATIONS.get(icmp_pkt.code, f"!{icmp_pkt.code}")
                        if is_dest_unreach
                        else None
                    )
                    return ProbeResult(
                        probe_num=probe_num,
                        responder_ip=responder_ip,
                        rtt_ms=rtt_ms,
                        icmp_type=icmp_pkt.type,
                        icmp_code=icmp_pkt.code,
                        reached_destination=is_dest_unreach,
                        annotation=annotation,
                    )

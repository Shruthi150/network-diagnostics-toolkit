"""Raw-socket ICMP Echo (ping) engine with RTT and packet-loss statistics."""

from __future__ import annotations

import math
import os
import select
import socket
import time
from dataclasses import dataclass, field
from typing import Callable

from netdiag.icmp.packet import (
    DEST_UNREACHABLE_CODES,
    ICMPPacket,
    ICMPType,
    PacketParseError,
    build_echo_request,
    parse_icmp_error_payload,
    parse_ipv4_header,
)

__all__ = [
    "PingClient",
    "PingReply",
    "PingStatistics",
    "RawSocketPermissionError",
    "compute_ping_statistics",
]


class RawSocketPermissionError(PermissionError):
    """Raised when the process lacks privileges to open an ICMP raw socket."""


@dataclass(frozen=True)
class PingReply:
    """Outcome of a single ICMP Echo probe."""

    sequence: int
    status: str  # "ok" | "timeout" | "unreachable" | "time_exceeded"
    responder_ip: str | None = None
    bytes_received: int = 0
    ttl: int | None = None
    rtt_ms: float | None = None
    error_detail: str | None = None


@dataclass(frozen=True)
class PingStatistics:
    """Aggregate statistics for a completed ping session."""

    target_host: str
    target_ip: str
    payload_size: int
    transmitted: int
    received: int
    packet_loss_pct: float
    min_rtt_ms: float | None
    avg_rtt_ms: float | None
    max_rtt_ms: float | None
    stddev_rtt_ms: float | None
    replies: list[PingReply] = field(default_factory=list)


def compute_ping_statistics(
    target_host: str,
    target_ip: str,
    payload_size: int,
    replies: list[PingReply],
) -> PingStatistics:
    """Compute packet-loss percentage and min/avg/max/stddev RTT statistics."""
    transmitted = len(replies)
    rtts = [r.rtt_ms for r in replies if r.status == "ok" and r.rtt_ms is not None]
    received = len(rtts)
    loss_pct = (
        ((transmitted - received) / transmitted) * 100.0 if transmitted > 0 else 0.0
    )

    if rtts:
        min_rtt = min(rtts)
        max_rtt = max(rtts)
        avg_rtt = sum(rtts) / len(rtts)
        variance = sum((x - avg_rtt) ** 2 for x in rtts) / len(rtts)
        stddev_rtt = math.sqrt(variance)
    else:
        min_rtt = max_rtt = avg_rtt = stddev_rtt = None

    return PingStatistics(
        target_host=target_host,
        target_ip=target_ip,
        payload_size=payload_size,
        transmitted=transmitted,
        received=received,
        packet_loss_pct=loss_pct,
        min_rtt_ms=min_rtt,
        avg_rtt_ms=avg_rtt,
        max_rtt_ms=max_rtt,
        stddev_rtt_ms=stddev_rtt,
        replies=list(replies),
    )


def _create_icmp_socket() -> socket.socket:
    """Create a raw IPv4 ICMP socket."""
    try:
        return socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError as exc:
        raise RawSocketPermissionError(
            "Creating a raw ICMP socket requires elevated privileges "
            "(run as Administrator on Windows or root / CAP_NET_RAW on Linux/macOS)."
        ) from exc


def _wait_readable(sock: socket.socket, timeout: float) -> bool:
    """Wait up to ``timeout`` seconds for ``sock`` to become readable."""
    if timeout <= 0:
        return False
    # Support mock sockets in tests that may not expose a real OS file descriptor.
    try:
        fd = sock.fileno()
    except (AttributeError, OSError):
        fd = -1
    if fd < 0:
        return True
    ready, _, _ = select.select([sock], [], [], timeout)
    return bool(ready)


class PingClient:
    """ICMP Echo client using raw sockets."""

    def __init__(
        self,
        socket_factory: Callable[[], socket.socket] = _create_icmp_socket,
        clock: Callable[[], float] = time.perf_counter,
        sleep: Callable[[float], None] = time.sleep,
        resolver: Callable[[str], str] = socket.gethostbyname,
    ) -> None:
        self._socket_factory = socket_factory
        self._clock = clock
        self._sleep = sleep
        self._resolver = resolver

    def ping(
        self,
        host: str,
        count: int = 4,
        interval: float = 1.0,
        timeout: float = 2.0,
        ttl: int | None = None,
        payload_size: int = 56,
        identifier: int | None = None,
        on_reply: Callable[[PingReply], None] | None = None,
    ) -> PingStatistics:
        """Send ``count`` ICMP Echo Requests to ``host`` and collect statistics."""
        if count <= 0:
            raise ValueError("count must be positive")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if interval < 0:
            raise ValueError("interval must be non-negative")
        if ttl is not None and not (1 <= ttl <= 255):
            raise ValueError("ttl must be between 1 and 255")

        target_ip = self._resolver(host)
        ident = (os.getpid() & 0xFFFF) if identifier is None else (identifier & 0xFFFF)
        replies: list[PingReply] = []

        sock = self._socket_factory()
        try:
            if ttl is not None:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)

            for seq in range(1, count + 1):
                reply = self._send_and_receive(
                    sock=sock,
                    target_ip=target_ip,
                    identifier=ident,
                    sequence=seq,
                    payload_size=payload_size,
                    timeout=timeout,
                )
                replies.append(reply)
                if on_reply is not None:
                    on_reply(reply)

                if seq < count and interval > 0:
                    self._sleep(interval)
        finally:
            sock.close()

        return compute_ping_statistics(
            target_host=host,
            target_ip=target_ip,
            payload_size=payload_size,
            replies=replies,
        )

    def _send_and_receive(
        self,
        sock: socket.socket,
        target_ip: str,
        identifier: int,
        sequence: int,
        payload_size: int,
        timeout: float,
    ) -> PingReply:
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
                return PingReply(sequence=sequence, status="timeout")

            if not _wait_readable(sock, remaining):
                return PingReply(sequence=sequence, status="timeout")

            sock.settimeout(remaining)
            try:
                raw_data, addr = sock.recvfrom(4096)
            except (socket.timeout, TimeoutError):
                return PingReply(sequence=sequence, status="timeout")

            recv_time = self._clock()
            rtt_ms = (recv_time - send_time) * 1000.0

            try:
                ip_header, icmp_bytes = parse_ipv4_header(raw_data)
                icmp_pkt = ICMPPacket.from_bytes(icmp_bytes, verify=True)
            except PacketParseError:
                continue

            if (
                icmp_pkt.type == ICMPType.ECHO_REPLY
                and icmp_pkt.identifier == identifier
                and icmp_pkt.sequence == sequence
            ):
                return PingReply(
                    sequence=sequence,
                    status="ok",
                    responder_ip=addr[0] if addr else ip_header.src_ip,
                    bytes_received=len(icmp_bytes),
                    ttl=ip_header.ttl,
                    rtt_ms=rtt_ms,
                )

            if icmp_pkt.type in (ICMPType.DEST_UNREACHABLE, ICMPType.TIME_EXCEEDED):
                try:
                    quoted = parse_icmp_error_payload(icmp_pkt.payload)
                except PacketParseError:
                    continue
                if (
                    quoted.original_type == ICMPType.ECHO_REQUEST
                    and quoted.original_identifier == identifier
                    and quoted.original_sequence == sequence
                ):
                    if icmp_pkt.type == ICMPType.TIME_EXCEEDED:
                        return PingReply(
                            sequence=sequence,
                            status="time_exceeded",
                            responder_ip=addr[0] if addr else ip_header.src_ip,
                            ttl=ip_header.ttl,
                            rtt_ms=rtt_ms,
                            error_detail="Time to live exceeded",
                        )
                    detail = DEST_UNREACHABLE_CODES.get(
                        icmp_pkt.code, f"Destination Unreachable (code {icmp_pkt.code})"
                    )
                    return PingReply(
                        sequence=sequence,
                        status="unreachable",
                        responder_ip=addr[0] if addr else ip_header.src_ip,
                        ttl=ip_header.ttl,
                        rtt_ms=rtt_ms,
                        error_detail=detail,
                    )

"""UDP and TCP DNS transport layer with automatic TC-flag TCP fallback."""

from __future__ import annotations

import socket
import struct
import time

from netdiag.dns.constants import DNS_PORT
from netdiag.dns.wire import DNSMessage, DNSWireError, decode_message

__all__ = [
    "DNSTransportError",
    "query_tcp",
    "query_udp",
    "send_dns_query",
]


class DNSTransportError(OSError):
    """Raised when a DNS server cannot be reached or returns an invalid reply."""


def query_udp(
    server_ip: str,
    payload: bytes,
    port: int = DNS_PORT,
    timeout: float = 3.0,
) -> bytes:
    """Send a raw DNS wire query over UDP and return the raw response bytes."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(payload, (server_ip, port))
        data, _ = sock.recvfrom(4096)
        return data


def _recv_exact(sock: socket.socket, num_bytes: int) -> bytes:
    buf = bytearray()
    while len(buf) < num_bytes:
        chunk = sock.recv(num_bytes - len(buf))
        if not chunk:
            raise DNSTransportError("TCP connection closed before full DNS message arrived")
        buf.extend(chunk)
    return bytes(buf)


def query_tcp(
    server_ip: str,
    payload: bytes,
    port: int = DNS_PORT,
    timeout: float = 3.0,
) -> bytes:
    """Send a DNS query over TCP with RFC 1035 2-byte length framing."""
    framed = struct.pack("!H", len(payload)) + payload
    with socket.create_connection((server_ip, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(framed)
        length_prefix = _recv_exact(sock, 2)
        expected_len = struct.unpack("!H", length_prefix)[0]
        return _recv_exact(sock, expected_len)


def send_dns_query(
    server_ip: str,
    payload: bytes,
    expected_id: int | None = None,
    port: int = DNS_PORT,
    timeout: float = 3.0,
    use_tcp_fallback: bool = True,
) -> tuple[DNSMessage, str, float]:
    """Send a DNS wire query and return ``(decoded_message, transport_used, rtt_ms)``.

    Starts over UDP; if the response has the TC (truncated) bit set and
    ``use_tcp_fallback`` is enabled, automatically retries over TCP.
    """
    start = time.perf_counter()
    try:
        raw_response = query_udp(server_ip, payload, port=port, timeout=timeout)
    except OSError as exc:
        raise DNSTransportError(f"UDP query to {server_ip}:{port} failed: {exc}") from exc

    rtt_ms = (time.perf_counter() - start) * 1000.0
    message = decode_message(raw_response)

    if expected_id is not None and message.header.id != expected_id:
        raise DNSWireError(
            f"DNS transaction ID mismatch from {server_ip}: "
            f"expected 0x{expected_id:04x}, got 0x{message.header.id:04x}"
        )

    if message.header.flags.tc and use_tcp_fallback:
        tcp_start = time.perf_counter()
        try:
            raw_tcp = query_tcp(server_ip, payload, port=port, timeout=timeout)
        except OSError as exc:
            raise DNSTransportError(
                f"TCP fallback query to {server_ip}:{port} failed: {exc}"
            ) from exc
        rtt_ms = (time.perf_counter() - tcp_start) * 1000.0
        message = decode_message(raw_tcp)
        if expected_id is not None and message.header.id != expected_id:
            raise DNSWireError(
                f"DNS TCP transaction ID mismatch from {server_ip}: "
                f"expected 0x{expected_id:04x}, got 0x{message.header.id:04x}"
            )
        return message, "tcp", rtt_ms

    return message, "udp", rtt_ms

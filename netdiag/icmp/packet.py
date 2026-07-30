"""ICMP and IPv4 packet structures, serialization, and parsing (RFC 791 / RFC 792)."""

from __future__ import annotations

import socket
import struct
import time
from dataclasses import dataclass
from enum import IntEnum

from netdiag.icmp.checksum import internet_checksum, verify_checksum

ICMP_HEADER_FORMAT = "!BBHHH"
ICMP_HEADER_SIZE = struct.calcsize(ICMP_HEADER_FORMAT)  # 8 bytes
IPV4_MIN_HEADER_SIZE = 20


class ICMPType(IntEnum):
    """Standard ICMPv4 message types (RFC 792)."""

    ECHO_REPLY = 0
    DEST_UNREACHABLE = 3
    REDIRECT = 5
    ECHO_REQUEST = 8
    TIME_EXCEEDED = 11
    PARAMETER_PROBLEM = 12


class ICMPCode(IntEnum):
    """Common ICMPv4 message codes."""

    ZERO = 0
    # Destination Unreachable (Type 3)
    NET_UNREACHABLE = 0
    HOST_UNREACHABLE = 1
    PROTOCOL_UNREACHABLE = 2
    PORT_UNREACHABLE = 3
    FRAGMENTATION_NEEDED = 4
    SOURCE_ROUTE_FAILED = 5
    # Time Exceeded (Type 11)
    TTL_EXCEEDED = 0
    FRAG_REASSEMBLY_EXCEEDED = 1


DEST_UNREACHABLE_CODES: dict[int, str] = {
    0: "Network Unreachable",
    1: "Host Unreachable",
    2: "Protocol Unreachable",
    3: "Port Unreachable",
    4: "Fragmentation Needed and DF Set",
    5: "Source Route Failed",
    6: "Destination Network Unknown",
    7: "Destination Host Unknown",
    9: "Destination Network Administratively Prohibited",
    10: "Destination Host Administratively Prohibited",
    13: "Communication Administratively Prohibited",
}


class PacketParseError(ValueError):
    """Raised when an IPv4 or ICMP packet is malformed or truncated."""


@dataclass(frozen=True)
class IPv4Header:
    """Decoded IPv4 packet header (RFC 791)."""

    version: int
    ihl_bytes: int
    tos: int
    total_length: int
    identification: int
    flags: int
    fragment_offset: int
    ttl: int
    protocol: int
    header_checksum: int
    src_ip: str
    dst_ip: str


@dataclass(frozen=True)
class ICMPPacket:
    """Decoded ICMPv4 packet."""

    type: int
    code: int
    checksum: int
    identifier: int
    sequence: int
    payload: bytes = b""

    def to_bytes(self) -> bytes:
        """Serialize the ICMP packet with a freshly computed RFC 1071 checksum."""
        header_zero = struct.pack(
            ICMP_HEADER_FORMAT,
            self.type,
            self.code,
            0,
            self.identifier & 0xFFFF,
            self.sequence & 0xFFFF,
        )
        checksum = internet_checksum(header_zero + self.payload)
        header = struct.pack(
            ICMP_HEADER_FORMAT,
            self.type,
            self.code,
            checksum,
            self.identifier & 0xFFFF,
            self.sequence & 0xFFFF,
        )
        return header + self.payload

    @classmethod
    def from_bytes(cls, raw: bytes, verify: bool = True) -> "ICMPPacket":
        """Parse an ICMPv4 packet from raw bytes (starting at the ICMP header)."""
        if len(raw) < ICMP_HEADER_SIZE:
            raise PacketParseError(
                f"ICMP packet too short: {len(raw)} bytes (minimum {ICMP_HEADER_SIZE})"
            )

        if verify and not verify_checksum(raw):
            raise PacketParseError("ICMP checksum verification failed")

        icmp_type, code, checksum, identifier, sequence = struct.unpack(
            ICMP_HEADER_FORMAT, raw[:ICMP_HEADER_SIZE]
        )
        return cls(
            type=icmp_type,
            code=code,
            checksum=checksum,
            identifier=identifier,
            sequence=sequence,
            payload=raw[ICMP_HEADER_SIZE:],
        )


@dataclass(frozen=True)
class EmbeddedEchoInfo:
    """Original Echo Request metadata extracted from an ICMP error payload."""

    original_ip: IPv4Header
    original_type: int
    original_code: int
    original_identifier: int
    original_sequence: int


def parse_ipv4_header(raw: bytes) -> tuple[IPv4Header, bytes]:
    """Parse an IPv4 header and return ``(IPv4Header, payload_bytes)``."""
    if len(raw) < IPV4_MIN_HEADER_SIZE:
        raise PacketParseError(
            f"IPv4 packet too short: {len(raw)} bytes (minimum {IPV4_MIN_HEADER_SIZE})"
        )

    ver_ihl, tos, total_len, ident, flags_frag, ttl, proto, csum, src, dst = (
        struct.unpack("!BBHHHBBH4s4s", raw[:IPV4_MIN_HEADER_SIZE])
    )
    version = ver_ihl >> 4
    ihl_bytes = (ver_ihl & 0x0F) * 4

    if version != 4:
        raise PacketParseError(f"Expected IPv4 (version 4), got version {version}")
    if ihl_bytes < IPV4_MIN_HEADER_SIZE or ihl_bytes > len(raw):
        raise PacketParseError(
            f"Invalid IPv4 header length: {ihl_bytes} bytes (packet length {len(raw)})"
        )

    header = IPv4Header(
        version=version,
        ihl_bytes=ihl_bytes,
        tos=tos,
        total_length=total_len,
        identification=ident,
        flags=(flags_frag >> 13) & 0x07,
        fragment_offset=flags_frag & 0x1FFF,
        ttl=ttl,
        protocol=proto,
        header_checksum=csum,
        src_ip=socket.inet_ntoa(src),
        dst_ip=socket.inet_ntoa(dst),
    )

    end = min(len(raw), total_len) if total_len >= ihl_bytes else len(raw)
    return header, raw[ihl_bytes:end]


def parse_icmp_error_payload(payload: bytes) -> EmbeddedEchoInfo:
    """Extract the quoted IPv4 header and original ICMP Echo header from an error packet.

    Per RFC 792, ICMP Time Exceeded (Type 11) and Destination Unreachable (Type 3)
    carry the original IPv4 header plus at least the first 8 bytes of the original
    datagram (which for ICMP Echo Request contains type, code, checksum, id, seq).
    """
    orig_ip, inner = parse_ipv4_header(payload)
    if len(inner) < ICMP_HEADER_SIZE:
        raise PacketParseError(
            f"Quoted ICMP header too short: {len(inner)} bytes (minimum {ICMP_HEADER_SIZE})"
        )
    orig_type, orig_code, _orig_csum, orig_id, orig_seq = struct.unpack(
        ICMP_HEADER_FORMAT, inner[:ICMP_HEADER_SIZE]
    )
    return EmbeddedEchoInfo(
        original_ip=orig_ip,
        original_type=orig_type,
        original_code=orig_code,
        original_identifier=orig_id,
        original_sequence=orig_seq,
    )


def build_echo_request(
    identifier: int,
    sequence: int,
    payload_size: int = 56,
    timestamp: float | None = None,
) -> bytes:
    """Build a serialized ICMP Echo Request packet.

    When ``payload_size >= 8``, the first 8 bytes store an IEEE-754 big-endian
    timestamp followed by a deterministic repeating byte pattern.
    """
    if payload_size < 0:
        raise ValueError("payload_size must be non-negative")

    if payload_size >= 8:
        ts = time.perf_counter() if timestamp is None else timestamp
        ts_bytes = struct.pack("!d", ts)
        pad_len = payload_size - 8
        pattern = bytes((i % 256) for i in range(pad_len))
        payload = ts_bytes + pattern
    else:
        payload = bytes((i % 256) for i in range(payload_size))

    packet = ICMPPacket(
        type=ICMPType.ECHO_REQUEST,
        code=ICMPCode.ZERO,
        checksum=0,
        identifier=identifier & 0xFFFF,
        sequence=sequence & 0xFFFF,
        payload=payload,
    )
    return packet.to_bytes()

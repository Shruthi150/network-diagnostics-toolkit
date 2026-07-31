"""DNS wire-format encoder and decoder (RFC 1035) with full name compression."""

from __future__ import annotations

import secrets
import socket
import struct
from dataclasses import dataclass, field
from typing import Any

from netdiag.dns.constants import DNS_HEADER_SIZE, OpCode, QClass, QType, RCode

HEADER_STRUCT = struct.Struct("!HHHHHH")
QUESTION_TAIL_STRUCT = struct.Struct("!HH")
RR_FIXED_STRUCT = struct.Struct("!HHIH")

MAX_LABEL_LENGTH = 63
MAX_NAME_LENGTH = 255
COMPRESSION_MASK = 0xC0


class DNSWireError(ValueError):
    """Raised when a DNS message violates RFC 1035 wire format."""


@dataclass(frozen=True)
class DNSFlags:
    """16-bit DNS header flags bitfield.

    Bit layout (MSB to LSB):
    | QR(1) | Opcode(4) | AA(1) | TC(1) | RD(1) | RA(1) | Z(3) | RCODE(4) |
    """

    qr: int = 0
    opcode: int = OpCode.QUERY
    aa: int = 0
    tc: int = 0
    rd: int = 0
    ra: int = 0
    z: int = 0
    rcode: int = RCode.NOERROR

    def pack(self) -> int:
        return (
            ((self.qr & 0x1) << 15)
            | ((self.opcode & 0xF) << 11)
            | ((self.aa & 0x1) << 10)
            | ((self.tc & 0x1) << 9)
            | ((self.rd & 0x1) << 8)
            | ((self.ra & 0x1) << 7)
            | ((self.z & 0x7) << 4)
            | (self.rcode & 0xF)
        )

    @classmethod
    def unpack(cls, raw_flags: int) -> "DNSFlags":
        return cls(
            qr=(raw_flags >> 15) & 0x1,
            opcode=(raw_flags >> 11) & 0xF,
            aa=(raw_flags >> 10) & 0x1,
            tc=(raw_flags >> 9) & 0x1,
            rd=(raw_flags >> 8) & 0x1,
            ra=(raw_flags >> 7) & 0x1,
            z=(raw_flags >> 4) & 0x7,
            rcode=raw_flags & 0xF,
        )

    def active_flag_names(self) -> list[str]:
        """Return standard dig-style flag names for active boolean flags."""
        names: list[str] = []
        if self.qr:
            names.append("qr")
        if self.aa:
            names.append("aa")
        if self.tc:
            names.append("tc")
        if self.rd:
            names.append("rd")
        if self.ra:
            names.append("ra")
        return names


@dataclass(frozen=True)
class DNSHeader:
    """12-byte DNS message header."""

    id: int
    flags: DNSFlags
    qdcount: int = 0
    ancount: int = 0
    nscount: int = 0
    arcount: int = 0

    def pack(self) -> bytes:
        return HEADER_STRUCT.pack(
            self.id & 0xFFFF,
            self.flags.pack(),
            self.qdcount & 0xFFFF,
            self.ancount & 0xFFFF,
            self.nscount & 0xFFFF,
            self.arcount & 0xFFFF,
        )

    @classmethod
    def unpack(cls, data: bytes) -> "DNSHeader":
        if len(data) < DNS_HEADER_SIZE:
            raise DNSWireError(
                f"DNS message truncated: {len(data)} bytes (need at least {DNS_HEADER_SIZE})"
            )
        msg_id, raw_flags, qd, an, ns, ar = HEADER_STRUCT.unpack_from(data, 0)
        return cls(
            id=msg_id,
            flags=DNSFlags.unpack(raw_flags),
            qdcount=qd,
            ancount=an,
            nscount=ns,
            arcount=ar,
        )


@dataclass(frozen=True)
class DNSQuestion:
    """DNS Question section entry."""

    name: str
    qtype: int = QType.A
    qclass: int = QClass.IN


@dataclass(frozen=True)
class DNSRecord:
    """DNS Resource Record (Answer, Authority, or Additional section)."""

    name: str
    rtype: int
    rclass: int
    ttl: int
    rdata: bytes
    parsed_rdata: Any = None

    @property
    def type_name(self) -> str:
        try:
            return QType(self.rtype).name
        except ValueError:
            return f"TYPE{self.rtype}"

    @property
    def class_name(self) -> str:
        try:
            return QClass(self.rclass).name
        except ValueError:
            return f"CLASS{self.rclass}"


@dataclass(frozen=True)
class DNSMessage:
    """Complete decoded DNS message."""

    header: DNSHeader
    questions: list[DNSQuestion] = field(default_factory=list)
    answers: list[DNSRecord] = field(default_factory=list)
    authorities: list[DNSRecord] = field(default_factory=list)
    additionals: list[DNSRecord] = field(default_factory=list)


def normalize_domain_name(name: str) -> str:
    """Normalize a domain name (strip trailing dot, lowercase)."""
    stripped = name.strip().rstrip(".")
    return stripped.lower()


def encode_name(
    name: str,
    compression_map: dict[str, int] | None = None,
    current_offset: int = 0,
) -> bytes:
    """Encode a domain name in DNS wire format with optional RFC 1035 compression.

    When ``compression_map`` is supplied, every newly written suffix at an offset
    below 0x3FFF is recorded so subsequent names sharing that suffix emit a
    2-byte pointer (``0xC000 | offset``).
    """
    cleaned = name.strip()
    if cleaned in ("", "."):
        return b"\x00"

    labels = cleaned.rstrip(".").split(".")
    encoded_labels: list[bytes] = []
    total_wire_len = 1  # trailing null byte

    for label in labels:
        if not label:
            raise DNSWireError(f"Empty label in domain name: {name!r}")
        raw_label = label.encode("ascii")
        if len(raw_label) > MAX_LABEL_LENGTH:
            raise DNSWireError(
                f"Label {label!r} exceeds maximum length of {MAX_LABEL_LENGTH} bytes"
            )
        encoded_labels.append(raw_label)
        total_wire_len += 1 + len(raw_label)

    if total_wire_len > MAX_NAME_LENGTH:
        raise DNSWireError(
            f"Domain name {name!r} exceeds maximum wire length of {MAX_NAME_LENGTH} bytes"
        )

    out = bytearray()
    for idx in range(len(encoded_labels)):
        suffix = ".".join(lbl.decode("ascii").lower() for lbl in encoded_labels[idx:])
        if compression_map is not None and suffix in compression_map:
            pointer = 0xC000 | compression_map[suffix]
            out.extend(struct.pack("!H", pointer))
            return bytes(out)

        label_offset = current_offset + len(out)
        if compression_map is not None and label_offset <= 0x3FFF:
            compression_map[suffix] = label_offset

        raw_label = encoded_labels[idx]
        out.append(len(raw_label))
        out.extend(raw_label)

    out.append(0)
    return bytes(out)


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a domain name starting at ``offset``, following RFC 1035 pointers.

    Returns ``(domain_name, next_offset)`` where ``next_offset`` points to the
    byte immediately following the name (or the first compression pointer).
    """
    if offset < 0 or offset >= len(packet):
        raise DNSWireError(f"Name offset {offset} out of bounds (packet len {len(packet)})")

    labels: list[str] = []
    visited: set[int] = set()
    cursor = offset
    next_offset: int | None = None
    total_len = 0

    while True:
        if cursor >= len(packet):
            raise DNSWireError("Unexpected end of packet while decoding domain name")

        if cursor in visited:
            raise DNSWireError(f"Compression pointer loop detected at offset {cursor}")
        visited.add(cursor)

        length = packet[cursor]

        # Root terminator
        if length == 0:
            if next_offset is None:
                next_offset = cursor + 1
            break

        # Compression pointer: top two bits are 11 (0xC0)
        if (length & COMPRESSION_MASK) == COMPRESSION_MASK:
            if cursor + 1 >= len(packet):
                raise DNSWireError("Truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | packet[cursor + 1]
            if pointer >= len(packet):
                raise DNSWireError(
                    f"Compression pointer {pointer} out of bounds (packet len {len(packet)})"
                )
            if next_offset is None:
                next_offset = cursor + 2
            cursor = pointer
            continue

        # Reserved label types (01 or 10)
        if (length & COMPRESSION_MASK) != 0:
            raise DNSWireError(f"Unsupported DNS label type bits: 0x{length:02x}")

        start = cursor + 1
        end = start + length
        if end > len(packet):
            raise DNSWireError("Label extends past end of DNS packet")

        total_len += length + 1
        if total_len > MAX_NAME_LENGTH:
            raise DNSWireError("Decoded domain name exceeds 255-byte RFC 1035 limit")

        labels.append(packet[start:end].decode("ascii", errors="replace"))
        cursor = end

    domain = ".".join(labels) if labels else "."
    assert next_offset is not None
    return domain, next_offset


def _decode_rdata(rtype: int, packet: bytes, rdata_offset: int, rdlength: int) -> Any:
    """Decode type-specific RDATA using full packet buffer for compressed names."""
    rdata = packet[rdata_offset : rdata_offset + rdlength]

    if rtype == QType.A:
        if rdlength != 4:
            raise DNSWireError(f"Invalid A record length: {rdlength}")
        return socket.inet_ntop(socket.AF_INET, rdata)

    if rtype == QType.AAAA:
        if rdlength != 16:
            raise DNSWireError(f"Invalid AAAA record length: {rdlength}")
        return socket.inet_ntop(socket.AF_INET6, rdata)

    if rtype in (QType.NS, QType.CNAME, QType.PTR):
        name, _ = decode_name(packet, rdata_offset)
        return name

    if rtype == QType.MX:
        if rdlength < 3:
            raise DNSWireError(f"Truncated MX RDATA: {rdlength} bytes")
        preference = struct.unpack_from("!H", packet, rdata_offset)[0]
        exchange, _ = decode_name(packet, rdata_offset + 2)
        return {"preference": preference, "exchange": exchange}

    if rtype == QType.TXT:
        chunks: list[str] = []
        pos = rdata_offset
        end = rdata_offset + rdlength
        while pos < end:
            txt_len = packet[pos]
            pos += 1
            if pos + txt_len > end:
                raise DNSWireError("TXT character-string exceeds RDATA length")
            chunks.append(packet[pos : pos + txt_len].decode("utf-8", errors="replace"))
            pos += txt_len
        return "".join(chunks)

    if rtype == QType.SOA:
        mname, pos = decode_name(packet, rdata_offset)
        rname, pos = decode_name(packet, pos)
        if pos + 20 > rdata_offset + rdlength:
            raise DNSWireError("Truncated SOA numeric fields")
        serial, refresh, retry, expire, minimum = struct.unpack_from("!IIIII", packet, pos)
        return {
            "mname": mname,
            "rname": rname,
            "serial": serial,
            "refresh": refresh,
            "retry": retry,
            "expire": expire,
            "minimum": minimum,
        }

    if rtype == QType.SRV:
        if rdlength < 7:
            raise DNSWireError(f"Truncated SRV RDATA: {rdlength} bytes")
        priority, weight, port = struct.unpack_from("!HHH", packet, rdata_offset)
        target, _ = decode_name(packet, rdata_offset + 6)
        return {
            "priority": priority,
            "weight": weight,
            "port": port,
            "target": target,
        }

    return rdata.hex()


def _encode_record_rdata(
    record: DNSRecord,
    compression_map: dict[str, int] | None,
    rdata_offset: int,
) -> bytes:
    """Encode RDATA, applying name compression for domain-bearing record types when parsed."""
    if record.rdata:
        return record.rdata

    parsed = record.parsed_rdata
    if record.rtype == QType.A and isinstance(parsed, str):
        return socket.inet_pton(socket.AF_INET, parsed)
    if record.rtype == QType.AAAA and isinstance(parsed, str):
        return socket.inet_pton(socket.AF_INET6, parsed)
    if record.rtype in (QType.NS, QType.CNAME, QType.PTR) and isinstance(parsed, str):
        return encode_name(parsed, compression_map, rdata_offset)
    if record.rtype == QType.MX and isinstance(parsed, dict):
        pref = struct.pack("!H", int(parsed["preference"]))
        exch = encode_name(str(parsed["exchange"]), compression_map, rdata_offset + 2)
        return pref + exch
    if record.rtype == QType.TXT and isinstance(parsed, str):
        raw = parsed.encode("utf-8")
        chunks = bytearray()
        for i in range(0, max(len(raw), 1), 255):
            piece = raw[i : i + 255]
            chunks.append(len(piece))
            chunks.extend(piece)
        return bytes(chunks)
    if record.rtype == QType.SOA and isinstance(parsed, dict):
        mname = encode_name(str(parsed["mname"]), compression_map, rdata_offset)
        rname = encode_name(
            str(parsed["rname"]), compression_map, rdata_offset + len(mname)
        )
        nums = struct.pack(
            "!IIIII",
            int(parsed["serial"]),
            int(parsed["refresh"]),
            int(parsed["retry"]),
            int(parsed["expire"]),
            int(parsed["minimum"]),
        )
        return mname + rname + nums
    return b""


def encode_message(message: DNSMessage, compress: bool = True) -> bytes:
    """Serialize a ``DNSMessage`` to RFC 1035 wire-format bytes."""
    header = DNSHeader(
        id=message.header.id,
        flags=message.header.flags,
        qdcount=len(message.questions),
        ancount=len(message.answers),
        nscount=len(message.authorities),
        arcount=len(message.additionals),
    )
    buf = bytearray(header.pack())
    compression_map: dict[str, int] | None = {} if compress else None

    for q in message.questions:
        buf.extend(encode_name(q.name, compression_map, len(buf)))
        buf.extend(QUESTION_TAIL_STRUCT.pack(q.qtype, q.qclass))

    for section in (message.answers, message.authorities, message.additionals):
        for rr in section:
            buf.extend(encode_name(rr.name, compression_map, len(buf)))
            rdata_offset = len(buf) + RR_FIXED_STRUCT.size
            rdata = _encode_record_rdata(rr, compression_map, rdata_offset)
            buf.extend(
                RR_FIXED_STRUCT.pack(rr.rtype, rr.rclass, rr.ttl, len(rdata))
            )
            buf.extend(rdata)

    return bytes(buf)


def decode_message(data: bytes) -> DNSMessage:
    """Decode RFC 1035 wire-format bytes into a ``DNSMessage``."""
    header = DNSHeader.unpack(data)
    offset = DNS_HEADER_SIZE

    questions: list[DNSQuestion] = []
    for _ in range(header.qdcount):
        name, offset = decode_name(data, offset)
        if offset + QUESTION_TAIL_STRUCT.size > len(data):
            raise DNSWireError("Truncated DNS question entry")
        qtype, qclass = QUESTION_TAIL_STRUCT.unpack_from(data, offset)
        offset += QUESTION_TAIL_STRUCT.size
        questions.append(DNSQuestion(name=name, qtype=qtype, qclass=qclass))

    def _read_records(count: int) -> list[DNSRecord]:
        nonlocal offset
        records: list[DNSRecord] = []
        for _ in range(count):
            name, offset = decode_name(data, offset)
            if offset + RR_FIXED_STRUCT.size > len(data):
                raise DNSWireError("Truncated DNS resource record header")
            rtype, rclass, ttl, rdlength = RR_FIXED_STRUCT.unpack_from(data, offset)
            offset += RR_FIXED_STRUCT.size
            if offset + rdlength > len(data):
                raise DNSWireError(
                    f"Truncated RDATA for {name} (need {rdlength} bytes, have {len(data) - offset})"
                )
            rdata_bytes = data[offset : offset + rdlength]
            parsed = _decode_rdata(rtype, data, offset, rdlength)
            offset += rdlength
            records.append(
                DNSRecord(
                    name=name,
                    rtype=rtype,
                    rclass=rclass,
                    ttl=ttl,
                    rdata=rdata_bytes,
                    parsed_rdata=parsed,
                )
            )
        return records

    answers = _read_records(header.ancount)
    authorities = _read_records(header.nscount)
    additionals = _read_records(header.arcount)

    return DNSMessage(
        header=header,
        questions=questions,
        answers=answers,
        authorities=authorities,
        additionals=additionals,
    )


def build_query(
    name: str,
    qtype: int = QType.A,
    qclass: int = QClass.IN,
    rd: bool = False,
    query_id: int | None = None,
) -> tuple[int, bytes]:
    """Construct a standard DNS query message and return ``(query_id, wire_bytes)``."""
    tx_id = secrets.randbits(16) if query_id is None else (query_id & 0xFFFF)
    msg = DNSMessage(
        header=DNSHeader(
            id=tx_id,
            flags=DNSFlags(qr=0, opcode=OpCode.QUERY, rd=1 if rd else 0),
            qdcount=1,
        ),
        questions=[DNSQuestion(name=name, qtype=qtype, qclass=qclass)],
    )
    return tx_id, encode_message(msg, compress=True)

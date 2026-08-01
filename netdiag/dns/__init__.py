"""DNS wire-format codec, UDP/TCP transport, and recursive resolver."""

from netdiag.dns.constants import (
    DEFAULT_ROOT_SERVER,
    DNS_PORT,
    ROOT_SERVERS,
    OpCode,
    QClass,
    QType,
    RCode,
)
from netdiag.dns.resolver import (
    DNSResolutionError,
    RecursiveResolver,
    ResolutionHop,
    ResolutionResult,
)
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

__all__ = [
    "DEFAULT_ROOT_SERVER",
    "DNSFlags",
    "DNSHeader",
    "DNSMessage",
    "DNSQuestion",
    "DNSRecord",
    "DNSResolutionError",
    "DNSWireError",
    "DNS_PORT",
    "OpCode",
    "QClass",
    "QType",
    "RCode",
    "ROOT_SERVERS",
    "RecursiveResolver",
    "ResolutionHop",
    "ResolutionResult",
    "build_query",
    "decode_message",
    "decode_name",
    "encode_message",
    "encode_name",
]

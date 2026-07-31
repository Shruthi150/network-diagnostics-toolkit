"""DNS protocol constants, record types, response codes, and IANA root hints."""

from __future__ import annotations

from enum import IntEnum

DNS_PORT = 53
UDP_MAX_PAYLOAD = 512
DNS_HEADER_SIZE = 12


class QType(IntEnum):
    """Common DNS resource record and query types (RFC 1035 / RFC 3596 / RFC 2782)."""

    A = 1
    NS = 2
    CNAME = 5
    SOA = 6
    PTR = 12
    MX = 15
    TXT = 16
    AAAA = 28
    SRV = 33
    OPT = 41
    ANY = 255

    @classmethod
    def from_name(cls, name: str) -> "QType":
        normalized = name.strip().upper()
        try:
            return cls[normalized]
        except KeyError as exc:
            raise ValueError(f"Unsupported DNS record type: {name!r}") from exc


class QClass(IntEnum):
    """DNS query/record classes (RFC 1035)."""

    IN = 1
    CS = 2
    CH = 3
    HS = 4
    ANY = 255


class OpCode(IntEnum):
    """DNS header operation codes."""

    QUERY = 0
    IQUERY = 1
    STATUS = 2


class RCode(IntEnum):
    """DNS header response codes."""

    NOERROR = 0
    FORMERR = 1
    SERVFAIL = 2
    NXDOMAIN = 3
    NOTIMP = 4
    REFUSED = 5


# Official IANA root nameserver hints (IPv4).
ROOT_SERVERS: dict[str, str] = {
    "a.root-servers.net": "198.41.0.4",
    "b.root-servers.net": "170.247.170.2",
    "c.root-servers.net": "192.33.4.12",
    "d.root-servers.net": "199.7.91.13",
    "e.root-servers.net": "192.203.230.10",
    "f.root-servers.net": "192.5.5.241",
    "g.root-servers.net": "192.112.36.4",
    "h.root-servers.net": "198.97.190.53",
    "i.root-servers.net": "192.36.148.17",
    "j.root-servers.net": "192.58.128.30",
    "k.root-servers.net": "193.0.14.129",
    "l.root-servers.net": "199.7.83.42",
    "m.root-servers.net": "202.12.27.33",
}

DEFAULT_ROOT_SERVER = ROOT_SERVERS["a.root-servers.net"]

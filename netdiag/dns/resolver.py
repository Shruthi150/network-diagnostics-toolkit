"""Recursive DNS resolver starting from a configured root nameserver."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from netdiag.dns.constants import (
    DEFAULT_ROOT_SERVER,
    DNS_PORT,
    QClass,
    QType,
    RCode,
)
from netdiag.dns.transport import DNSTransportError, send_dns_query
from netdiag.dns.wire import (
    DNSMessage,
    DNSRecord,
    build_query,
    normalize_domain_name,
)

TransportFunc = Callable[[str, bytes, int | None, int, float, bool], tuple[DNSMessage, str, float]]


class DNSResolutionError(RuntimeError):
    """Raised when recursive DNS resolution fails or exceeds safety limits."""


@dataclass(frozen=True)
class ResolutionHop:
    """Single iterative query/response exchange during recursive resolution."""

    server_ip: str
    server_name: str
    query_name: str
    query_type: int
    transport: str
    rtt_ms: float
    rcode: int
    answer_count: int
    authority_count: int
    additional_count: int
    note: str = ""


@dataclass(frozen=True)
class ResolutionResult:
    """Final output of a recursive DNS lookup."""

    query_name: str
    query_type: int
    rcode: int
    answers: list[DNSRecord] = field(default_factory=list)
    authorities: list[DNSRecord] = field(default_factory=list)
    cname_chain: list[str] = field(default_factory=list)
    authoritative_server: str | None = None
    trace: list[ResolutionHop] = field(default_factory=list)
    total_rtt_ms: float = 0.0


class RecursiveResolver:
    """Iterative/recursive DNS resolver querying from a configured root server.

    Starting at ``root_server`` with ``RD=0``, the resolver walks NS referrals
    from root -> TLD -> authoritative nameserver, uses in-bailiwick glue records
    when present, recursively resolves out-of-bailiwick nameservers when glue is
    absent, and chases CNAME chains until reaching the requested record type.
    """

    def __init__(
        self,
        root_server: str = DEFAULT_ROOT_SERVER,
        port: int = DNS_PORT,
        timeout: float = 3.0,
        max_depth: int = 20,
        max_cname_hops: int = 8,
        use_tcp_fallback: bool = True,
        transport: TransportFunc = send_dns_query,
    ) -> None:
        self.root_server = root_server
        self.port = port
        self.timeout = timeout
        self.max_depth = max_depth
        self.max_cname_hops = max_cname_hops
        self.use_tcp_fallback = use_tcp_fallback
        self._transport = transport
        # Simple TTL cache mapping (normalized_name, qtype) -> (expires_at, records)
        self._cache: dict[tuple[str, int], tuple[float, list[DNSRecord]]] = {}

    def resolve(
        self,
        name: str,
        qtype: int | str = QType.A,
    ) -> ResolutionResult:
        """Resolve ``name`` for ``qtype`` starting from the configured root server."""
        resolved_qtype = QType.from_name(qtype) if isinstance(qtype, str) else int(qtype)
        normalized = normalize_domain_name(name)
        trace: list[ResolutionHop] = []
        cname_chain: list[str] = []

        return self._resolve_internal(
            name=normalized,
            qtype=resolved_qtype,
            trace=trace,
            cname_chain=cname_chain,
            cname_depth=0,
        )

    def _cache_get(self, name: str, qtype: int) -> list[DNSRecord] | None:
        key = (normalize_domain_name(name), qtype)
        entry = self._cache.get(key)
        if entry is None:
            return None
        expires_at, records = entry
        if time.monotonic() >= expires_at:
            self._cache.pop(key, None)
            return None
        return records

    def _cache_put(self, name: str, qtype: int, records: list[DNSRecord]) -> None:
        if not records:
            return
        min_ttl = min(r.ttl for r in records)
        if min_ttl <= 0:
            return
        key = (normalize_domain_name(name), qtype)
        self._cache[key] = (time.monotonic() + min_ttl, list(records))

    def _resolve_internal(
        self,
        name: str,
        qtype: int,
        trace: list[ResolutionHop],
        cname_chain: list[str],
        cname_depth: int,
    ) -> ResolutionResult:
        if cname_depth > self.max_cname_hops:
            raise DNSResolutionError(
                f"CNAME chain exceeded maximum depth ({self.max_cname_hops}): "
                f"{' -> '.join(cname_chain)}"
            )

        current_servers: list[tuple[str, str]] = [(self.root_server, "root")]
        visited_servers: set[tuple[str, str]] = set()

        for _step in range(self.max_depth):
            response: DNSMessage | None = None
            used_server_ip = ""
            used_server_name = ""
            last_error: Exception | None = None

            for server_ip, server_name in current_servers:
                visit_key = (server_ip, name)
                if visit_key in visited_servers:
                    continue
                visited_servers.add(visit_key)

                tx_id, wire_query = build_query(
                    name=name,
                    qtype=qtype,
                    qclass=QClass.IN,
                    rd=False,
                )
                try:
                    msg, proto, rtt_ms = self._transport(
                        server_ip,
                        wire_query,
                        tx_id,
                        self.port,
                        self.timeout,
                        self.use_tcp_fallback,
                    )
                except (DNSTransportError, OSError) as exc:
                    last_error = exc
                    continue

                response = msg
                used_server_ip = server_ip
                used_server_name = server_name
                note = self._summarize_hop(msg, qtype)
                trace.append(
                    ResolutionHop(
                        server_ip=server_ip,
                        server_name=server_name,
                        query_name=name,
                        query_type=qtype,
                        transport=proto,
                        rtt_ms=rtt_ms,
                        rcode=msg.header.flags.rcode,
                        answer_count=len(msg.answers),
                        authority_count=len(msg.authorities),
                        additional_count=len(msg.additionals),
                        note=note,
                    )
                )
                break

            if response is None:
                detail = f": {last_error}" if last_error else ""
                raise DNSResolutionError(
                    f"Unable to reach any nameserver for {name}{detail}"
                )

            rcode = response.header.flags.rcode

            # Non-NOERROR terminal responses (NXDOMAIN, REFUSED, SERVFAIL, etc.)
            if rcode != RCode.NOERROR:
                return ResolutionResult(
                    query_name=name,
                    query_type=qtype,
                    rcode=rcode,
                    answers=list(response.answers),
                    authorities=list(response.authorities),
                    cname_chain=list(cname_chain),
                    authoritative_server=used_server_ip,
                    trace=list(trace),
                    total_rtt_ms=sum(h.rtt_ms for h in trace),
                )

            # 1. Check for direct answers matching requested type (or ANY)
            matching_answers = [
                rr
                for rr in response.answers
                if qtype == QType.ANY or rr.rtype == qtype
            ]
            if matching_answers:
                self._cache_put(name, qtype, matching_answers)
                return ResolutionResult(
                    query_name=name,
                    query_type=qtype,
                    rcode=rcode,
                    answers=matching_answers,
                    authorities=list(response.authorities),
                    cname_chain=list(cname_chain),
                    authoritative_server=used_server_ip,
                    trace=list(trace),
                    total_rtt_ms=sum(h.rtt_ms for h in trace),
                )

            # 2. Check for CNAME redirection in Answer section
            cname_records = [
                rr for rr in response.answers if rr.rtype == QType.CNAME
            ]
            if cname_records:
                target = normalize_domain_name(str(cname_records[0].parsed_rdata))
                if target in cname_chain or target == name:
                    raise DNSResolutionError(f"CNAME loop detected at {target}")
                cname_chain.append(target)
                return self._resolve_internal(
                    name=target,
                    qtype=qtype,
                    trace=trace,
                    cname_chain=cname_chain,
                    cname_depth=cname_depth + 1,
                )

            # 3. Check for NS referrals in Authority section
            ns_records = [
                rr for rr in response.authorities if rr.rtype == QType.NS
            ]
            if not ns_records:
                # Authoritative NODATA (e.g., SOA record in authority, no answers)
                return ResolutionResult(
                    query_name=name,
                    query_type=qtype,
                    rcode=rcode,
                    answers=[],
                    authorities=list(response.authorities),
                    cname_chain=list(cname_chain),
                    authoritative_server=used_server_ip,
                    trace=list(trace),
                    total_rtt_ms=sum(h.rtt_ms for h in trace),
                )

            # 4. Extract IPv4 glue records from Additional section
            next_servers = self._extract_glue_servers(ns_records, response.additionals)
            if not next_servers:
                # Out-of-bailiwick referral: recursively resolve one of the NS hostnames
                next_servers = self._resolve_ns_addresses(ns_records, trace)

            if not next_servers:
                raise DNSResolutionError(
                    f"No reachable IPv4 nameservers found in referral from "
                    f"{used_server_name} ({used_server_ip}) for {name}"
                )

            current_servers = next_servers

        raise DNSResolutionError(
            f"Resolution for {name} exceeded maximum referral depth ({self.max_depth})"
        )

    def _extract_glue_servers(
        self,
        ns_records: list[DNSRecord],
        additionals: list[DNSRecord],
    ) -> list[tuple[str, str]]:
        ns_names = {
            normalize_domain_name(str(rr.parsed_rdata))
            for rr in ns_records
            if rr.parsed_rdata
        }
        glue: list[tuple[str, str]] = []
        seen_ips: set[str] = set()
        for rr in additionals:
            if rr.rtype == QType.A and isinstance(rr.parsed_rdata, str):
                rr_name = normalize_domain_name(rr.name)
                if rr_name in ns_names and rr.parsed_rdata not in seen_ips:
                    seen_ips.add(rr.parsed_rdata)
                    glue.append((rr.parsed_rdata, rr_name))
        return glue

    def _resolve_ns_addresses(
        self,
        ns_records: list[DNSRecord],
        trace: list[ResolutionHop],
    ) -> list[tuple[str, str]]:
        resolved: list[tuple[str, str]] = []
        for rr in ns_records:
            ns_host = normalize_domain_name(str(rr.parsed_rdata))
            cached = self._cache_get(ns_host, QType.A)
            if cached:
                for rec in cached:
                    if isinstance(rec.parsed_rdata, str):
                        resolved.append((rec.parsed_rdata, ns_host))
                if resolved:
                    return resolved

            try:
                sub_result = self._resolve_internal(
                    name=ns_host,
                    qtype=QType.A,
                    trace=trace,
                    cname_chain=[],
                    cname_depth=0,
                )
            except DNSResolutionError:
                continue

            for ans in sub_result.answers:
                if ans.rtype == QType.A and isinstance(ans.parsed_rdata, str):
                    resolved.append((ans.parsed_rdata, ns_host))
            if resolved:
                return resolved

        return resolved

    @staticmethod
    def _summarize_hop(msg: DNSMessage, qtype: int) -> str:
        rcode_name = (
            RCode(msg.header.flags.rcode).name
            if msg.header.flags.rcode in RCode._value2member_map_
            else f"RCODE({msg.header.flags.rcode})"
        )
        if msg.header.flags.rcode != RCode.NOERROR:
            return rcode_name
        if any(rr.rtype == qtype or qtype == QType.ANY for rr in msg.answers):
            return f"answer ({len(msg.answers)} rr)"
        if any(rr.rtype == QType.CNAME for rr in msg.answers):
            cname = next(rr for rr in msg.answers if rr.rtype == QType.CNAME)
            return f"CNAME -> {cname.parsed_rdata}"
        ns_count = sum(1 for rr in msg.authorities if rr.rtype == QType.NS)
        if ns_count:
            return f"referral ({ns_count} NS)"
        return "nodata"

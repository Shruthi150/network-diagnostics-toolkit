# Network Diagnostics Toolkit (`netdiag`)

A zero-dependency, pure-Python network diagnostics toolkit built from scratch using **raw sockets**, **ICMPv4**, and **RFC 1035 DNS wire format**.

It implements three core diagnostic utilities directly on top of Python's standard `socket` and `struct` libraries—no third-party packet crafting or DNS libraries:

1. **ICMP Ping** — Raw-socket ICMP Echo Request/Reply with RFC 1071 checksums, custom TTL/payload size, per-packet RTT measurement, and packet-loss / jitter (`min/avg/max/mdev`) statistics.
2. **ICMP Traceroute** — Progressive IPv4 TTL manipulation (`IP_TTL`), matching intermediate `Time Exceeded` (Type 11) and `Destination Unreachable` (Type 3) responses via their quoted IPv4+ICMP headers, with per-hop RTT and packet-loss reporting.
3. **Recursive DNS Resolver** — Full RFC 1035 wire-format encoder/decoder (header flags, question/answer/authority/additional sections, suffix pointer compression, loop protection, UDP-to-TCP `TC` fallback) resolving iteratively from any configured root nameserver.

---

## Architecture

```text
netdiag/
├── cli.py                  # Unified CLI entry point (`netdiag ping | traceroute | dns`)
├── formatting.py           # Human-readable terminal formatters
├── icmp/
│   ├── checksum.py         # RFC 1071 16-bit one's complement checksum & verification
│   ├── packet.py           # IPv4 header parser, ICMP codec, and quoted error-payload parser
│   ├── ping.py             # Raw-socket ICMP Echo client & RTT/loss statistics engine
│   └── traceroute.py       # Progressive-TTL ICMP traceroute with per-hop summaries
└── dns/
    ├── constants.py        # QType, QClass, RCode, OpCode enums & IANA root hints
    ├── wire.py             # RFC 1035 wire codec (flags, RDATA parsers, name compression)
    ├── transport.py        # UDP & 2-byte length-framed TCP transport with TC fallback
    └── resolver.py         # Iterative recursive resolver (referrals, glue, CNAME, cache)
```

---

## Protocol Highlights

### Raw-Socket ICMP (`ping` & `traceroute`)
- **RFC 1071 Checksum**: Computes and verifies 16-bit one's complement checksums over arbitrary odd- or even-length ICMP payloads with full carry-bit folding.
- **Exact Packet Matching**: Raw ICMP sockets receive all ICMP traffic arriving at the host. Both `ping` and `traceroute` filter strictly on `(identifier, sequence)`:
  - For `Echo Reply` (Type 0), matches directly against the ICMP header.
  - For `Time Exceeded` (Type 11) and `Destination Unreachable` (Type 3), parses the **quoted original IPv4 header + 8-byte ICMP header** inside the error payload (RFC 792) to match the exact probe that expired.
- **TTL Manipulation**: `traceroute` increments `setsockopt(IPPROTO_IP, IP_TTL, ttl)` from `first_ttl` to `max_hops`, sending `probes_per_hop` probes per hop and computing per-hop packet loss and `min/avg/max` RTTs.

### Recursive DNS Resolver (`dns`)
- **Wire-Format Encoding & Decoding**: Packs and unpacks the 12-byte DNS header bitfield (`QR`, `Opcode`, `AA`, `TC`, `RD`, `RA`, `Z`, `RCODE`), question entries, and resource records (`A`, `AAAA`, `NS`, `CNAME`, `MX`, `TXT`, `SOA`, `PTR`, `SRV`).
- **RFC 1035 Name Compression**: Supports both emitting 2-byte suffix pointers (`0xC000 | offset`) during encoding and resolving chained pointers during decoding, with visited-offset loop detection to guard against malformed packets.
- **Iterative Delegation Traversal**: Queries the configured root server with `RD=0` and walks `Root -> TLD -> Authoritative` referrals:
  - Uses in-bailiwick IPv4 glue records from the Additional section when provided.
  - Recursively resolves out-of-bailiwick nameservers when glue is absent, caching results by TTL.
  - Automatically chases `CNAME` chains with cycle and depth protection.
  - Automatically retries over TCP (2-byte length prefix) whenever a UDP reply sets the `TC` (truncated) flag.

---

## Installation

Requires **Python 3.10+** and zero external runtime dependencies.

```bash
git clone https://github.com/Shruthi150/network-diagnostics-toolkit.git
cd network-diagnostics-toolkit
pip install -e .
```

You can also run directly without installing via `python -m netdiag.cli`.

> **Note on Raw Sockets**: `ping` and `traceroute` open `SOCK_RAW` ICMP sockets, which require elevated privileges:
> - **Linux**: `sudo netdiag ping ...` (or grant `CAP_NET_RAW` to the Python binary)
> - **macOS**: `sudo netdiag ping ...`
> - **Windows**: Run your terminal as **Administrator**
>
> The recursive DNS resolver uses standard UDP/TCP sockets and requires no special privileges.

---

## Usage

### 1. Ping

```bash
netdiag ping example.com -c 4 -i 1.0 -W 2.0
```

```text
PING example.com: 56 data bytes
64 bytes from 93.184.216.34: icmp_seq=1 ttl=56 time=12.41 ms
64 bytes from 93.184.216.34: icmp_seq=2 ttl=56 time=11.98 ms
64 bytes from 93.184.216.34: icmp_seq=3 ttl=56 time=12.15 ms
64 bytes from 93.184.216.34: icmp_seq=4 ttl=56 time=12.63 ms

--- example.com (93.184.216.34) ping statistics ---
4 packets transmitted, 4 received, 0.0% packet loss
rtt min/avg/max/mdev = 11.980/12.293/12.630/0.248 ms
```

Options: `-c/--count`, `-i/--interval`, `-W/--timeout`, `-t/--ttl`, `-s/--size`.

### 2. Traceroute

```bash
netdiag traceroute 1.1.1.1 -m 20 -q 3
```

```text
traceroute to 1.1.1.1, 20 hops max, 3 probes per hop
 1  _gateway (192.168.1.1)                      1.42 ms  1.28 ms  1.35 ms
 2  isp-edge.example.net (203.0.113.1)          8.14 ms  8.52 ms  8.09 ms
 3  *  *  *  (100.0% loss)
 4  one.one.one.one (1.1.1.1)                  11.83 ms  11.61 ms  11.74 ms
```

Options: `-m/--max-hops`, `-f/--first-ttl`, `-q/--probes`, `-W/--timeout`, `-n/--numeric`.

### 3. Recursive DNS Resolver

Resolve a domain starting from a configured root server (`a.root-servers.net` / `198.41.0.4` by default) with `--trace` to inspect every delegation hop:

```bash
netdiag dns example.com -t A --root 198.41.0.4 --trace
```

```text
; <<>> netdiag recursive DNS resolver <<>> example.com A
;; status: NOERROR, authoritative: 199.43.135.53, queries: 3, total time: 64.8 ms

;; RESOLUTION TRACE:
   1. [UDP] root (198.41.0.4) <- example.com A | referral (13 NS) (18.4 ms)
   2. [UDP] a.gtld-servers.net (192.5.6.30) <- example.com A | referral (2 NS) (24.1 ms)
   3. [UDP] a.iana-servers.net (199.43.135.53) <- example.com A | answer (1 rr) (22.3 ms)

;; ANSWER SECTION:
example.com                      3600     IN   A      93.184.216.34
```

Options: `-t/--type` (`A`, `AAAA`, `NS`, `CNAME`, `MX`, `TXT`, `SOA`, `PTR`, `SRV`, `ANY`), `--root`, `-p/--port`, `-W/--timeout`, `--no-tcp`, `--trace`, `--json`.

---

## Running Tests

All unit tests run offline using deterministic socket/transport mocks (no root privileges or external network access required):

```bash
python -m unittest discover -s tests -v
```

---

## License

MIT License — see [LICENSE](LICENSE) for details.

"""A strict, bounded DNS message parser (RFC 1035) and the small builders the sample uses.

Hostile captures are the normal case for this tool, so every read is bounds-checked,
compression pointers are limited (no infinite loops) and names over 255 bytes are refused.
Anything that does not parse raises DnsError, which the caller counts as malformed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT",
          28: "AAAA", 33: "SRV", 35: "NAPTR", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
QTYPE_IDS = {name: num for num, name in QTYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


class DnsError(ValueError):
    """The bytes are not a well-formed DNS message."""


def type_name(qtype: int) -> str:
    return QTYPES.get(qtype, f"TYPE{qtype}")


@dataclass
class Question:
    name: str
    qtype: int
    qclass: int = 1

    @property
    def type_name(self) -> str:
        return type_name(self.qtype)


@dataclass
class Record:
    name: str
    rtype: int
    ttl: int
    rdata: bytes


@dataclass
class DnsMessage:
    id: int
    is_response: bool
    opcode: int
    rcode: int
    questions: list[Question] = field(default_factory=list)
    answers: list[Record] = field(default_factory=list)


def read_name(buf: bytes, off: int) -> tuple[str, int]:
    """Read a possibly compressed domain name; return (name, offset just after it)."""
    labels: list[str] = []
    resume: int | None = None
    hops = 0
    total = 0
    while True:
        if off >= len(buf):
            raise DnsError("name runs past the end of the message")
        length = buf[off]
        if length == 0:
            off += 1
            break
        if length & 0xC0 == 0xC0:                       # compression pointer
            if off + 1 >= len(buf):
                raise DnsError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | buf[off + 1]
            if resume is None:
                resume = off + 2
            hops += 1
            if hops > 32 or pointer >= len(buf):
                raise DnsError("bad or looping compression pointer")
            off = pointer
            continue
        if length & 0xC0:
            raise DnsError("unsupported label type")
        off += 1
        if off + length > len(buf):
            raise DnsError("label runs past the end of the message")
        labels.append(buf[off:off + length].decode("latin-1"))   # 1:1 bytes, never fails
        off += length
        total += length + 1
        if total > 255:
            raise DnsError("name longer than 255 bytes")
    return ".".join(labels), (resume if resume is not None else off)


def parse(buf: bytes) -> DnsMessage:
    if len(buf) < 12:
        raise DnsError("shorter than a DNS header")
    tid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", buf[:12])
    if qdcount > 16 or ancount > 512:
        raise DnsError("implausible record counts")
    msg = DnsMessage(tid, bool(flags & 0x8000), (flags >> 11) & 0x0F, flags & 0x0F)
    off = 12
    for _ in range(qdcount):
        name, off = read_name(buf, off)
        if off + 4 > len(buf):
            raise DnsError("truncated question")
        qtype, qclass = struct.unpack("!HH", buf[off:off + 4])
        off += 4
        msg.questions.append(Question(name, qtype, qclass))
    for _ in range(ancount):
        name, off = read_name(buf, off)
        if off + 10 > len(buf):
            raise DnsError("truncated answer")
        rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", buf[off:off + 10])
        off += 10
        if off + rdlen > len(buf):
            raise DnsError("answer data runs past the end of the message")
        msg.answers.append(Record(name, rtype, ttl, buf[off:off + rdlen]))
        off += rdlen
    return msg


def txt_strings(rdata: bytes) -> list[bytes]:
    """Split TXT rdata into its length-prefixed character strings."""
    out, i = [], 0
    while i < len(rdata):
        n = rdata[i]
        out.append(rdata[i + 1:i + 1 + n])
        i += 1 + n
    return out


# ------------------------------------------------------------------ builders (sample + tests)

def encode_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        raw = label.encode("ascii")
        if not 0 < len(raw) <= 63:
            raise ValueError(f"bad label length in {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(tid: int, name: str, qtype: str = "A") -> bytes:
    return (struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
            + encode_name(name) + struct.pack("!HH", QTYPE_IDS[qtype], 1))


def build_response(tid: int, name: str, qtype: str, rdatas: list[bytes],
                   rcode: int = 0, ttl: int = 60) -> bytes:
    qt = QTYPE_IDS[qtype]
    header = struct.pack("!HHHHHH", tid, 0x8180 | rcode, 1, len(rdatas), 0, 0)
    question = encode_name(name) + struct.pack("!HH", qt, 1)
    answers = b"".join(struct.pack("!HHHIH", 0xC00C, qt, 1, ttl, len(r)) + r for r in rdatas)
    return header + question + answers


def txt_rdata(text: bytes) -> bytes:
    chunks = [text[i:i + 255] for i in range(0, len(text), 255)] or [b""]
    return b"".join(bytes([len(c)]) + c for c in chunks)

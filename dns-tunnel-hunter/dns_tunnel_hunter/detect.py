"""Group DNS queries by (client, registered domain), measure each group and score it 0-100.

A tunnel has to push data through query names, so it leaves the same marks every time:
many unique, long, random-looking subdomains under one domain, often in encoded form,
often at a steady high rate, sometimes using record types a workstation rarely asks for.
Each mark is one weighted, explainable component of the score.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean, pstdev

from .dns import DnsError, parse, type_name
from .features import BITS_PER_CHAR, classify_subdomain, shannon_entropy, split_domain
from .net import DNS_PORTS, extract_dns
from .pcap import Capture

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
UNUSUAL_QTYPES = frozenset({"TXT", "NULL", "ANY", "CNAME", "MX"})
IGNORED_SUFFIXES = ("in-addr.arpa", "ip6.arpa", "local", "localhost", "home.arpa")

ATTACK = {
    "T1071.004": "Application Layer Protocol: DNS",
    "T1048": "Exfiltration Over Alternative Protocol",
}

# Maximum points per component (they add up to 100).
WEIGHTS = {"entropy": 18, "length": 12, "unique_names": 15, "encoding": 18,
           "record_type": 10, "rate": 10, "uniqueness": 7, "regularity": 10}


@dataclass
class Config:
    min_score: int = 40            # report groups at or above this score
    min_queries: int = 10          # fewer queries than this halves the score
    min_unique: int = 5            # fewer unique subdomains than this quarters it
    exfil_bytes: int = 2048        # estimated bytes in names that add T1048
    allowlist: frozenset[str] = frozenset()
    ports: frozenset[int] = DNS_PORTS


@dataclass
class Query:
    frame: int
    ts: float
    client: str
    server: str
    name: str
    qtype: str
    subdomain: str
    domain: str
    transport: str


@dataclass
class DomainStats:
    client: str
    domain: str
    queries: int
    unique_subdomains: int
    first_seen: float
    last_seen: float
    queries_per_minute: float
    mean_subdomain_len: float
    max_subdomain_len: int
    mean_entropy: float
    encoded_ratio: float
    encoding: str | None
    qtypes: dict[str, int]
    unusual_type_ratio: float
    unique_ratio: float
    est_bytes_out: int
    answer_bytes_in: int
    responses: int
    nxdomain: int
    mean_interval: float = 0.0     # seconds between queries
    interval_cv: float | None = None   # stdev / mean of those gaps; low = machine-like timing
    score: int = 0
    components: dict[str, float] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)
    frames: list[int] = field(default_factory=list)
    sample_names: list[str] = field(default_factory=list)


@dataclass
class Finding:
    id: str
    severity: str
    score: int
    title: str
    client: str
    domain: str
    techniques: list[str]
    stats: DomainStats
    recovered: dict | None = None


@dataclass
class Analysis:
    path: str
    sha256: str
    capture_format: str
    frames: int
    truncated: bool
    dns_messages: int
    queries: int
    malformed: list[int]
    ignored: int
    allowlisted: int
    groups: list[DomainStats]
    findings: list[Finding]
    recovered_data: dict[str, bytes] = field(default_factory=dict)


def _clamp(x: float) -> float:
    return max(0.0, min(1.0, x))


def severity_for(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "info"


def utc(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, tz=timezone.utc)


def _allowlisted(domain: str, allowlist: frozenset[str]) -> bool:
    return any(domain == a or domain.endswith("." + a) for a in allowlist)


def load_allowlist(path: str | Path | None) -> frozenset[str]:
    if not path:
        return frozenset()
    entries = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().lower().strip(".")
        if line:
            entries.append(line)
    return frozenset(entries)


# ------------------------------------------------------------------ measuring and scoring

def measure(client: str, domain: str, queries: list[Query], answer_bytes: int = 0,
            responses: int = 0, nxdomain: int = 0) -> DomainStats:
    queries = sorted(queries, key=lambda q: q.ts)
    unique = list(dict.fromkeys(q.subdomain for q in queries if q.subdomain))
    n, u = len(queries), len(unique)
    first, last = queries[0].ts, queries[-1].ts
    minutes = max(last - first, 60.0) / 60.0

    encodings = [classify_subdomain(s) for s in unique]
    kinds = Counter(kind for kind, _ in encodings if kind)
    encoding = kinds.most_common(1)[0][0] if kinds else None
    encoded_chars = sum(chars for _, chars in encodings)
    qtypes = Counter(q.qtype for q in queries)
    gaps = [b.ts - a.ts for a, b in zip(queries, queries[1:])]
    mean_gap = mean(gaps) if gaps else 0.0
    cv = round(pstdev(gaps) / mean_gap, 3) if len(gaps) >= 7 and mean_gap > 0 else None

    return DomainStats(
        client=client, domain=domain, queries=n, unique_subdomains=u,
        first_seen=first, last_seen=last, queries_per_minute=round(n / minutes, 2),
        mean_subdomain_len=round(mean(len(s) for s in unique), 1) if unique else 0.0,
        max_subdomain_len=max((len(s) for s in unique), default=0),
        mean_entropy=round(mean(shannon_entropy(s.replace(".", "")) for s in unique), 3) if unique else 0.0,
        encoded_ratio=round(sum(1 for kind, _ in encodings if kind) / u, 3) if u else 0.0,
        encoding=encoding,
        qtypes=dict(qtypes.most_common()),
        unusual_type_ratio=round(sum(c for t, c in qtypes.items() if t in UNUSUAL_QTYPES) / n, 3),
        unique_ratio=round(u / n, 3),
        est_bytes_out=encoded_chars * BITS_PER_CHAR.get(encoding or "", 5) // 8,
        answer_bytes_in=answer_bytes, responses=responses, nxdomain=nxdomain,
        mean_interval=round(mean_gap, 2), interval_cv=cv,
        frames=[q.frame for q in queries[:10]],
        sample_names=list(dict.fromkeys(q.name for q in queries))[:5],
    )


def score(stats: DomainStats, cfg: Config) -> DomainStats:
    s, u = stats, stats.unique_subdomains
    parts = {
        "entropy": _clamp((s.mean_entropy - 3.0) / 1.2),
        "length": _clamp((s.mean_subdomain_len - 15) / 35),
        "unique_names": _clamp((math.log10(u) - 1) / (math.log10(300) - 1)) if u else 0.0,
        "encoding": s.encoded_ratio,
        "record_type": s.unusual_type_ratio,
        "rate": _clamp((s.queries_per_minute - 5) / 55),
        "uniqueness": _clamp((s.unique_ratio - 0.5) / 0.4),
        "regularity": _clamp((0.35 - s.interval_cv) / 0.3) if s.interval_cv is not None else 0.0,
    }
    s.components = {k: round(v * WEIGHTS[k], 1) for k, v in parts.items()}
    raw = sum(s.components.values())

    reasons = []
    if parts["unique_names"] > 0:
        reasons.append(f"{u} unique subdomains under {s.domain} from one client")
    if parts["length"] > 0:
        reasons.append(f"average subdomain length {s.mean_subdomain_len:.0f} characters (ordinary hostnames are under 15)")
    if parts["entropy"] > 0:
        reasons.append(f"subdomain entropy {s.mean_entropy:.2f} bits per character (random-looking)")
    if s.encoded_ratio:
        reasons.append(f"{s.encoded_ratio:.0%} of subdomains look {s.encoding}-encoded")
    if s.unusual_type_ratio:
        odd = ", ".join(t for t in s.qtypes if t in UNUSUAL_QTYPES)
        reasons.append(f"{s.unusual_type_ratio:.0%} of queries ask for {odd} records, unusual for a workstation")
    if parts["rate"] > 0:
        reasons.append(f"{s.queries_per_minute:.0f} queries per minute to one domain")
    if parts["regularity"] >= 0.2:
        if s.mean_interval >= 5 and s.interval_cv <= 0.2:
            reasons.append(f"a query every {s.mean_interval:.0f} s with little jitter (timing variation {s.interval_cv:.2f}): beaconing")
        else:
            reasons.append(f"fairly even, machine-like pacing, one query every {s.mean_interval:.1f} s (timing variation {s.interval_cv:.2f})")
    if s.est_bytes_out >= 512:
        reasons.append(f"about {s.est_bytes_out:,} bytes of encoded data carried out in query names")
    if s.answer_bytes_in >= 512:
        reasons.append(f"{s.answer_bytes_in:,} bytes returned in TXT/NULL answers (commands or downloads)")

    if u < cfg.min_unique:
        raw *= 0.25
        reasons.append(f"only {u} unique subdomains: too few to carry data, score reduced")
    if s.queries < cfg.min_queries:
        raw *= 0.5
        reasons.append(f"only {s.queries} queries: score halved")
    s.score = int(round(min(100.0, raw)))
    s.reasons = reasons
    return s


# ------------------------------------------------------------------ recovering exfiltrated data

def recover(subdomains: list[str], encoding: str | None) -> bytes | None:
    """Best-effort reassembly of data hidden in query names.

    Labels that repeat across most names (session IDs, fixed markers) are dropped, the rest are
    joined in the order they were first seen and decoded. The result is kept only if it is
    mostly printable, so random C2 identifiers do not produce garbage "recoveries".
    """
    if not encoding or len(subdomains) < 2:
        return None
    label_counts = Counter(label for s in subdomains for label in set(s.split(".")))
    limit = max(1, len(subdomains) // 2)
    blob = "".join(label for s in subdomains for label in s.split(".") if label_counts[label] <= limit)
    try:
        if encoding == "base32":
            text = re.sub(r"[^A-Za-z2-7]", "", blob).upper()
            try:
                data = base64.b32decode(text + "=" * (-len(text) % 8))
            except binascii.Error:
                data = base64.b32decode(text[: len(text) - len(text) % 8])
        elif encoding == "hex":
            text = re.sub(r"[^0-9a-fA-F]", "", blob)
            data = bytes.fromhex(text[: len(text) - len(text) % 2])
        else:
            text = re.sub(r"[^A-Za-z0-9+/_\-]", "", blob).replace("-", "+").replace("_", "/")
            try:
                data = base64.b64decode(text + "=" * (-len(text) % 4))
            except binascii.Error:
                data = base64.b64decode(text[: len(text) - len(text) % 4])
    except (ValueError, binascii.Error):
        return None
    if len(data) < 16:
        return None
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13)) / len(data)
    return data if printable >= 0.85 else None


# ------------------------------------------------------------------ the pipeline

def analyse(path: str | Path, cfg: Config | None = None) -> Analysis:
    cfg = cfg or Config()
    path = Path(path)
    sha256 = hashlib.sha256(path.read_bytes()).hexdigest()     # hash the evidence before parsing
    capture = Capture(path)

    queries: list[Query] = []
    answers: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0, 0, 0])  # bytes, responses, nxdomain
    malformed: list[int] = []
    messages = ignored = allowlisted = 0

    for frame in capture:
        for p in extract_dns(frame, cfg.ports):
            try:
                msg = parse(p.payload)
            except DnsError:
                malformed.append(p.frame)
                continue
            messages += 1
            for q in msg.questions[:1]:
                name = q.name.rstrip(".")
                lname = name.lower()
                if not lname or lname.endswith(IGNORED_SUFFIXES) or "." not in lname:
                    ignored += not msg.is_response
                    continue
                sub, domain = split_domain(name)
                if _allowlisted(domain, cfg.allowlist):
                    allowlisted += not msg.is_response
                    continue
                if msg.is_response:
                    agg = answers[(p.dst, domain)]
                    agg[0] += sum(len(a.rdata) for a in msg.answers if a.rtype in (10, 16))
                    agg[1] += 1
                    agg[2] += msg.rcode == 3
                else:
                    queries.append(Query(p.frame, p.ts, p.src, p.dst, name, type_name(q.qtype),
                                         sub, domain, p.transport))

    grouped: dict[tuple[str, str], list[Query]] = defaultdict(list)
    for q in queries:
        grouped[(q.client, q.domain)].append(q)

    groups = []
    for (client, domain), qs in grouped.items():
        a_bytes, n_resp, n_nx = answers.get((client, domain), (0, 0, 0))
        groups.append(score(measure(client, domain, qs, a_bytes, n_resp, n_nx), cfg))
    groups.sort(key=lambda g: (-g.score, g.first_seen))

    findings: list[Finding] = []
    recovered_data: dict[str, bytes] = {}
    for g in groups:
        if g.score < cfg.min_score:
            continue
        fid = f"DNS-{len(findings) + 1:03d}"
        techniques = ["T1071.004"]
        if g.est_bytes_out >= cfg.exfil_bytes:
            techniques.append("T1048")
            title = f"Likely data exfiltration over DNS to {g.domain}"
        elif g.unusual_type_ratio >= 0.5 and g.answer_bytes_in:
            title = f"Likely DNS command-and-control channel via {g.domain}"
        else:
            title = f"Suspected DNS tunnelling to {g.domain}"
        subs = list(dict.fromkeys(q.subdomain for q in sorted(grouped[(g.client, g.domain)], key=lambda q: q.ts) if q.subdomain))
        data = recover(subs, g.encoding)
        rec = None
        if data is not None:
            recovered_data[fid] = data
            rec = {"encoding": g.encoding, "bytes": len(data),
                   "sha256": hashlib.sha256(data).hexdigest(),
                   "preview": data[:600].decode("ascii", "replace")}
        findings.append(Finding(fid, severity_for(g.score), g.score, title, g.client, g.domain,
                                techniques, g, rec))

    return Analysis(str(path), sha256, capture.format, capture.frames_read, capture.truncated,
                    messages, len(queries), malformed, ignored, allowlisted, groups, findings,
                    recovered_data)


def iso_or_none(ts: float) -> str:
    return utc(ts).strftime("%Y-%m-%d %H:%M:%SZ")

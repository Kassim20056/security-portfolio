"""Small, testable measurements of a DNS name."""

from __future__ import annotations

import math
import re
from collections import Counter

# A light stand-in for the Public Suffix List: the common two-level suffixes, so that
# "apspace.apu.edu.my" groups under "apu.edu.my" and not under "edu.my".
TWO_LEVEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.my", "net.my", "org.my", "edu.my", "gov.my",
    "com.sg", "edu.sg", "gov.sg", "com.cn", "net.cn", "org.cn", "co.jp", "ne.jp", "or.jp",
    "co.in", "net.in", "org.in", "com.br", "com.mx", "co.nz", "co.za", "com.tr", "com.sa",
    "com.eg", "com.dj", "gov.dj", "co.kr", "com.hk", "com.tw", "com.ar", "co.id",
})

BITS_PER_CHAR = {"hex": 4, "base32": 5, "base64": 6}

_HEX = re.compile(r"^[0-9a-fA-F]+$")
_B32 = re.compile(r"^[A-Za-z2-7]+=*$")
_B64 = re.compile(r"^[A-Za-z0-9+/_\-]+=*$")


def shannon_entropy(text: str) -> float:
    """Bits of information per character. English hostnames sit around 2.5 to 3.3;
    random base32/base64 data approaches 4 to 5 on labels of this length."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def split_domain(name: str) -> tuple[str, str]:
    """Split a query name into (subdomain, registered domain).

    >>> split_domain("mzxw6ytb.k7.x.cloudsync-update.example")
    ('mzxw6ytb.k7.x', 'cloudsync-update.example')
    """
    original = [label for label in name.strip(".").split(".") if label]
    lower = [label.lower() for label in original]
    keep = 3 if len(lower) >= 3 and ".".join(lower[-2:]) in TWO_LEVEL_SUFFIXES else 2
    if len(lower) <= keep:
        return "", ".".join(lower)
    return ".".join(original[:-keep]), ".".join(lower[-keep:])


def classify_label(label: str, min_len: int = 16) -> str | None:
    """Return "hex", "base32" or "base64" if one label looks like encoded data, else None."""
    if len(label) < min_len:
        return None
    if _HEX.match(label) and any(c.isdigit() for c in label) and any(c.isalpha() for c in label):
        return "hex"
    entropy = shannon_entropy(label.lower())
    if (_B32.match(label) and (label.islower() or label.isupper())
            and any(c in "234567" for c in label) and entropy >= 3.3):
        return "base32"
    if (_B64.match(label) and any(c.isupper() for c in label) and any(c.islower() for c in label)
            and any(c.isdigit() for c in label) and entropy >= 3.5):
        return "base64"
    return None


def classify_subdomain(subdomain: str) -> tuple[str | None, int]:
    """Return (encoding of the longest encoded label, characters of encoded data)."""
    best: tuple[int, str] | None = None
    chars = 0
    for label in subdomain.split("."):
        kind = classify_label(label)
        if kind:
            chars += len(label.rstrip("="))
            if best is None or len(label) > best[0]:
                best = (len(label), kind)
    return (best[1] if best else None), chars

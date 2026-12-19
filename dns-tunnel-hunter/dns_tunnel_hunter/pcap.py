"""Dependency-free readers for classic pcap and pcapng captures, plus a small pcap writer.

Only what a DNS hunter needs: frames, their timestamps and their link type. A truncated or
corrupt tail ends the read cleanly and is flagged on the Capture, so one damaged record never
throws away the analysis of everything before it.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229

_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),   # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),   # big-endian, microseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),   # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),   # big-endian, nanoseconds
}
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
_MAX_FRAME = 1 << 20                     # anything bigger is a corrupt length field


class CaptureError(ValueError):
    """The file is not a capture this reader understands."""


@dataclass
class Frame:
    number: int      # 1-based, the same number Wireshark shows
    ts: float        # seconds since the Unix epoch, UTC
    linktype: int
    data: bytes


class Capture:
    """Iterate the frames of a pcap or pcapng file.

    >>> cap = Capture("dns.pcap")
    >>> for frame in cap: ...
    >>> cap.format, cap.frames_read, cap.truncated
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.truncated = False
        self.frames_read = 0
        with open(self.path, "rb") as fh:
            magic = fh.read(4)
        if magic in _PCAP_MAGIC:
            self.format = "pcap"
        elif magic == _PCAPNG_SHB:
            self.format = "pcapng"
        else:
            raise CaptureError(f"{self.path} is not a pcap or pcapng file")

    def __iter__(self) -> Iterator[Frame]:
        self.truncated = False
        self.frames_read = 0
        with open(self.path, "rb") as fh:
            yield from (self._pcap(fh) if self.format == "pcap" else self._pcapng(fh))

    # ------------------------------------------------------------ classic pcap
    def _pcap(self, fh: BinaryIO) -> Iterator[Frame]:
        header = fh.read(24)
        if len(header) < 24:
            self.truncated = True
            return
        endian, unit = _PCAP_MAGIC[header[:4]]
        linktype = struct.unpack(endian + "I", header[20:24])[0] & 0x0FFFFFFF
        record = struct.Struct(endian + "IIII")
        while True:
            rh = fh.read(16)
            if not rh:
                return
            if len(rh) < 16:
                self.truncated = True
                return
            sec, frac, incl_len, _orig = record.unpack(rh)
            if incl_len > _MAX_FRAME:
                self.truncated = True
                return
            data = fh.read(incl_len)
            if len(data) < incl_len:
                self.truncated = True
                return
            self.frames_read += 1
            yield Frame(self.frames_read, sec + frac * unit, linktype, data)

    # ------------------------------------------------------------ pcapng
    def _pcapng(self, fh: BinaryIO) -> Iterator[Frame]:
        endian = "<"
        interfaces: list[tuple[int, float]] = []
        while True:
            head = fh.read(8)
            if not head:
                return
            if len(head) < 8:
                self.truncated = True
                return
            if head[:4] == _PCAPNG_SHB:
                # Section Header Block: its byte-order magic decides how to read the rest.
                bom = fh.read(4)
                if bom == b"\x4d\x3c\x2b\x1a":
                    endian = "<"
                elif bom == b"\x1a\x2b\x3c\x4d":
                    endian = ">"
                else:
                    self.truncated = True
                    return
                block_len = struct.unpack(endian + "I", head[4:8])[0]
                if block_len < 28 or len(fh.read(block_len - 12)) < block_len - 12:
                    self.truncated = True
                    return
                interfaces = []
                continue

            block_type, block_len = struct.unpack(endian + "II", head)
            if block_len < 12 or block_len % 4 or block_len > _MAX_FRAME:
                self.truncated = True
                return
            body = fh.read(block_len - 8)
            if len(body) < block_len - 8:
                self.truncated = True
                return
            body = body[:-4]   # trailing copy of the block length

            if block_type == 1 and len(body) >= 8:                  # Interface Description
                linktype = struct.unpack(endian + "H", body[:2])[0]
                interfaces.append((linktype, _tsresol(body[8:], endian)))
            elif block_type == 6 and len(body) >= 20:               # Enhanced Packet
                iface, ts_hi, ts_lo, caplen, _orig = struct.unpack(endian + "IIIII", body[:20])
                linktype, resol = interfaces[iface] if iface < len(interfaces) else (LINKTYPE_ETHERNET, 1e-6)
                self.frames_read += 1
                yield Frame(self.frames_read, ((ts_hi << 32) | ts_lo) * resol, linktype, body[20:20 + caplen])
            elif block_type == 3 and len(body) >= 4:                # Simple Packet (no timestamp)
                orig_len = struct.unpack(endian + "I", body[:4])[0]
                linktype = interfaces[0][0] if interfaces else LINKTYPE_ETHERNET
                self.frames_read += 1
                yield Frame(self.frames_read, 0.0, linktype, body[4:4 + orig_len])
            # every other block type (name resolution, statistics, custom) is skipped


def _tsresol(options: bytes, endian: str) -> float:
    """Read the if_tsresol option of an Interface Description Block (default: microseconds)."""
    i = 0
    while i + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[i:i + 4])
        if code == 0:
            break
        value = options[i + 4:i + 4 + length]
        if code == 9 and length >= 1:
            v = value[0]
            return 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
        i += 4 + length + (-length % 4)
    return 1e-6


def write_pcap(path: str | Path, packets: Iterable[tuple[float, bytes]],
               linktype: int = LINKTYPE_ETHERNET, snaplen: int = 65535) -> int:
    """Write (timestamp, frame bytes) pairs as a little-endian microsecond pcap. Returns the count."""
    count = 0
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype))
        for ts, data in packets:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            if usec >= 1_000_000:
                sec, usec = sec + 1, usec - 1_000_000
            fh.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            fh.write(data)
            count += 1
    return count

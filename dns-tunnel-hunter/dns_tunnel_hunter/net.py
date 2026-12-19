"""Walk a captured frame down through the link, network and transport layers to DNS payloads.

Supports Ethernet (with 802.1Q / QinQ VLAN tags), Linux cooked capture (SLL), BSD loopback
(NULL) and raw IP link types; IPv4 and IPv6 (including extension headers); DNS over UDP and
over TCP (RFC 1035 two-byte length prefix, messages that sit inside one segment).
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

from .pcap import (LINKTYPE_ETHERNET, LINKTYPE_IPV4, LINKTYPE_IPV6, LINKTYPE_LINUX_SLL,
                   LINKTYPE_NULL, LINKTYPE_RAW, Frame)

DNS_PORTS = frozenset({53})


@dataclass
class DnsPayload:
    frame: int
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    transport: str      # "udp" or "tcp"
    payload: bytes


def _ip_packet(frame: Frame) -> bytes | None:
    d, lt = frame.data, frame.linktype
    if lt == LINKTYPE_ETHERNET:
        if len(d) < 14:
            return None
        ethertype, off = struct.unpack("!H", d[12:14])[0], 14
        while ethertype in (0x8100, 0x88A8, 0x9100):          # VLAN tags
            if len(d) < off + 4:
                return None
            ethertype = struct.unpack("!H", d[off + 2:off + 4])[0]
            off += 4
        return d[off:] if ethertype in (0x0800, 0x86DD) else None
    if lt == LINKTYPE_LINUX_SLL:
        if len(d) < 16:
            return None
        return d[16:] if struct.unpack("!H", d[14:16])[0] in (0x0800, 0x86DD) else None
    if lt == LINKTYPE_NULL:
        if len(d) < 4:
            return None
        family = {struct.unpack("<I", d[:4])[0], struct.unpack(">I", d[:4])[0]}
        return d[4:] if family & {2, 24, 28, 30} else None
    if lt in (LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6):
        return d
    return None


def _ipv4(p: bytes):
    if len(p) < 20 or p[0] >> 4 != 4:
        return None
    ihl = (p[0] & 0x0F) * 4
    if ihl < 20 or len(p) < ihl:
        return None
    if struct.unpack("!H", p[6:8])[0] & 0x1FFF:              # not the first fragment
        return None
    total = struct.unpack("!H", p[2:4])[0]
    end = min(len(p), total) if total >= ihl else len(p)
    return (str(ipaddress.IPv4Address(p[12:16])), str(ipaddress.IPv4Address(p[16:20])), p[9], p[ihl:end])


def _ipv6(p: bytes):
    if len(p) < 40 or p[0] >> 4 != 6:
        return None
    payload_len, nxt, off = struct.unpack("!H", p[4:6])[0], p[6], 40
    end = min(len(p), 40 + payload_len) if payload_len else len(p)
    for _ in range(8):
        if nxt in (0, 43, 60):                                  # hop-by-hop, routing, destination
            if len(p) < off + 2:
                return None
            nxt, off = p[off], off + (p[off + 1] + 1) * 8
        elif nxt == 44:                                         # fragment
            if len(p) < off + 8 or struct.unpack("!H", p[off + 2:off + 4])[0] >> 3:
                return None
            nxt, off = p[off], off + 8
        else:
            break
    if off > end:
        return None
    return (str(ipaddress.IPv6Address(p[8:24])), str(ipaddress.IPv6Address(p[24:40])), nxt, p[off:end])


def extract_dns(frame: Frame, ports: frozenset[int] = DNS_PORTS) -> list[DnsPayload]:
    """Return every DNS message carried by this frame (usually zero or one)."""
    pkt = _ip_packet(frame)
    if not pkt:
        return []
    ip = _ipv4(pkt) if pkt[0] >> 4 == 4 else _ipv6(pkt) if pkt[0] >> 4 == 6 else None
    if ip is None:
        return []
    src, dst, proto, seg = ip

    if proto == 17:                                             # UDP
        if len(seg) < 8:
            return []
        sport, dport, ulen = struct.unpack("!HHH", seg[:6])
        if sport not in ports and dport not in ports:
            return []
        end = min(len(seg), ulen) if ulen >= 8 else len(seg)
        return [DnsPayload(frame.number, frame.ts, src, dst, sport, dport, "udp", seg[8:end])]

    if proto == 6:                                              # TCP
        if len(seg) < 20:
            return []
        sport, dport = struct.unpack("!HH", seg[:4])
        if sport not in ports and dport not in ports:
            return []
        data, out, i = seg[(seg[12] >> 4) * 4:], [], 0
        while i + 2 <= len(data):
            length = struct.unpack("!H", data[i:i + 2])[0]
            if length == 0 or i + 2 + length > len(data):
                break                                           # spans segments: not reassembled
            out.append(DnsPayload(frame.number, frame.ts, src, dst, sport, dport, "tcp",
                                  data[i + 2:i + 2 + length]))
            i += 2 + length
        return out
    return []

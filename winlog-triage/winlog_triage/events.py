"""Load and normalise Windows event records.

Accepted input: JSON Lines, one event per line. Two shapes are understood:

1. The native shape written by ``scripts/Export-WinlogTriage.ps1``::

     {"timestamp": "2026-12-01T02:14:07Z", "event_id": 4625,
      "channel": "Security", "computer": "WS-FIN-01",
      "record_id": 1201, "data": {"IpAddress": "203.0.113.45", ...}}

2. A flat shape where the EventData fields sit at the top level next to
   ``TimeCreated`` / ``EventID`` / ``Computer`` (common in SIEM exports).

Lines that cannot be parsed are counted and reported, never silently dropped.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

_TIME_KEYS = ("timestamp", "TimeCreated", "time_created", "@timestamp", "SystemTime")
_ID_KEYS = ("event_id", "EventID", "EventId", "Id")
_HOST_KEYS = ("computer", "Computer", "MachineName", "host")
_CHANNEL_KEYS = ("channel", "Channel", "LogName")
_RECORD_KEYS = ("record_id", "EventRecordID", "RecordId")
_META_KEYS = set(_TIME_KEYS + _ID_KEYS + _HOST_KEYS + _CHANNEL_KEYS + _RECORD_KEYS + ("data",))


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    event_id: int
    computer: str
    channel: str
    record_id: int | None
    data: dict[str, Any] = field(default_factory=dict)
    source_line: int = 0

    def get(self, key: str, default: str = "") -> str:
        value = self.data.get(key, default)
        return default if value is None else str(value)


@dataclass
class LoadResult:
    events: list[Event]
    sha256: str
    path: str
    lines_read: int
    rejected: list[tuple[int, str]]


def parse_time(value: Any) -> datetime:
    """Parse ISO-8601 timestamps (with Z, offset, or 7-digit fractions) to aware UTC."""
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Windows writes 100ns precision (7 digits); Python accepts at most 6.
    if "." in text:
        head, _, tail = text.partition(".")
        digits = ""
        rest = tail
        while rest and rest[0].isdigit():
            digits, rest = digits + rest[0], rest[1:]
        text = f"{head}.{digits[:6].ljust(6, '0')}{rest}"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)  # Windows exports are UTC
    return parsed.astimezone(timezone.utc)


def _first(record: dict[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        if key in record and record[key] not in (None, ""):
            return record[key]
    return None


def normalise(record: dict[str, Any], line_no: int = 0) -> Event:
    raw_time = _first(record, _TIME_KEYS)
    raw_id = _first(record, _ID_KEYS)
    if raw_time is None or raw_id is None:
        raise ValueError("missing timestamp or event id")
    data = record.get("data")
    if not isinstance(data, dict):
        data = {k: v for k, v in record.items() if k not in _META_KEYS}
    record_id = _first(record, _RECORD_KEYS)
    return Event(
        timestamp=parse_time(raw_time),
        event_id=int(raw_id),
        computer=str(_first(record, _HOST_KEYS) or "UNKNOWN"),
        channel=str(_first(record, _CHANNEL_KEYS) or "Unknown"),
        record_id=int(record_id) if record_id is not None else None,
        data=data,
        source_line=line_no,
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load(path: str | Path) -> LoadResult:
    """Read a JSONL export. The file is hashed before parsing so the report
    records exactly which evidence it was built from."""
    p = Path(path)
    digest = sha256_file(p)
    events: list[Event] = []
    rejected: list[tuple[int, str]] = []
    lines = 0
    with p.open("r", encoding="utf-8-sig") as handle:
        for line_no, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            lines += 1
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("line is not a JSON object")
                events.append(normalise(record, line_no))
            except (ValueError, TypeError) as exc:
                rejected.append((line_no, str(exc)))
    events.sort(key=lambda e: (e.timestamp, e.record_id or 0, e.source_line))
    return LoadResult(events=events, sha256=digest, path=str(p), lines_read=lines, rejected=rejected)

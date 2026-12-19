"""Turn events and findings into a timeline CSV, a JSON result and a
Markdown triage report."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from datetime import datetime, timezone

from . import __version__
from .detections import LOGON_TYPES, SEVERITY_ORDER, Finding
from .events import Event, LoadResult

TACTIC_ORDER = [
    "Initial Access", "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Exfiltration", "Impact",
]

_DESCRIBE = {
    4624: lambda e: f"Logon {e.get('TargetUserName')} type {LOGON_TYPES.get(int(e.get('LogonType') or 0), e.get('LogonType'))} from {e.get('IpAddress') or '-'}",
    4625: lambda e: f"Failed logon {e.get('TargetUserName')} from {e.get('IpAddress') or '-'}",
    4634: lambda e: f"Logoff {e.get('TargetUserName')}",
    4648: lambda e: f"Explicit credentials used by {e.get('SubjectUserName')} for {e.get('TargetUserName')}",
    4672: lambda e: f"Special privileges assigned to {e.get('SubjectUserName')}",
    4688: lambda e: f"Process {e.get('NewProcessName')} by {e.get('SubjectUserName')}",
    4697: lambda e: f"Service installed {e.get('ServiceName')}",
    4698: lambda e: f"Scheduled task created {e.get('TaskName')}",
    4720: lambda e: f"Account created {e.get('TargetUserName')}",
    4728: lambda e: f"{e.get('MemberName')} added to {e.get('TargetUserName')}",
    4732: lambda e: f"{e.get('MemberName')} added to {e.get('TargetUserName')}",
    4756: lambda e: f"{e.get('MemberName')} added to {e.get('TargetUserName')}",
    7045: lambda e: f"Service installed {e.get('ServiceName')} -> {e.get('ImagePath')}",
    1102: lambda e: "Security log cleared",
    104: lambda e: "System log cleared",
}


def describe(event: Event) -> str:
    fn = _DESCRIBE.get(event.event_id)
    try:
        return fn(event) if fn else f"Event {event.event_id}"
    except ValueError:
        return f"Event {event.event_id}"


def iso(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _flag_map(findings: list[Finding]) -> dict[int, list[str]]:
    flagged: dict[int, list[str]] = {}
    for f in findings:
        for e in f.evidence:
            flagged.setdefault(id(e), []).append(f.id)
    return flagged


def timeline_csv(events: list[Event], findings: list[Finding]) -> str:
    flagged = _flag_map(findings)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["timestamp_utc", "computer", "channel", "event_id", "record_id", "description", "findings"])
    for e in events:
        writer.writerow([iso(e.timestamp), e.computer, e.channel, e.event_id,
                         e.record_id if e.record_id is not None else "", describe(e),
                         " ".join(flagged.get(id(e), []))])
    return buf.getvalue()


def to_json(result: LoadResult, findings: list[Finding]) -> str:
    payload = {
        "tool": f"winlog-triage {__version__}",
        "input": {"path": result.path, "sha256": result.sha256,
                  "lines": result.lines_read, "events": len(result.events),
                  "rejected": [{"line": n, "error": err} for n, err in result.rejected]},
        "findings": [
            {"id": f.id, "rule": f.rule, "title": f.title, "severity": f.severity,
             "attack_technique": f.technique, "attack_tactic": f.tactic,
             "computer": f.computer, "first_seen": iso(f.first_seen), "last_seen": iso(f.last_seen),
             "summary": f.summary, "details": f.details, "evidence_record_ids": f.record_ids}
            for f in findings
        ],
    }
    return json.dumps(payload, indent=2)


def _md_escape(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def markdown_report(result: LoadResult, findings: list[Finding], case: str = "") -> str:
    events = result.events
    lines: list[str] = []
    w = lines.append
    w(f"# Windows event log triage report{': ' + case if case else ''}")
    w("")
    w(f"Generated {iso(datetime.now(timezone.utc))} by winlog-triage {__version__}. "
      "Findings are leads for an examiner to verify against the cited records, not conclusions.")
    w("")
    w("## Evidence")
    w("")
    w(f"- **File:** `{result.path}`")
    w(f"- **SHA-256:** `{result.sha256}`")
    w(f"- **Events parsed:** {len(events)} of {result.lines_read} lines"
      + (f" ({len(result.rejected)} rejected, listed at the end)" if result.rejected else ""))
    if events:
        w(f"- **Time span (UTC):** {iso(events[0].timestamp)} to {iso(events[-1].timestamp)}")
        hosts = Counter(e.computer for e in events)
        w(f"- **Hosts:** " + ", ".join(f"{h} ({n})" for h, n in hosts.most_common()))
    w("")

    sev = Counter(f.severity for f in findings)
    w("## Summary")
    w("")
    if not findings:
        w("No findings. That means none of the rules matched, not that the host is clean.")
    else:
        w(" · ".join(f"**{s.title()}:** {sev[s]}" for s in sorted(sev, key=lambda s: -SEVERITY_ORDER[s])))
        w("")
        w("| ID | Time (UTC) | Severity | Host | Finding | ATT&CK |")
        w("|---|---|---|---|---|---|")
        for f in findings:
            w(f"| {f.id} | {iso(f.first_seen)} | {f.severity} | {f.computer} | "
              f"{_md_escape(f.title)}: {_md_escape(f.summary)} | {f.technique} |")
    w("")

    if findings:
        w("## Attack chain by ATT&CK tactic")
        w("")
        w("Findings grouped by tactic, in ATT&CK matrix order, to show how far an intrusion got.")
        w("")
        by_tactic: dict[str, list[Finding]] = {}
        for f in findings:
            by_tactic.setdefault(f.tactic, []).append(f)
        for tactic in TACTIC_ORDER + sorted(set(by_tactic) - set(TACTIC_ORDER)):
            if tactic in by_tactic:
                ids = ", ".join(f"{f.id} ({f.technique})" for f in by_tactic[tactic])
                w(f"- **{tactic}:** {ids}")
        w("")

        w("## Finding details")
        w("")
        for f in findings:
            w(f"### {f.id}. {f.title} ({f.severity})")
            w("")
            w(f"{f.summary.rstrip('.')}.")
            w("")
            w(f"- **Host:** {f.computer}")
            w(f"- **Window:** {iso(f.first_seen)} to {iso(f.last_seen)}")
            w(f"- **ATT&CK:** {f.technique}, {f.tactic}")
            for key, value in f.details.items():
                if value:
                    w(f"- **{key.replace('_', ' ').capitalize()}:** `{_md_escape(value)}`")
            w(f"- **Evidence records:** {', '.join(map(str, f.record_ids)) or 'n/a'}")
            w("")

        w("## Timeline of flagged events")
        w("")
        w("| Time (UTC) | Host | Event | Record | Description | Findings |")
        w("|---|---|---|---|---|---|")
        flagged = _flag_map(findings)
        for e in events:
            if id(e) in flagged:
                w(f"| {iso(e.timestamp)} | {e.computer} | {e.event_id} | {e.record_id or ''} | "
                  f"{_md_escape(describe(e))} | {' '.join(flagged[id(e)])} |")
        w("")

    if result.rejected:
        w("## Rejected lines")
        w("")
        for n, err in result.rejected:
            w(f"- line {n}: {err}")
        w("")
    return "\n".join(lines)

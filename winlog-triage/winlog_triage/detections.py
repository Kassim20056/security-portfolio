"""Detection rules. Each rule is a small, readable function that takes the
sorted event list and returns Findings. Every finding keeps the record ids
and source lines of the events that support it, so an examiner can go back
to the evidence and verify the claim by hand."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable

from .events import Event

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

PRIVILEGED_GROUPS = {
    "administrators", "domain admins", "enterprise admins", "schema admins",
    "backup operators", "remote desktop users", "account operators",
}
LOGON_TYPES = {
    2: "Interactive", 3: "Network", 4: "Batch", 5: "Service", 7: "Unlock",
    8: "NetworkCleartext", 9: "NewCredentials", 10: "RemoteInteractive (RDP)",
    11: "CachedInteractive",
}
SUSPICIOUS_PATH = re.compile(
    r"\\(temp|tmp|appdata|users\\public|programdata|perflogs)\\|powershell|cmd\.exe|rundll32|mshta|regsvr32",
    re.IGNORECASE,
)
ENCODED_FLAG = re.compile(r"\s-(e|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", re.IGNORECASE)
SUSPICIOUS_PS = re.compile(r"frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|-nop\b|-w(indowstyle)?\s+hidden|bypass", re.IGNORECASE)


@dataclass
class Config:
    bruteforce_threshold: int = 5          # failed logons from one source...
    bruteforce_window: timedelta = timedelta(minutes=5)  # ...within this window
    spray_user_threshold: int = 4          # distinct accounts => password spray
    success_lookback: timedelta = timedelta(minutes=60)


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    technique: str           # MITRE ATT&CK technique id
    tactic: str
    first_seen: datetime
    last_seen: datetime
    computer: str
    summary: str
    evidence: list[Event] = field(default_factory=list)
    details: dict[str, str] = field(default_factory=dict)
    id: str = ""

    @property
    def record_ids(self) -> list[int]:
        return [e.record_id for e in self.evidence if e.record_id is not None]


INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",  # RFC 1918
    "100.64.0.0/10",                                  # carrier-grade NAT
    "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8",     # loopback, link-local, unspecified
    "::1/128", "fe80::/10", "fc00::/7",               # IPv6 loopback, link-local, ULA
)]


def _is_external(ip: str) -> bool:
    """True for routable addresses. Deliberately narrower than Python's
    ``is_private``, which also treats documentation ranges such as
    203.0.113.0/24 as private and would hide them in test data and lab work."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not any(addr in net for net in INTERNAL_NETWORKS if net.version == addr.version)


def _src(event: Event) -> str:
    ip = event.get("IpAddress")
    return ip if ip and ip not in ("-", "::1", "127.0.0.1") else event.get("WorkstationName", "-")


def _logon_type(event: Event) -> int:
    try:
        return int(event.get("LogonType", "0"))
    except ValueError:
        return 0


def _max_in_window(events: list[Event], window: timedelta) -> int:
    """Largest number of events falling inside any span of length `window`."""
    best, left = 0, 0
    for right, e in enumerate(events):
        while e.timestamp - events[left].timestamp > window:
            left += 1
        best = max(best, right - left + 1)
    return best


# --------------------------------------------------------------------------- rules

def detect_bruteforce(events: list[Event], cfg: Config) -> list[Finding]:
    """T1110 - many 4625 failures from one source inside a sliding window.
    One finding per burst; a burst against many accounts is labelled a spray."""
    findings: list[Finding] = []
    by_source: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in events:
        if e.event_id == 4625:
            by_source[(e.computer, _src(e))].append(e)

    for (computer, source), fails in by_source.items():
        # 1. Split this source's failures into clusters: a gap longer than the
        #    window starts a new cluster.
        clusters: list[list[Event]] = []
        for e in fails:
            if clusters and e.timestamp - clusters[-1][-1].timestamp <= cfg.bruteforce_window:
                clusters[-1].append(e)
            else:
                clusters.append([e])
        # 2. A cluster is a burst if some window inside it holds >= threshold failures.
        for burst in clusters:
            if _max_in_window(burst, cfg.bruteforce_window) < cfg.bruteforce_threshold:
                continue
            users = sorted({b.get("TargetUserName") for b in burst})
            spray = len(users) >= cfg.spray_user_threshold
            findings.append(Finding(
                rule="bruteforce",
                title="Password spraying" if spray else "Brute-force logon attempts",
                severity="high" if _is_external(source) else "medium",
                technique="T1110.003" if spray else "T1110.001",
                tactic="Credential Access",
                first_seen=burst[0].timestamp, last_seen=burst[-1].timestamp,
                computer=computer,
                summary=(f"{len(burst)} failed logons from {source} against "
                         f"{len(users)} account(s) in "
                         f"{int((burst[-1].timestamp - burst[0].timestamp).total_seconds())}s"),
                evidence=list(burst),
                details={"source": source, "accounts": ", ".join(users),
                         "external_source": str(_is_external(source))},
            ))
    return findings


def detect_success_after_failures(events: list[Event], cfg: Config) -> list[Finding]:
    """T1078 - a successful logon (4624) from a source that just produced a
    brute-force burst. This is the moment a guess became an intrusion."""
    findings: list[Finding] = []
    failures: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in events:
        key = (e.computer, _src(e))
        if e.event_id == 4625:
            failures[key].append(e)
        elif e.event_id == 4624 and _logon_type(e) in (2, 3, 10):
            recent = [f for f in failures[key] if e.timestamp - f.timestamp <= cfg.success_lookback]
            if len(recent) >= cfg.bruteforce_threshold:
                user = e.get("TargetUserName")
                findings.append(Finding(
                    rule="success_after_failures",
                    title="Successful logon after repeated failures",
                    severity="critical",
                    technique="T1078", tactic="Initial Access",
                    first_seen=recent[0].timestamp, last_seen=e.timestamp,
                    computer=e.computer,
                    summary=(f"{user} logged on ({LOGON_TYPES.get(_logon_type(e), _logon_type(e))}) "
                             f"from {_src(e)} after {len(recent)} failures"),
                    evidence=recent[-3:] + [e],
                    details={"account": user, "source": _src(e),
                             "logon_id": e.get("TargetLogonId"),
                             "failures_before_success": str(len(recent))},
                ))
                failures[key] = []  # one finding per compromise
    return findings


def detect_external_rdp(events: list[Event], cfg: Config) -> list[Finding]:
    """T1133 - RDP (logon type 10) straight from a public address, i.e. an
    external remote service exposed to the internet."""
    out = []
    for e in events:
        if e.event_id == 4624 and _logon_type(e) == 10 and _is_external(e.get("IpAddress")):
            out.append(Finding(
                rule="external_rdp", title="RDP logon from a public IP address",
                severity="medium", technique="T1133", tactic="Initial Access",
                first_seen=e.timestamp, last_seen=e.timestamp, computer=e.computer,
                summary=f"{e.get('TargetUserName')} via RDP from {e.get('IpAddress')}",
                evidence=[e], details={"account": e.get("TargetUserName"), "source": e.get("IpAddress")},
            ))
    return out


def detect_log_cleared(events: list[Event], cfg: Config) -> list[Finding]:
    """T1070.001 - Security log cleared (1102) or System log cleared (104)."""
    out = []
    for e in events:
        if e.event_id in (1102, 104):
            who = e.get("SubjectUserName") or e.get("UserName") or "unknown"
            out.append(Finding(
                rule="log_cleared", title="Event log cleared",
                severity="high", technique="T1070.001", tactic="Defense Evasion",
                first_seen=e.timestamp, last_seen=e.timestamp, computer=e.computer,
                summary=f"{e.channel} log cleared by {who}. Events before this point may be missing.",
                evidence=[e], details={"account": who},
            ))
    return out


def detect_account_created(events: list[Event], cfg: Config) -> list[Finding]:
    """T1136.001 - local account created (4720)."""
    out = []
    for e in events:
        if e.event_id == 4720:
            out.append(Finding(
                rule="account_created", title="User account created",
                severity="medium", technique="T1136.001", tactic="Persistence",
                first_seen=e.timestamp, last_seen=e.timestamp, computer=e.computer,
                summary=f"{e.get('SubjectUserName')} created account {e.get('TargetUserName')}",
                evidence=[e], details={"new_account": e.get("TargetUserName"), "by": e.get("SubjectUserName")},
            ))
    return out


def detect_privileged_group_add(events: list[Event], cfg: Config) -> list[Finding]:
    """T1098 - member added to a privileged group (4728 / 4732 / 4756)."""
    out = []
    for e in events:
        if e.event_id in (4728, 4732, 4756):
            group = e.get("TargetUserName")
            if group.lower() in PRIVILEGED_GROUPS:
                member = e.get("MemberName") or e.get("MemberSid")
                out.append(Finding(
                    rule="privileged_group_add", title=f"Account added to {group}",
                    severity="high", technique="T1098", tactic="Privilege Escalation",
                    first_seen=e.timestamp, last_seen=e.timestamp, computer=e.computer,
                    summary=f"{e.get('SubjectUserName')} added {member} to {group}",
                    evidence=[e], details={"group": group, "member": member, "by": e.get("SubjectUserName")},
                ))
    return out


def detect_service_install(events: list[Event], cfg: Config) -> list[Finding]:
    """T1543.003 - new service installed (System 7045 / Security 4697)."""
    out = []
    for e in events:
        if e.event_id in (7045, 4697):
            image = e.get("ImagePath") or e.get("ServiceFileName")
            suspicious = bool(SUSPICIOUS_PATH.search(image))
            out.append(Finding(
                rule="service_install", title="New service installed",
                severity="high" if suspicious else "low", technique="T1543.003", tactic="Persistence",
                first_seen=e.timestamp, last_seen=e.timestamp, computer=e.computer,
                summary=f"Service '{e.get('ServiceName')}' -> {image}"
                        + (" (runs from a user-writable path or a script host)" if suspicious else ""),
                evidence=[e], details={"service": e.get("ServiceName"), "image_path": image},
            ))
    return out


def detect_scheduled_task(events: list[Event], cfg: Config) -> list[Finding]:
    """T1053.005 - scheduled task created (4698)."""
    out = []
    for e in events:
        if e.event_id == 4698:
            content = e.get("TaskContent")
            cmd = re.search(r"<Command>(.*?)</Command>", content, re.IGNORECASE | re.DOTALL)
            arg = re.search(r"<Arguments>(.*?)</Arguments>", content, re.IGNORECASE | re.DOTALL)
            command = " ".join(m.group(1).strip() for m in (cmd, arg) if m)
            out.append(Finding(
                rule="scheduled_task", title="Scheduled task created",
                severity="high" if SUSPICIOUS_PATH.search(command) else "medium",
                technique="T1053.005", tactic="Persistence",
                first_seen=e.timestamp, last_seen=e.timestamp, computer=e.computer,
                summary=f"{e.get('SubjectUserName')} created task {e.get('TaskName')}"
                        + (f" running {command}" if command else ""),
                evidence=[e], details={"task": e.get("TaskName"), "command": command},
            ))
    return out


def decode_powershell(command_line: str) -> str | None:
    """Return the decoded text of a -EncodedCommand argument (UTF-16LE base64)."""
    match = ENCODED_FLAG.search(" " + command_line + " ")
    if not match:
        return None
    blob = match.group(2)
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        return raw.decode("utf-16-le")
    except (binascii.Error, UnicodeDecodeError):
        return None


def detect_suspicious_powershell(events: list[Event], cfg: Config) -> list[Finding]:
    """T1059.001 - process creation (4688) with encoded or download-cradle PowerShell."""
    out = []
    for e in events:
        if e.event_id != 4688:
            continue
        cmdline = e.get("CommandLine")
        process = e.get("NewProcessName")
        if "powershell" not in (cmdline + process).lower() and "pwsh" not in (cmdline + process).lower():
            continue
        decoded = decode_powershell(cmdline)
        hits = sorted({m.group(0).lower() for m in SUSPICIOUS_PS.finditer(cmdline + " " + (decoded or ""))})
        if decoded is None and not hits:
            continue
        details = {"command_line": cmdline, "parent": e.get("ParentProcessName")}
        if decoded:
            details["decoded_command"] = decoded
        if hits:
            details["indicators"] = ", ".join(hits)
        out.append(Finding(
            rule="suspicious_powershell", title="Obfuscated or download-cradle PowerShell",
            severity="high", technique="T1059.001", tactic="Execution",
            first_seen=e.timestamp, last_seen=e.timestamp, computer=e.computer,
            summary=f"{e.get('SubjectUserName')} ran PowerShell"
                    + (f" that decodes to: {decoded[:120]}" if decoded else f" with {', '.join(hits)}"),
            evidence=[e], details=details,
        ))
    return out


RULES: list[Callable[[list[Event], Config], list[Finding]]] = [
    detect_bruteforce,
    detect_success_after_failures,
    detect_external_rdp,
    detect_account_created,
    detect_privileged_group_add,
    detect_service_install,
    detect_scheduled_task,
    detect_suspicious_powershell,
    detect_log_cleared,
]


def run_all(events: list[Event], cfg: Config | None = None) -> list[Finding]:
    cfg = cfg or Config()
    findings: list[Finding] = []
    for rule in RULES:
        findings.extend(rule(events, cfg))
    findings.sort(key=lambda f: (f.first_seen, f.last_seen, -SEVERITY_ORDER[f.severity]))
    for n, f in enumerate(findings, start=1):
        f.id = f"F{n:03d}"
    return findings

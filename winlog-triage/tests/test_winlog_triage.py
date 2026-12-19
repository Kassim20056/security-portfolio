import base64
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from winlog_triage.cli import main  # noqa: E402
from winlog_triage.detections import (  # noqa: E402
    Config, _is_external, decode_powershell, detect_bruteforce,
    detect_privileged_group_add, detect_service_install,
    detect_success_after_failures, detect_suspicious_powershell, run_all,
)
from winlog_triage.events import load, normalise, parse_time  # noqa: E402

SAMPLE = ROOT / "samples" / "compromise_story.jsonl"
T0 = datetime(2026, 12, 1, 2, 0, tzinfo=timezone.utc)


def mk(event_id, seconds=0, computer="HOST", record=None, **data):
    return normalise({"timestamp": (T0 + timedelta(seconds=seconds)).isoformat(),
                      "event_id": event_id, "computer": computer,
                      "record_id": record, "data": data})


def fails(n, ip="203.0.113.9", step=10, users=("administrator",)):
    return [mk(4625, i * step, IpAddress=ip, TargetUserName=users[i % len(users)], LogonType="3")
            for i in range(n)]


# ---------------------------------------------------------------- parsing

def test_parse_time_handles_windows_100ns_precision():
    ts = parse_time("2026-12-01T02:14:07.1234567Z")
    assert ts == datetime(2026, 12, 1, 2, 14, 7, 123456, tzinfo=timezone.utc)


def test_parse_time_converts_offsets_to_utc():
    assert parse_time("2026-12-01T10:00:00+08:00") == datetime(2026, 12, 1, 2, 0, tzinfo=timezone.utc)


def test_flat_records_are_normalised():
    e = normalise({"TimeCreated": "2026-12-01T00:00:00Z", "EventID": "4624",
                   "Computer": "PC1", "TargetUserName": "bob", "LogonType": "10"})
    assert e.event_id == 4624 and e.computer == "PC1" and e.get("TargetUserName") == "bob"


def test_load_hashes_input_and_reports_bad_lines():
    result = load(SAMPLE)
    assert result.sha256 == hashlib.sha256(SAMPLE.read_bytes()).hexdigest()
    assert len(result.rejected) == 1                 # the deliberately broken last line
    assert len(result.events) == result.lines_read - 1
    assert [e.timestamp for e in result.events] == sorted(e.timestamp for e in result.events)


# ---------------------------------------------------------------- detections

def test_bruteforce_threshold_boundary():
    cfg = Config()
    assert detect_bruteforce(fails(4), cfg) == []
    found = detect_bruteforce(fails(5), cfg)
    assert len(found) == 1 and found[0].technique == "T1110.001"


def test_failures_spread_out_are_not_a_burst():
    assert detect_bruteforce(fails(6, step=120), Config()) == []   # one every 2 minutes


def test_many_accounts_is_labelled_spray():
    found = detect_bruteforce(fails(8, users=("a", "b", "c", "d")), Config())
    assert found[0].title == "Password spraying" and found[0].technique == "T1110.003"


def test_internal_bruteforce_is_medium_external_is_high():
    assert detect_bruteforce(fails(6, ip="10.1.1.1"), Config())[0].severity == "medium"
    assert detect_bruteforce(fails(6, ip="203.0.113.9"), Config())[0].severity == "high"


def test_documentation_ranges_count_as_external():
    # Python's ipaddress marks TEST-NET ranges "private"; the tool must not.
    assert _is_external("203.0.113.45") and _is_external("8.8.8.8")
    assert not _is_external("192.168.1.10") and not _is_external("fe80::1")


def test_success_after_failures_is_critical():
    events = fails(6) + [mk(4624, 90, IpAddress="203.0.113.9", TargetUserName="svc", LogonType="10")]
    found = detect_success_after_failures(events, Config())
    assert len(found) == 1 and found[0].severity == "critical"
    assert found[0].details["failures_before_success"] == "6"


def test_success_from_other_source_is_not_linked():
    events = fails(6) + [mk(4624, 90, IpAddress="10.0.0.5", TargetUserName="svc", LogonType="3")]
    assert detect_success_after_failures(events, Config()) == []


def test_encoded_powershell_is_decoded():
    blob = base64.b64encode("Write-Host pwned".encode("utf-16-le")).decode()
    assert decode_powershell(f"powershell -enc {blob}") == "Write-Host pwned"
    e = mk(4688, NewProcessName="powershell.exe", CommandLine=f"powershell.exe -EncodedCommand {blob}")
    found = detect_suspicious_powershell([e], Config())
    assert found and found[0].details["decoded_command"] == "Write-Host pwned"


def test_plain_powershell_is_not_flagged():
    e = mk(4688, NewProcessName="powershell.exe", CommandLine="powershell.exe Get-Date")
    assert detect_suspicious_powershell([e], Config()) == []


def test_service_severity_depends_on_path():
    good = mk(7045, ServiceName="Vendor", ImagePath=r"C:\Program Files\Vendor\svc.exe")
    bad = mk(7045, ServiceName="X", ImagePath=r"C:\Users\Public\x.exe")
    sev = [f.severity for f in detect_service_install([good, bad], Config())]
    assert sev == ["low", "high"]


def test_non_privileged_group_is_ignored():
    e = mk(4732, TargetUserName="Print Operators Team", MemberName="bob")
    assert detect_privileged_group_add([e], Config()) == []


# ---------------------------------------------------------------- end to end

def test_sample_story_produces_the_full_attack_chain():
    findings = run_all(load(SAMPLE).events)
    rules = [f.rule for f in findings]
    for expected in ("bruteforce", "success_after_failures", "external_rdp", "suspicious_powershell",
                     "account_created", "privileged_group_add", "scheduled_task", "log_cleared"):
        assert expected in rules
    assert not any(f.computer == "FS-01" for f in findings)   # 3 internal failures: no alert
    assert [f.id for f in findings] == [f"F{i:03d}" for i in range(1, len(findings) + 1)]
    assert sum(f.severity == "critical" for f in findings) == 1


def test_cli_writes_outputs_and_fail_on(tmp_path):
    assert main([str(SAMPLE), "-o", str(tmp_path)]) == 0
    data = json.loads((tmp_path / "findings.json").read_text())
    assert data["input"]["sha256"] == hashlib.sha256(SAMPLE.read_bytes()).hexdigest()
    assert (tmp_path / "timeline.csv").read_text().count("\n") == data["input"]["events"] + 1
    assert "## Attack chain by ATT&CK tactic" in (tmp_path / "report.md").read_text()
    assert main([str(SAMPLE), "-o", str(tmp_path), "--fail-on", "critical"]) == 2


def test_sample_generator_is_reproducible():
    out = subprocess.run([sys.executable, str(ROOT / "samples" / "generate_sample.py")],
                         capture_output=True, text=True, check=True).stdout
    assert out == SAMPLE.read_text()

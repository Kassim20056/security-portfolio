import json
import random
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dns_tunnel_hunter.cli import main  # noqa: E402
from dns_tunnel_hunter.detect import Config, Query, analyse, load_allowlist, measure, score  # noqa: E402
from dns_tunnel_hunter.dns import DnsError, build_query, build_response, parse  # noqa: E402
from dns_tunnel_hunter.features import classify_label, shannon_entropy, split_domain  # noqa: E402
from dns_tunnel_hunter.net import extract_dns  # noqa: E402
from dns_tunnel_hunter.pcap import (LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, Capture, CaptureError,  # noqa: E402
                                    Frame, write_pcap)

SAMPLE = ROOT / "samples" / "dns_tunnel_story.pcap"


@pytest.fixture(scope="module")
def sample():
    return analyse(SAMPLE)


def by_domain(analysis, domain):
    return next(f for f in analysis.findings if f.domain == domain)


# ------------------------------------------------------------------ helpers to build frames

def ipv4_udp(payload, src=b"\x0a\x00\x00\x05", dst=b"\x0a\x00\x00\x02", sport=40000, dport=53):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, src, dst)
    return ip + udp


def eth(ip_packet, ethertype=0x0800, vlan=None):
    tag = struct.pack("!HH", 0x8100, vlan) if vlan is not None else b""
    return b"\x02" * 6 + b"\x04" * 6 + tag + struct.pack("!H", ethertype) + ip_packet


# ------------------------------------------------------------------ features

def test_entropy_basics():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)


def test_split_domain_handles_two_level_suffixes_and_keeps_case():
    assert split_domain("apspace.apu.edu.my") == ("apspace", "apu.edu.my")
    assert split_domain("www.bbc.co.uk") == ("www", "bbc.co.uk")
    assert split_domain("github.com") == ("", "github.com")
    assert split_domain("AbC9.x.Evil.Example.") == ("AbC9.x", "evil.example")


@pytest.mark.parametrize("label,expected", [
    ("4a6f686e20446f65206c6f67696e", "hex"),
    ("mzxw6ytboi4dmnzrgq2tmmrv", "base32"),
    ("U2VjcmV0IGRhdGEgaGVyZQ9x", "base64"),
    ("login-microsoftonline", None),        # long but an ordinary word
    ("www", None),
    ("a1b2c3", None),                       # too short to carry data
])
def test_classify_label(label, expected):
    assert classify_label(label) == expected


# ------------------------------------------------------------------ DNS parsing

def test_parse_follows_compression_pointers():
    msg = parse(build_response(7, "a.b.example", "A", [b"\x01\x02\x03\x04"]))
    assert msg.is_response and msg.questions[0].name == "a.b.example"
    assert msg.answers[0].name == "a.b.example" and msg.answers[0].rdata == b"\x01\x02\x03\x04"


def test_parse_rejects_looping_pointer_and_truncation():
    looping = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c" + b"\x00\x01\x00\x01"
    with pytest.raises(DnsError):
        parse(looping)
    with pytest.raises(DnsError):
        parse(build_query(1, "example.com")[:-3])


def test_parse_never_crashes_on_garbage():
    rng = random.Random(7)
    for _ in range(3000):
        buf = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80)))
        try:
            parse(buf)
        except DnsError:
            pass


# ------------------------------------------------------------------ captures and layers

def test_pcap_round_trip_and_truncation(tmp_path):
    q = build_query(1, "www.example.com")
    path = tmp_path / "t.pcap"
    write_pcap(path, [(1_700_000_000.25, eth(ipv4_udp(q))), (1_700_000_001.5, eth(ipv4_udp(q)))])
    frames = list(Capture(path))
    assert [f.number for f in frames] == [1, 2] and frames[0].ts == pytest.approx(1_700_000_000.25)

    path.write_bytes(path.read_bytes()[:-10])               # cut the last record short
    cap = Capture(path)
    assert len(list(cap)) == 1 and cap.truncated


def test_pcapng_with_nanosecond_resolution(tmp_path):
    frame = eth(ipv4_udp(build_query(9, "q.example.org")))
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    shb = struct.pack("<II", 0x0A0D0D0A, 12 + len(shb_body)) + shb_body + struct.pack("<I", 12 + len(shb_body))
    opts = struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0)          # if_tsresol = 10^-9
    idb_body = struct.pack("<HHI", LINKTYPE_ETHERNET, 0, 0) + opts
    idb = struct.pack("<II", 1, 12 + len(idb_body)) + idb_body + struct.pack("<I", 12 + len(idb_body))
    ts_ns = 1_764_554_400_123_456_789
    data = frame + b"\x00" * (-len(frame) % 4)
    epb_body = struct.pack("<IIIII", 0, ts_ns >> 32, ts_ns & 0xFFFFFFFF, len(frame), len(frame)) + data
    epb = struct.pack("<II", 6, 12 + len(epb_body)) + epb_body + struct.pack("<I", 12 + len(epb_body))
    path = tmp_path / "t.pcapng"
    path.write_bytes(shb + idb + epb)

    cap = Capture(path)
    frames = list(cap)
    assert cap.format == "pcapng" and len(frames) == 1
    assert frames[0].ts == pytest.approx(ts_ns / 1e9)
    assert parse(extract_dns(frames[0])[0].payload).questions[0].name == "q.example.org"


def test_rejects_non_capture(tmp_path):
    bad = tmp_path / "notes.txt"
    bad.write_text("not a capture")
    with pytest.raises(CaptureError):
        Capture(bad)


def test_vlan_sll_ipv6_and_tcp_layers():
    q = build_query(3, "x.example.net")
    vlan = Frame(1, 0.0, LINKTYPE_ETHERNET, eth(ipv4_udp(q), vlan=20))
    assert extract_dns(vlan)[0].src == "10.0.0.5"

    sll = Frame(2, 0.0, LINKTYPE_LINUX_SLL, b"\x00" * 14 + b"\x08\x00" + ipv4_udp(q))
    assert extract_dns(sll)[0].dst == "10.0.0.2"

    udp = struct.pack("!HHHH", 5555, 53, 8 + len(q), 0) + q
    ip6 = struct.pack("!IHBB16s16s", 0x60000000, len(udp), 17, 64, b"\x20\x01\x0d\xb8" + b"\x00" * 11 + b"\x05",
                      b"\x20\x01\x0d\xb8" + b"\x00" * 11 + b"\x02") + udp
    assert extract_dns(Frame(3, 0.0, LINKTYPE_ETHERNET, eth(ip6, 0x86DD)))[0].src == "2001:db8::5"

    two = struct.pack("!H", len(q)) + q + struct.pack("!H", len(q)) + q   # two messages, one segment
    tcp = struct.pack("!HHIIBBHHH", 50000, 53, 1, 1, 0x50, 0x18, 1000, 0, 0) + two
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, b"\x0a\x00\x00\x05", b"\x0a\x00\x00\x02")
    found = extract_dns(Frame(4, 0.0, LINKTYPE_ETHERNET, eth(ip + tcp)))
    assert len(found) == 2 and found[0].transport == "tcp"

    https = Frame(5, 0.0, LINKTYPE_ETHERNET, eth(ipv4_udp(q, dport=443)))
    assert extract_dns(https) == []


# ------------------------------------------------------------------ scoring

def _queries(names, gap=30.0, qtype="A"):
    out = []
    for i, n in enumerate(names):
        sub, dom = split_domain(n)
        out.append(Query(i + 1, 1000 + i * gap, "10.0.0.9", "10.0.0.2", n, qtype, sub, dom, "udp"))
    return out


def test_few_unique_names_cannot_score_high():
    qs = _queries(["mzxw6ytboi4dmnzrgq2tmmrvgu3a.t.example"] * 20 + ["onxw2zjanrxwo2lo.t.example"] * 20)
    s = score(measure("10.0.0.9", "t.example", qs), Config())
    assert s.score < 20 and any("too few" in r for r in s.reasons)


def test_regular_polling_of_a_few_ordinary_names_stays_low():
    # perfectly regular timing alone (a mail client polling) must not make a domain suspicious
    names = ["www.example.com", "mail.example.com", "api.example.com"] * 30
    s = score(measure("10.0.0.9", "example.com", _queries(names, gap=13.7)), Config())
    assert s.components["regularity"] == 10 and s.score < 5


# ------------------------------------------------------------------ the sample story, end to end

def test_sample_capture_accounting(sample):
    assert sample.capture_format == "pcap" and not sample.truncated
    assert sample.frames == 3516 and len(sample.malformed) == 1
    assert sample.ignored >= 6                              # reverse lookups are skipped


def test_exfiltration_is_critical_and_data_is_recovered(sample):
    f = by_domain(sample, "cloudsync-update.example")
    assert f.id == "DNS-001" and f.severity == "critical" and f.client == "10.20.0.66"
    assert f.techniques == ["T1071.004", "T1048"]
    data = sample.recovered_data[f.id]
    text = data.decode()
    assert text.startswith("# FAKE DATA") and text.count("\n") == 182 and f.recovered["bytes"] == len(data)


def test_txt_beacon_is_high_with_beaconing_reason(sample):
    f = by_domain(sample, "telemetry-sync.example")
    assert f.severity == "high" and f.client == "10.20.0.41" and "command-and-control" in f.title
    assert "T1048" not in f.techniques and f.recovered is None
    assert f.stats.components["regularity"] > 5 and f.stats.answer_bytes_in > 1000
    assert any("beaconing" in r for r in f.stats.reasons)


def test_normal_clients_stay_quiet(sample):
    normal = [g for g in sample.groups if g.client in {f"10.20.0.{h}" for h in range(11, 17)}
              and g.domain != "av-cloud.example"]
    assert normal and max(g.score for g in normal) < 20


def test_allowlist_removes_the_av_false_positive(tmp_path):
    allow = tmp_path / "allow.txt"
    allow.write_text("# vendors we trust\nav-cloud.example   # antivirus reputation lookups\n\n")
    assert load_allowlist(allow) == frozenset({"av-cloud.example"})
    before = {f.domain for f in analyse(SAMPLE).findings}
    after = analyse(SAMPLE, Config(allowlist=load_allowlist(allow)))
    assert "av-cloud.example" in before
    assert {f.domain for f in after.findings} == before - {"av-cloud.example"} and after.allowlisted == 14


# ------------------------------------------------------------------ CLI and reproducibility

def test_cli_outputs_and_fail_on(tmp_path):
    out = tmp_path / "out"
    assert main([str(SAMPLE), "-o", str(out), "--case", "TEST"]) == 0
    report = (out / "report.md").read_text()
    assert "DNS-001" in report and "T1048" in report and "recovered/DNS-001.bin" in report
    data = json.loads((out / "findings.json").read_text())
    assert data["findings"][0]["severity"] == "critical"
    assert (out / "recovered" / "DNS-001.bin").read_bytes().startswith(b"# FAKE DATA")
    assert (out / "domains.csv").read_text().splitlines()[0].startswith("score,client,domain")
    assert main([str(SAMPLE), "-o", str(out), "--fail-on", "critical"]) == 2
    assert main([str(SAMPLE), "-o", str(out), "--min-score", "95", "--fail-on", "low"]) == 0
    assert main([str(tmp_path / "missing.pcap")]) == 1


def test_sample_regenerates_byte_for_byte(tmp_path):
    copy = tmp_path / "again.pcap"
    subprocess.run([sys.executable, str(ROOT / "samples" / "generate_sample.py"), str(copy)], check=True)
    assert copy.read_bytes() == SAMPLE.read_bytes()

"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .detect import SEVERITY_ORDER, Config, analyse, iso_or_none, load_allowlist
from .pcap import CaptureError
from .report import domains_csv, markdown_report, to_json


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dns-tunnel-hunter",
        description="Find DNS tunnelling and DNS exfiltration in a pcap or pcapng capture.",
    )
    p.add_argument("capture", help="pcap or pcapng file")
    p.add_argument("-o", "--out-dir", default="dns-hunt-output", help="folder for report.md, findings.json, domains.csv")
    p.add_argument("--case", default="", help="case name for the report header")
    p.add_argument("--min-score", type=int, default=40, help="report client/domain pairs at or above this score (default 40)")
    p.add_argument("--exfil-bytes", type=int, default=2048, help="estimated bytes in names that add ATT&CK T1048 (default 2048)")
    p.add_argument("--allowlist", help="file of known-good domains, one per line (# comments allowed)")
    p.add_argument("--port", type=int, action="append", help="DNS port to inspect (repeatable, default 53)")
    p.add_argument("--fail-on", choices=list(SEVERITY_ORDER)[1:], default=None,
                   help="exit with code 2 if any finding is at or above this severity (for pipelines)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    src = Path(args.capture)
    if not src.is_file():
        print(f"error: {src} is not a file", file=sys.stderr)
        return 1
    cfg = Config(min_score=args.min_score, exfil_bytes=args.exfil_bytes,
                 allowlist=load_allowlist(args.allowlist),
                 ports=frozenset(args.port) if args.port else Config.ports)
    try:
        result = analyse(src, cfg)
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text(markdown_report(result, args.case), encoding="utf-8")
    (out / "findings.json").write_text(to_json(result), encoding="utf-8")
    (out / "domains.csv").write_text(domains_csv(result), encoding="utf-8")
    if result.recovered_data:
        (out / "recovered").mkdir(exist_ok=True)
        for fid, data in result.recovered_data.items():
            (out / "recovered" / f"{fid}.bin").write_bytes(data)

    print(f"input   {src}  {result.capture_format}  sha256={result.sha256[:16]}...  frames={result.frames}  "
          f"dns={result.dns_messages}  malformed={len(result.malformed)}{'  TRUNCATED' if result.truncated else ''}")
    for f in result.findings:
        print(f"{f.id}  {f.severity:<8}  {f.score:>3}  {iso_or_none(f.stats.first_seen)}  "
              f"{f.client:<12}  {f.domain:<26}  {','.join(f.techniques):<17}  {f.title}")
    if not result.findings:
        print("no findings at or above the minimum score")
    print(f"wrote   {out / 'report.md'}, {out / 'findings.json'}, {out / 'domains.csv'}"
          f"{', ' + str(out / 'recovered') + '/' if result.recovered_data else ''}")

    if args.fail_on and any(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.fail_on] for f in result.findings):
        return 2
    return 0

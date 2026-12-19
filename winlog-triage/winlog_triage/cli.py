"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path

from . import __version__
from .detections import SEVERITY_ORDER, Config, run_all
from .events import load
from .report import markdown_report, timeline_csv, to_json


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="winlog-triage",
        description="Triage a Windows event log export: ATT&CK-mapped findings, a timeline and a report.",
    )
    p.add_argument("input", help="JSON Lines export of Security/System events")
    p.add_argument("-o", "--out-dir", default="triage-output", help="folder for report.md, findings.json, timeline.csv")
    p.add_argument("--case", default="", help="case name to print in the report header")
    p.add_argument("--threshold", type=int, default=5, help="failed logons that count as brute force (default 5)")
    p.add_argument("--window", type=int, default=5, help="brute-force window in minutes (default 5)")
    p.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default=None,
                   help="exit with code 2 if any finding is at or above this severity (for pipelines)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    src = Path(args.input)
    if not src.is_file():
        print(f"error: {src} is not a file", file=sys.stderr)
        return 1

    result = load(src)
    cfg = Config(bruteforce_threshold=args.threshold, bruteforce_window=timedelta(minutes=args.window))
    findings = run_all(result.events, cfg)

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text(markdown_report(result, findings, args.case), encoding="utf-8")
    (out / "findings.json").write_text(to_json(result, findings), encoding="utf-8")
    (out / "timeline.csv").write_text(timeline_csv(result.events, findings), encoding="utf-8")

    print(f"input   {src}  sha256={result.sha256[:16]}...  events={len(result.events)}  rejected={len(result.rejected)}")
    for f in findings:
        print(f"{f.id}  {f.severity:<8}  {f.first_seen:%Y-%m-%d %H:%M:%S}Z  {f.computer:<10}  {f.technique:<10} {f.title}")
    print(f"wrote   {out / 'report.md'}, {out / 'findings.json'}, {out / 'timeline.csv'}")

    if args.fail_on and any(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.fail_on] for f in findings):
        return 2
    return 0

# Security portfolio

[![tests](https://github.com/Kassim20056/security-portfolio/actions/workflows/tests.yml/badge.svg)](https://github.com/Kassim20056/security-portfolio/actions/workflows/tests.yml)

Small, working digital forensics and incident response (DFIR) tools by Kassim Galeb Mahamound,
BSc Computer Science (Digital Forensics) student at Asia Pacific University.

Each project is self-contained, with its own README, sample data, tests and sample output. Most live as folders in this repo; larger ones have their own repo, linked in the table.
Every tool runs offline on Python 3.10+ with no third-party dependencies, works only on synthetic or
public sample data, and is built for defenders.

| Project | What it does | Skills shown | Tests |
|---|---|---|---|
| [winlog-triage](winlog-triage/) | Triages Windows Security and System event logs: brute force and password spraying, the logon that got in, encoded PowerShell, new admin accounts, persistence and log clearing, mapped to MITRE ATT&CK with a timeline and an evidence-cited report. | Windows event log forensics, ATT&CK mapping, timeline analysis, evidence integrity (SHA-256) | 18 |
| [dns-tunnel-hunter](dns-tunnel-hunter/) | Finds DNS tunnelling and DNS data exfiltration in a packet capture, scores each client and domain pair with an explainable 0 to 100 score, and reassembles the stolen data from the query names. | Network forensics, pcap parsing, entropy and behavioural detection, data recovery | 24 |
| [browser-history-forensics](https://github.com/Kassim20056/browser-history-forensics) (own repo) | Turns a Chrome, Edge, Brave or Opera History file into one timeline of visits, downloads and searches, and ranks leads with readable reasons: look-alike phishing domains, executables from bare IPs, double extensions, paste and file-sharing sites, and searches for disabling antivirus or clearing logs. | Browser forensics, SQLite artefacts, WebKit timestamps, phishing domain detection | 15 |

## Running any project

```bash
git clone https://github.com/Kassim20056/security-portfolio.git
cd security-portfolio/<project>    # or clone a project's own repo
pip install pytest   # only needed for the tests
pytest -q
```

Each project's README has a quick start, a walkthrough of its sample case and the design decisions behind it.

## Responsible use

These are defensive tools for analysing data you are authorised to examine. All bundled data is
synthetic, and IP addresses come from documentation ranges. Real evidence never belongs in this repository.

## License

MIT, see [LICENSE](LICENSE). Each project also carries its own copy.

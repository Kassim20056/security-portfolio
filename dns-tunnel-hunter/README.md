# dns-tunnel-hunter

[![tests](https://github.com/Kassim20056/security-portfolio/actions/workflows/tests.yml/badge.svg)](https://github.com/Kassim20056/security-portfolio/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![deps](https://img.shields.io/badge/dependencies-none-brightgreen)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

Find DNS tunnelling and DNS data exfiltration in a packet capture.
Point it at a `.pcap` or `.pcapng` file and it scores every *client → domain* pair from 0 to 100,
explains each score in plain words, maps findings to MITRE ATT&CK, and, when the stolen data is
still readable, **reassembles and decodes it** from the query names.

## The problem

DNS is allowed out of almost every network, and few teams inspect it. That makes it a favourite
covert channel: malware hides data in the names it looks up
(`aGVsbG8gd29ybGQ.c2.attacker.example`) and receives commands in the answers. Tools such as
iodine, dnscat2 and DNSExfiltrator do exactly this, and so do real intrusions
(for example OilRig's DNS backdoors).

The traffic is easy to miss because every single query looks harmless. The tunnel only shows
up when you look at the *pattern* across many queries from one machine to one domain.
That is what this tool measures.

## What it looks for

Queries are grouped by **(client IP, registered domain)**. Each group is scored on eight
signals. Each signal is worth a fixed number of points, so every score can be explained line by line.

| Signal | Points | Why it matters |
|---|---|---|
| Entropy | 18 | Encoded data looks random: about 4.5 bits per character versus about 3 for real hostnames. |
| Length | 12 | Tunnels pack data into long names; ordinary hostnames are short. |
| Unique names | 15 | Each chunk of data needs a new name, so a tunnel produces hundreds of unique subdomains. |
| Encoding | 18 | Labels that look like hex, base32 or base64. |
| Record type | 10 | TXT, NULL, ANY, CNAME and MX carry bigger answers and are rare from workstations. |
| Rate | 10 | Bulk exfiltration sends many queries per minute to one domain. |
| Uniqueness | 7 | Normal clients repeat names (and cache them); tunnels almost never repeat. |
| Regularity | 10 | Command-and-control beacons check in on a timer, so the gaps between queries barely vary. |

Two guards keep noise down: a group with fewer than 5 unique subdomains cannot carry meaningful
data, so its score is cut to a quarter; fewer than 10 queries halves it.
Reverse lookups (`in-addr.arpa`, `ip6.arpa`) and `.local` names are skipped.

| Score | Severity | ATT&CK |
|---|---|---|
| 80 to 100 | critical | Always [T1071.004](https://attack.mitre.org/techniques/T1071/004/) Application Layer Protocol: DNS |
| 60 to 79 | high | Plus [T1048](https://attack.mitre.org/techniques/T1048/) Exfiltration Over Alternative Protocol when ≥ 2 KB of encoded data left in the names |
| 40 to 59 | medium | |
| 20 to 39 | low (in `domains.csv` only) | |

## How it works

```mermaid
flowchart LR
    A[pcap / pcapng] --> B[SHA-256 the evidence]
    B --> C[Read frames<br/>Ethernet, VLAN, SLL, raw IP]
    C --> D[IPv4 / IPv6<br/>UDP and TCP port 53]
    D --> E[Strict DNS parser<br/>malformed counted, not fatal]
    E --> F[Group by client + domain<br/>8 scored signals]
    F --> G[report.md]
    F --> H[findings.json]
    F --> I[domains.csv<br/>every pair, every score]
    F --> J[recovered/*.bin<br/>decoded exfil data]
```

1. **Evidence integrity first.** The capture is hashed before it is parsed, and the hash is printed in every report.
2. **Its own capture and DNS parsers.** No scapy or dpkt: classic pcap (both byte orders, micro and
   nanosecond timestamps) and pcapng (including `if_tsresol`) are read directly. DNS name compression is
   followed with a hop limit, names over 255 bytes are refused, and anything malformed is counted with its
   frame number instead of crashing the run. A fuzz test throws 3,000 random buffers at the parser.
3. **Measure and score** each client/domain pair ([`dns_tunnel_hunter/detect.py`](dns_tunnel_hunter/detect.py)).
   The registered domain is found with a built-in list of two-level suffixes, so `apspace.apu.edu.my`
   groups under `apu.edu.my`, not `edu.my`.
4. **Recover the data.** For high-scoring groups the tool drops labels that repeat (session IDs, markers),
   joins the rest in time order and decodes them. It keeps the result only if it is mostly readable text,
   so random C2 identifiers never produce a fake "recovery".

## Quick start

No dependencies beyond Python 3.10+.

```bash
git clone https://github.com/Kassim20056/security-portfolio.git
cd security-portfolio/dns-tunnel-hunter
python -m dns_tunnel_hunter samples/dns_tunnel_story.pcap -o hunt-output --case DEMO-2026-002
```

Options:

```text
-o, --out-dir      folder for report.md, findings.json, domains.csv, recovered/ (default dns-hunt-output)
--case             case name for the report header
--min-score N      report client/domain pairs scoring at least N (default 40)
--exfil-bytes N    encoded bytes in names that add ATT&CK T1048 (default 2048)
--allowlist FILE   known-good domains, one per line (see samples/allowlist.example.txt)
--port N           extra DNS port to inspect, repeatable (default 53)
--fail-on LEVEL    exit with code 2 if any finding is at or above LEVEL (for pipelines)
```

To capture DNS on a live host, see [`scripts/capture_dns.sh`](scripts/capture_dns.sh)
(tcpdump on Linux, `pktmon` on Windows).

## Sample output

The repo ships a synthetic hour of office DNS, [`samples/dns_tunnel_story.pcap`](samples/dns_tunnel_story.pcap),
built by [`samples/generate_sample.py`](samples/generate_sample.py) (3,516 frames, regenerates byte for byte).
All addresses are private or documentation ranges, attacker domains use the reserved `.example`
top-level domain, and the "stolen" file is fake. The capture contains:

- six workstations browsing normally, an IPv6 laptop, a DNS-over-TCP query and reverse lookups: **must stay quiet**
- an antivirus product looking up file hashes: **a realistic false positive**
- a C2 implant beaconing every ~30 s with TXT queries and receiving base64 commands
- a host leaking a customer list as base32 in 350 queries over four minutes
- one malformed DNS packet: **must be counted, not crash the tool**

```text
$ python -m dns_tunnel_hunter samples/dns_tunnel_story.pcap -o hunt-output --case DEMO-2026-002
input   samples/dns_tunnel_story.pcap  pcap  sha256=ed1862af4f7b3773...  frames=3516  dns=3515  malformed=1
DNS-001  critical   83  2026-12-01 02:31:00Z  10.20.0.66    cloudsync-update.example    T1071.004,T1048    Likely data exfiltration over DNS to cloudsync-update.example
DNS-002  high       65  2026-12-01 02:00:30Z  10.20.0.41    telemetry-sync.example      T1071.004          Likely DNS command-and-control channel via telemetry-sync.example
DNS-003  medium     50  2026-12-01 02:05:14Z  10.20.0.12    av-cloud.example            T1071.004          Suspected DNS tunnelling to av-cloud.example
wrote   hunt-output/report.md, hunt-output/findings.json, hunt-output/domains.csv, hunt-output/recovered/
```

Every normal workstation scores **3 or less**. From the generated report
([full report](docs/sample-report.md), [JSON](docs/sample-findings.json), [all scores](docs/sample-domains.csv)):

> **DNS-001. Likely data exfiltration over DNS to cloudsync-update.example (critical, 83/100)**
> - 350 unique subdomains under cloudsync-update.example from one client
> - average subdomain length 55 characters (ordinary hostnames are under 15)
> - subdomain entropy 4.47 bits per character (random-looking)
> - 99% of subdomains look base32-encoded
> - 88 queries per minute to one domain
> - about 10,833 bytes of encoded data carried out in query names
>
> **Recovered data.** Joining and base32-decoding the query names gives 10,927 bytes, saved as `recovered/DNS-001.bin`:
> ```text
> # FAKE DATA - synthetic sample for dns-tunnel-hunter
> customer_id,full_name,email,city,card_last4
> C10001,Hodan Ahmed,hodan.ahmed1@example.com,Demo City,2923
> ```

> **DNS-002. Likely DNS command-and-control channel via telemetry-sync.example (high, 65/100)**
> - 100% of queries ask for TXT records, unusual for a workstation
> - a query every 30 s with little jitter (timing variation 0.06): beaconing
> - 1,427 bytes returned in TXT/NULL answers (commands or downloads)

**About DNS-003.** Antivirus and reputation services really do put file hashes into DNS names, and
the tool reports that as **medium**, not hidden. It scores lower than the real attacks because it
has few names, no rate and no rhythm. Once an analyst confirms it, one line in an allowlist file
removes it (`--allowlist samples/allowlist.example.txt`). Showing the false positive is deliberate:
detection is about separating the routine from the malicious, not pretending the routine does not exist.

## Design decisions worth knowing

- **Findings are leads, not verdicts.** Each finding lists its frame numbers so it can be checked in
  Wireshark with `frame.number == N`.
- **Score by behaviour per client, not per query.** One random-looking lookup proves nothing; hundreds
  from one machine to one domain do. Grouping by client also tells responders which host to isolate.
- **Explainable over clever.** A fixed-weight score is less fashionable than a machine-learning model,
  but every point can be traced to a measurement, which is what a report for a manager or a court needs.
- **Fail safe on hostile input.** Captures from incidents are often damaged or crafted. Truncated files
  stop cleanly and are flagged; malformed DNS is counted with frame numbers; the parser is fuzz-tested.
- **No dependencies.** Standard library only, so it runs on an offline forensic workstation.

## Tests

```bash
pip install pytest
pytest -q
```

24 tests cover entropy, domain splitting with two-level suffixes, hex/base32/base64 detection (and
ordinary words not matching), DNS compression, looping pointers and truncation, a 3,000-case fuzz test,
pcap round trip and truncated files, pcapng with nanosecond timestamps, VLAN, Linux SLL, IPv6 and
DNS over TCP, the low-volume and regular-polling guards, the full sample story (exfiltration critical with
the file recovered, beacon high, normal hosts quiet), the allowlist, the CLI outputs and `--fail-on`,
and byte-for-byte regeneration of the sample capture.

## Limitations and next steps

- TCP DNS messages split across segments are not reassembled; DNS over HTTPS (DoH) and DNS over TLS are
  encrypted and invisible here by design. Hunting DoH needs TLS/SNI or endpoint telemetry instead.
- The suffix list is a short built-in stand-in for the full Public Suffix List.
- Scores are per capture. A long-term baseline per client (normal names per hour) would cut noise on busy networks.
- Next: read Zeek `dns.log` and Sysmon event 22 as inputs, and export findings as Sigma or Suricata rules.

## Responsible use

A defensive tool for traffic you are authorised to analyse. The bundled capture is synthetic.
Do not commit real captures to a public repository: `.gitignore` excludes `.pcap` and `.pcapng` outside `samples/`.

## License

MIT, see [LICENSE](LICENSE).

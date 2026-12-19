#!/usr/bin/env bash
# Capture only DNS traffic to a pcap for dns-tunnel-hunter, then hash it for your case notes.
# Usage: sudo ./scripts/capture_dns.sh <interface> <seconds> <output.pcap>
# Windows equivalent (elevated):  pktmon filter add -p 53 ; pktmon start --capture --pkt-size 0
#                                  pktmon stop ; pktmon etl2pcap PktMon.etl -o dns.pcapng
set -euo pipefail
iface="${1:?interface, e.g. eth0}"; seconds="${2:?seconds to capture}"; out="${3:?output .pcap}"
timeout "$seconds" tcpdump -i "$iface" -s 0 -w "$out" 'port 53' || true
sha256sum "$out"

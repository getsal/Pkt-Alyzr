# ADR 0002: scapy streaming reader, per-segment analysis, no TCP reassembly

- Status: accepted (2026-12-01)

## Context
The tool must read pcap and pcapng, run without Wireshark installed, and stay small (MVP first).

## Decision
- Use scapy `PcapReader` (streaming, auto-detects pcap/pcapng). Validate magic bytes before parsing so
  non-capture files fail with a clear message and a non-zero exit code.
- Decode each TCP/UDP payload independently. TCP retransmissions (same direction, sequence number and
  length) are counted in packet/byte totals but not decoded twice, matching tshark. One-byte TCP
  keep-alives are not treated as application payload.
- No TCP stream reassembly / IP defragmentation in the MVP.

## Consequences
- Throughput is about 8k packets/s on an Apple-silicon laptop (2.27 M packets ~ 5 min). Acceptable for
  the assignment captures; tshark/pyshark or dpkt would be options if speed becomes a problem.
- Large PDUs (e.g. S7 block downloads) split across segments can be missed; this is listed in the report's
  `limitations` section.

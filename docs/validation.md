# Validation record: this tool vs tshark / capinfos

## 1. Method

- Reference tools: TShark (Wireshark) 4.6.10 and the bundled capinfos.
  NetworkMiner, Malcolm and GRASSMARLIN were not used (the assignment accepts Wireshark/tshark as the reference, and tshark is reproducible on a macOS command line).
- Automated comparison: `scripts/validate_tshark.py` (`uv run python scripts/validate_tshark.py <pcap...>`).
  The raw comparison tables are written to `out/validation_raw.md` (not tracked by git).
- Compared items (per capture)

| Item | tshark side | Pkt-Alyzr |
|---|---|---|
| Packet count, total bytes, duration | `capinfos -c -d -u` | `capture.observed` |
| Number of IPv4 conversations and packets/bytes of each | `-z conv,ip` | `ip_conversations` |
| Number of TCP / UDP conversations and packets/bytes of each | `-z conv,tcp` / `-z conv,udp` | `flows` |
| Number of IPv4 endpoints and packets/bytes | `-z endpoints,ip` | `ip_conversations` aggregated by IP |
| Device list | `-z endpoints,ip` | `devices` (multicast, broadcast, ... excluded) |
| TCP client (SYN sender) | `-Y "tcp.flags.syn==1 && tcp.flags.ack==0"` | `flows[].inferences.client` |
| Industrial requester → responder pairs | per-protocol filter (below) | requests in `flows[].observed.operations` |
| Frames per protocol | `-z io,phs` | `signature_packet_counts` (payload signature matches) |

Request PDU filters: Modbus `mbtcp && _ws.col.info contains "Query"`, S7comm `s7comm.header.rosctr == 1`, DNP3 `dnp3.al.func < 129`,
EtherNet/IP `cip.rr == 0`, IEC 104 `iec60870_asdu.causetx == 6`, BACnet `bacapp.type == 0 || bvlc.function == 0x05 || (bacapp.unconfirmed_service == 8 && bvlc.function != 0x04)`.

tshark prints large byte counts rounded (e.g. `12 kB`); those were compared with the same unit and precision (tshark truncates).

## 2. Captures

Development captures were downloaded from https://github.com/automayt/ICS-pcap (the Git LFS sha256 values were checked) and kept in `pcaps/` (not tracked by git).
For IT protocols, SampleCaptures of the Wireshark Wiki (dhcp.pcap, dns.cap) were also used.
**File and folder names are never used as analysis input** (checked by the test `test_filename_does_not_influence_protocol`).

| PCAP | Main content | Packets |
|---|---|---:|
| Modbus.pcap | Modbus/TCP polling | 102 |
| MODBUS-TestDataPart1.pcap | Modbus/TCP, various function codes, exception responses | 118 |
| 4-S7comm-Download-DB1-with-password-request.pcap | S7comm download, password | 82 |
| s7comm_reading_setting_plc_time.pcap | S7comm read/set clock, SZL | 55 |
| s7-1200-hmi.pcap | S7comm-plus (S7-1200 HMI) | 79 |
| DNP3-TestDataPart1.pcap | DNP3, various function codes | 181 |
| CL5000EIP-Software-Download.pcap | EtherNet/IP / CIP, STP/LLDP | 972 |
| iec104.pcap | IEC 60870-5-104 | 105 |
| BACnet-BBMD-on-same-subnet.pcap | BACnet/IP, BBMD forwarding | 14 |
| dhcp.pcap / dns.cap | DHCP / DNS | 4 / 38 |
| Mystery3.pcap (assignment) | S7comm + IT, close to a real environment | 246,137 |

## 3. Final results (2026-12-01)

| PCAP | checks | diffs | Differing item |
|---|---:|---:|---|
| BACnet-BBMD-on-same-subnet.pcap | 15 | 0 | - |
| DNP3-TestDataPart1.pcap | 15 | 0 | - |
| CL5000EIP-Software-Download.pcap | 17 | 0 | - |
| iec104.pcap | 15 | 0 | - |
| dhcp.pcap | 14 | 0 | - |
| dns.cap | 14 | 0 | - |
| Modbus.pcap | 15 | 0 | - |
| MODBUS-TestDataPart1.pcap | 15 | 1 | frames: mbtcp (34 vs 44, explained, see D8) |
| 4-S7comm-Download-DB1-with-password-request.pcap | 16 | 0 | - |
| s7-1200-hmi.pcap | 14 | 0 | - |
| s7comm_reading_setting_plc_time.pcap | 17 | 0 | - |
| Mystery3.pcap | 18 | 0 | - |

Main values of Mystery3.pcap that all match: packets 246,137 / bytes 21,772,866 / TCP conversations 7,292 / UDP conversations 2,525 / IPv4 endpoints 12 / SYN clients 7,193 / s7comm frames 47,464 / dns 27,546 / arp 4,389.

Intentional difference in the device count: tshark endpoints include broadcast (192.168.0.255, 255.255.255.255) and 0.0.0.0, while this tool counts only unicast addresses as devices (BACnet: 5 vs 4, dhcp: 4 vs 2).

## 4. Differences found, causes, fixes and re-checks

| # | Difference | Cause | Fix | Re-check |
|---|---|---|---|---|
| D1 | BACnet: two i-Am frames of 192.168.0.18 were "port-only", bvlc 12/14 | scapy's `bytes(udp.payload)` includes Ethernet padding, so it did not match the BVLC length | Cut the payload using the IP/UDP length fields (`dissect._l4_payload`) | bvlc 14/14 match |
| D2 | BACnet: the BBMD (192.168.0.24) reported another device's ID as its own | The origin of Forwarded-NPDU was not considered | Record the original source of Forwarded-NPDU in `forwarded_from`; do not use it for identity or direction | Role is PLC (medium) + alternative Network Device (BBMD) |
| D3 | s7-1200-hmi: frame by frame, many frames were COTP/S7comm-plus only in this tool (7, 10, 14, 16, ...) | TCP retransmissions (double capture) were decoded every time; tshark does not decode them | Segments with the same direction, seq and length are treated as retransmissions and not decoded (still counted in packets/bytes) | cotp 38/38 match, conversations still match |
| D4 | DNP3: bytes of endpoint 10.0.0.3 differed | The validation script could not read the `12 kB` notation (not an application problem) | Compare unit notation with the same precision | Match |
| D5 | S7 download: cotp 47 vs 30 | The validation script counted only the representative protocol of each flow, not the COTP-only frames | Added `signature_packet_counts` to the report | 47/47 match |
| D6 | S7 download: the PLC→PG requester pair was missing | Operations in the report were cut at the top 20 | Raised to the top 50 | Same two pairs as tshark (in an S7 download the PLC sends "Download Block" jobs, as the protocol specifies; a note was added to the report) |
| D7 | BACnet: requester pairs differed | Definition difference (the tshark filter had only confirmed requests; this tool also treats who-Is / Register-FD as requests) | Aligned the validation filter with the same definition | Match |
| D8 | MODBUS-TestDataPart1: mbtcp 34 vs 44 (**not resolved, explained**) | Frames 91–109 belong to a connection where 10.0.0.8:502 sent the SYN. tshark takes the SYN/ACK side (4446) as the "server port", does not call the Modbus dissector and treats it as `data`. The payload is valid MBAP (exception response FC 0x81) | No application change needed (correctly detected by signature). `tshark -d tcp.port==4446,mbtcp` decodes it as Modbus exception responses | Recorded as a result of tshark's port-based dispatch |
| D9 | Mystery3: about 5,000 "payload does not match the S7 signature" hints | One-byte TCP keep-alives were treated as application data | Exclude one-byte ACK segments (not matching the application) as keep-alives; aggregate hints per client × server | Down to 4 hints, conversation values still match tshark |
| D10 | Mystery3: ICMP shown as "(port-only)" | Display logic error | ICMP etc. are confirmed by the IP protocol number | Fixed |
| D11 | dns.cap: IPs appearing only in DNS answers (no traffic) were counted as devices | Endpoints were created from name resolution results | Hostnames are attached only to IPs seen in traffic; the others go to `name_resolutions_not_in_traffic` | Devices 8→4, matches endpoints |
| D12 | dhcp.pcap: DHCP client/server unknown | Ports 67/68 are both well-known, so they cannot decide | Direction from the BOOTP op (1 = request, 2 = reply) | 192.168.0.1 = DHCP server |

## 5. Differences that were not fixed

- D8 (tshark's port-based dispatch). The application is considered correct, so it is not changed.

## 6. Not validated

- OPC UA: no development capture was obtained; only unit tests with synthetic payloads (HEL endpoint URL extraction).
- HTTP / TLS (SNI) / NBNS / SSH: no matching capture obtained; unit tests only (HTTP, TLS).
- IPv6: the comparison script covers IPv4 conversations/endpoints only. Not validated on captures with IPv6 traffic.
- Correctness of role inference (PLC/HMI/EWS ...): tshark does not infer roles, so this cannot be compared automatically. For development captures the publisher's description
  (e.g. CL5000EIP-Software-Download is a software download) was used **only as the expected value during validation**,
  and it was checked by eye that the conclusions (program transfer from the EWS to the PLC, responding PLC) are consistent (not used as analysis input).
- MAC vendors: the bundled OUI table was extracted from tshark's manuf database, so this is not an independent check.
- The periodic polling thresholds (60 % or more within ±25 % of the median) are empirical and were not compared with ground truth.
- The miss rate of split PDUs that need TCP reassembly (large S7 block transfers etc.) was not measured.

## 7. Comparison on the Mystery captures (assignment, real-environment scale)

Results of `scripts/validate_tshark.py` with the final code (after the flow splitting fix):

| PCAP | packets | checks | diffs | Main matching values |
|---|---:|---:|---:|---|
| Mystery3.pcap | 246,137 | 18 | 0 | All items match (TCP conversations 7,292, UDP 2,525, s7comm 47,464, ...) |
| Mystery2.pcap | 1,253,100 | 23 | 8 | packets/bytes/duration, 122 IPv4 conversations and 47 endpoints, 8,154 UDP conversations, Modbus/S7 requester pairs, mbtcp 19 and arp 16,989 match |
| Mystery1.pcap | 2,274,747 | 28 | 12 | packets/bytes/duration, IPv4 conversations and endpoints, UDP conversations, S7/DNP3 requester pairs match |

### 7.1 Differences, causes, fixes and re-checks

| # | Difference | Cause | Fix / decision | Re-check |
|---|---|---|---|---|
| D13 | Mystery2: 112,871 TCP conversations vs 127,061 tshark rows, pkts/bytes differ in 14,050 | Scanners reused source ports, so one 4-tuple carried several connections. tshark separates them by `tcp.stream` | A **SYN with a new ISN** on an existing flow now starts a new flow (`analyzer.add_packet`, test `test_port_reuse_creates_separate_flows`) | 127,056 vs 127,061, mismatches down to 5 |
| D14 | Remaining TCP conversation differences (Mystery2: 5 / Mystery1: 934,905 vs 933,891, 235 mismatches) and SYN client differences (10 / 34) | tshark also splits streams on other conditions (reuse after FIN/RST, large sequence jumps). This tool splits only on a SYN with a new ISN | **Not resolved** (about 0.1 % in total; judged to have little effect on roles and hints) | — |
| D15 | frames: cotp / s7comm (Mystery2: +15 / +12, Mystery1: +104 / +6) | This tool excludes only segments with the same direction, seq and length as retransmissions. tshark also treats partial overlaps and reordering as retransmissions and does not call the dissector | **Not resolved** (0.01–0.1 %) | — |
| D16 | frames: http (ours +96 / +302), tls (ours −196 / −184) | After TCP reassembly tshark counts HTTP on the **last segment** and also counts TLS records spanning several segments. This tool only checks the header in the first segment (ADR 0002) | Recorded as a design difference (no reassembly) | Frame-by-frame comparison confirmed the differing frames are neighbouring segments of the same stream |
| D17 | frames: dns (Mystery2: 95,504 vs 95,503). Frame by frame, tshark alone marks about 9,500 frames as dns (`-Y dns`) | tshark also counts DNS headers embedded in ICMP Destination Unreachable as `dns`. This tool does not parse inside ICMP | Recorded as a definition difference | Top-level phs counts almost match |
| D18 | Mystery1: a Modbus requester pair (192.168.2.137 → 192.168.88.50) only in tshark | A scanner sent MBAP with **function code 0** (undefined). tshark accepts it as a Query with "Unknown function (0)"; this tool rejects the invalid code (strict signature) | As designed. The pair is still visible here through the exception responses of .50 | — |
| D19 | Mystery1: an EtherNet/IP requester pair only in this tool, enip 5 vs 2 frames | The filter `cip.rr == 0` counts only CIP requests, while this traffic is ENIP ListIdentity (encapsulation layer, no CIP). The enip frame difference is TCP-split ENIP | Recorded as definition difference / no reassembly | — |
| D20 | Mystery1: mbtcp 99,554 vs 99,451, dnp3 38 vs 32 | This tool rejects PDUs with invalid function codes or inconsistent lengths sent by scanners/fuzzers; tshark accepts them or counts them as malformed | As designed (strict signatures) | — |

### 7.2 Performance (reference)

| PCAP | Run time | Peak RSS |
|---|---:|---:|
| Mystery3 (246 thousand packets, 9,819 flows) | 29 s | 0.15 GB |
| Mystery2 (1.25 million packets, about 127 thousand flows) | 142 s | 0.86 GB |
| Mystery1 (2.27 million packets, about 930 thousand flows) | 279 s | 5.1 GB |

Memory grows with the number of flows (counters and sets per flow). Captures containing large scans need several GB.

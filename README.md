<div align="center">
  <img src="img/logo.png" alt="Pkt-Alyzr logo" width="240" />
  <h1>Pkt-Alyzr</h1>
  <p><strong>Evidence-based packet analysis for IT and ICS/OT networks.</strong></p>
  <p>Inspect traffic. Discover devices. Understand networks.</p>
 <p align="center">
  <a href="https://github.com/getsal/Pkt-Alyzr/stargazers"><img src="https://img.shields.io/github/stars/getsal/Pkt-Alyzr" alt="Stars" /></a>
  <a href="https://github.com/getsal/Pkt-Alyzr/issues"><img src="https://img.shields.io/github/issues/getsal/Pkt-Alyzr" alt="Issues" /></a>
  <img src="https://img.shields.io/badge/Python-3.12-blue" alt="Python" />
  <img src="https://img.shields.io/badge/interface-CLI%20%2F%20TUI-0891b2" alt="Interface" />
</p>
  <p><a href="#quick-start">Quick Start</a> · <a href="#supported-protocols">Protocols</a> · <a href="#tests-and-validation">Validation</a> · <a href="https://github.com/getsal/Pkt-Alyzr/issues">Report an issue</a></p>
</div>

![Pkt-Alyzr analysis interface](img/img-10.png)

## Overview

Pkt-Alyzr is an offline packet capture analyzer with a command-line interface and an interactive terminal UI. It reads PCAP and PCAPNG files to identify devices, protocols, communication relationships and likely device roles, with evidence for its conclusions.

Designed for general network analysis with particular attention to industrial control systems (ICS) and operational technology (OT), it recognizes industrial protocols from packet contents and helps analysts investigate unfamiliar networks. It is a triage and reporting tool, not a full protocol dissector or a replacement for detailed packet inspection in Wireshark.

## Features

- Capture summary: file, start/end/duration, packets, bytes, device count, detected protocols.
- Device inventory: IP, MAC, MAC vendor (bundled OUI table), hostnames (DNS answers, DHCP option 12,
  NBNS, HTTP Host, TLS SNI — each with its source), server ports, protocols and the device's role in
  them, sent/received packets and bytes, first/last seen, peers, **inferred role + confidence + evidence**.
- Communications: per flow (5-tuple) and grouped by client → server:port; protocol, packets/bytes,
  first/last seen, client/server and requester/responder inference with evidence.
- Industrial protocol details (observed): Modbus function codes and unit IDs, S7 ROSCTR/function and
  SZL IDs, CIP service codes and object paths, DNP3 function codes and link addresses, IEC 104 type IDs
  and causes of transmission, BACnet services and object identifiers, OPC UA endpoint URL; device
  identity strings (Modbus Device ID, CIP Identity, S7 SZL module strings, BACnet device instance);
  error/exception responses.
- Suspicious-activity hints (inferences): write / control / program-transfer / password / clock-set
  operations, error responses, infrequent requesters, ICS protocols on non-standard ports, payloads that
  do not match the protocol on its port, repeated empty connections, port scans, host/ICMP sweeps,
  remote-access/VPN services, internal hosts talking to public IP addresses, ARP conflicts.
- Extra observed context: DNS query names and response codes, DHCP message types, ICMP types per flow.
- Communication matrix (host × host packets/bytes) and a Mermaid graph in the Markdown report.
- Output: terminal summary, JSON (`--json`) and Markdown (`--md`). Every report separates
  **`observed`** (read from packets), **`derived`** (aggregations / lookups) and **`inferences`**
  (rules, always with `confidence` and `evidence`; `Unknown` when evidence is insufficient).

## Quick start

Requires [uv](https://docs.astral.sh/uv/). Python 3.12 is pinned in `.python-version`.

```sh
git clone https://github.com/getsal/Pkt-Alyzr.git && cd Pkt-Alyzr
uv sync            # creates .venv with scapy and Textual
uv run pkt-alz --help
```

To install the command on your PATH instead: `uv tool install git+https://github.com/getsal/Pkt-Alyzr`.

Launch the TUI with `uv run pkt-alz`, or analyze a capture with `uv run pkt-alz analyze capture.pcap`.

## Interactive terminal UI

```sh
uv run pkt-alz
uv run pkt-alz tui capture.pcap
```

An interactive terminal at least 100 columns wide is recommended. Open captures from the file tree, enter a path directly, or select a recent file (`~/.config/pkt-alz/recent.json`). The browser filters for `.pcap`, `.pcapng` and `.cap` files.

![Start screen](img/img-1.png)

### Analysis progress

The worker thread reports packet counts, bytes, elapsed time and file read progress. Press `Esc` to cancel. Four loading animations are available, selected randomly or fixed in `loading.toml`.

| Animation 1 | Animation 2 |
|---|---|
| ![Loading animation 1](img/Ascii-anime1.gif) | ![Loading animation 2](img/Ascii-anime2.gif) |
| ![Loading animation 4](img/Ascii-anime4.gif) | ![Loading animation 3](img/Ascii-anime3.gif) |

### Results and navigation

Six tabs provide capture summaries, device inventory, flows, protocols, communication matrices and suspicious-activity hints. A detail pane shows evidence for the selected row. Compact headers keep the tables readable; full descriptions appear in the detail pane.

![Analysis results](img/img-8.png)

<details>
<summary>More interface screenshots</summary>

![Analysis view 7](img/img-7.png)

![Analysis view 6](img/img-6.png)

![Analysis view 2](img/img-2.png)

</details>

| Key | Action |
|---|---|
| `o` | open another file (on the start screen: jump to the path box) |
| `e` | export JSON / Markdown (asks for the paths; confirms before overwriting) |
| `Tab` / `Shift+Tab`, `1`–`6` | switch tabs |
| `/` | filter the current table (all words must match; `Enter` back to table, `Esc` clear) |
| `s` / `r`, header click | sort by next column / reverse / sort by that column |
| `d` | move focus to the detail pane and back |
| `Esc` | cancel analysis / close dialog |
| `?` / `q` | help / quit |

Limits: each table shows at most 500 rows (filter or sort to reach the rest); the Flows tab and the export
use the default report selection (not `--all-flows`); the matrix has columns for the 25 busiest receivers.
Large captures: on a 200 MB / 2.3 M-packet capture (about 5 GB of memory) analysis took a little over five
minutes in the TUI; keys kept responding, with occasional pauses of up to about 1.4 s. `Esc` returns to the
start screen at once; during the report-building step the worker may take some seconds longer to stop.

The title, its colours and the waiting animations are plain files you can replace or edit:
[docs/tui_assets.md](docs/tui_assets.md).

## CLI usage

```sh
uv run pkt-alz analyze capture.pcap --json report.json --md report.md
uv run pkt-alz analyze capture.pcap --all-flows --json full.json
```

| Option | Meaning |
|---|---|
| `--json OUT` | Write structured JSON, including devices, selected flows, groups and matrix. |
| `--md OUT` | Write Markdown; by default up to 300 groups and 100 individual flows. |
| `--top N` | Control rows per terminal summary table (default 10); Markdown rendering also uses this value when supplied. |
| `--all-flows` | Remove JSON flow/group caps. Markdown still applies its own row limits in the audited public revision. |
| `-q`, `--quiet` | Suppress the terminal summary. |

Default JSON limits are 2,000 flows and 5,000 groups. Payload-confirmed industrial flows are prioritized, but remain subject to the flow cap. Omitted traffic is summarized in `flow_summary`.

Exit codes: `0` success; `2` invalid arguments/path or directory; `3` permission denied; `4` invalid or empty capture; `5` corrupted capture/no readable packets; `6` output write failure; `1` unexpected error. Errors are reported on stderr. A partially truncated capture can be analyzed up to the damaged record with a warning.

## Evidence-based analysis

| Label | Meaning | Examples |
|---|---|---|
| `[O]` Observed | Information read from packet contents or headers | IP/MAC addresses, ports, protocol function codes |
| `[D]` Derived | Aggregations, lookups or protocol classification | Statistics, MAC vendor, protocol identification |
| `[I]` Inference | Rule-based interpretation, with confidence and evidence | Client/server direction, device roles, suspicious activity |

Protocol status is `ok` for payload-confirmed identification, `port?` for port-only candidates and `?` for unidentified traffic. The report uses the full status wording. Inferences are not proof of an attack or authorization status; insufficient evidence yields `Unknown`.

## Supported protocols

Protocols are identified from payload signatures or validated packet/header structures, never from file or folder names. A flow whose
payload does not match any signature but uses a registered port is reported as
`suspected (port-only)` and given less weight.

| Protocol | Signature checked | Direction (request/response) |
|---|---|---|
| Modbus/TCP | MBAP: protocol id 0, length = rest of ADU (multiple ADUs per segment), valid function code | TCP/502 side; exception bit 0x80 |
| S7comm | TPKT `03 00` + length, valid COTP header, DT TPDU with protocol id `0x32` | ROSCTR (1 Job = request, 2/3 Ack = response, 7 Userdata method/type) |
| S7comm-plus | as above with protocol id `0x72` (detected, not decoded) | TCP/102 side |
| COTP (ISO-on-TCP) | TPKT + COTP CR/CC/DT without S7 payload | CR = request, CC = response |
| EtherNet/IP / CIP | ENIP encapsulation: known command (0x0065, 0x006F, 0x0070, 0x0063, …), length = payload; CPF items; CIP I/O on UDP/2222 | CIP service bit 0x80; ListIdentity empty = request |
| DNP3 | `05 64` start, length, **valid header CRC** | application function code (≥129 = response) / DIR bit |
| IEC 60870-5-104 | `68` + APDU length, valid I/S/U control field; **requires TCP/2404** (weak signature) | COT act/deact = request; STARTDT/STOPDT act vs con |
| BACnet/IP | BVLC type `0x81`, known function, BVLC length = payload, NPDU version 1 | APDU type (confirmed/unconfirmed request vs ACK/Error) |
| OPC UA (binary) | `HEL`/`ACK`/`OPN`/`MSG`/`CLO`/`ERR` + chunk type `F`/`C`/`A` + message size | HEL/OPN/CLO = request; ACK/ERR = response |
| HTTP | request line `METHOD path HTTP/1.x` or status line `HTTP/1.x nnn` | request/status line |
| TLS | record header: content type, version `03 0x`, length; SNI from ClientHello | ClientHello / ServerHello |
| SSH | `SSH-` identification string | — |
| DNS, DHCP, NBNS | structure validated by scapy's dissector on their ports | DNS QR bit, BOOTP op, NBNS response flag |
| ARP, ICMP, STP, LLDP, CDP, other EtherTypes | link/IP header fields | — |

### Protocol-specific insights

| Protocol | Extracted information (when present and decodable) |
|---|---|
| Modbus/TCP | Function codes, unit IDs, device/server identifiers, exception codes |
| S7comm | ROSCTR, operation types, SZL IDs, module strings and errors |
| EtherNet/IP / CIP | Service codes, object paths, identity attributes and status/errors |
| DNP3 | Function codes, link addresses and error indications |
| IEC 104 | Type IDs and causes of transmission |
| BACnet/IP | Services, object identifiers, device instances and identity properties |
| OPC UA | Endpoint URL and error responses |

These are header/function-level insights, not full object or tag-value decoding.

### Inference rules (summary)

- **Client/server**: TCP SYN sender (high) → SYN/ACK receiver (high) → payload request/response direction
  (high) → well-known vs ephemeral port (medium/low) → otherwise unknown.
- **PLC**: answers Modbus/S7/ENIP/DNP3/IEC 104/BACnet requests. High when, in addition, the MAC vendor
  is an automation vendor, identity strings were returned, or ≥2 clients poll it.
- **Engineering Workstation**: program/block transfer, PLC password, clock set, start/stop, device
  identification, many distinct functions, or ad-hoc writes without polling.
- **HMI**: periodic polling (median interval, ≥60 % of intervals within ±25 %) of one or two field
  devices, possibly with occasional writes.
- **SCADA Server**: DNP3/IEC 104 master, or polls ≥3 field devices.
- **Historian**: ICS reader that also serves database ports, or read-only periodic collection (low).
- **Server / Workstation**: serves / consumes confirmed IT protocols (DNS, DHCP, HTTP, TLS …).
- **Network Device**: sends STP/LLDP/CDP, MAC shared by many IPs (router), network vendor OUI, BACnet BBMD.
- Otherwise **Unknown**. Alternatives with their own evidence are listed when several rules fire.

## Sample output

```text
$ uv run pkt-alz analyze 4-S7comm-Download-DB1-with-password-request.pcap --top 5 --json r.json --md r.md
==============================================================================
ICS PCAP Analyzer  -  4-S7comm-Download-DB1-with-password-request.pcap (pcap)
==============================================================================
Start / End     : 2009-07-03T11:19:20.713Z  ->  2009-07-03T11:19:27.040Z  (6.327 s)
Packets / Bytes : 82 / 6276 (6.1 KB)
Devices (IP)    : 2   L2-only MACs: 0
ICS protocols   : S7comm
Protocols       : S7comm(82)

Devices (top 5 by packets)
IP               MAC               Vendor               Role                             Tx/Rx pkts  Protocols
--------------------------------------------------------------------------------------------------------------
192.168.178.32   00:15:b7:9d:e0:ec -                    Engineering Workstation (high)     34/48     S7comm[client]
192.168.178.230  00:0e:8c:bc:83:53 Siemens AG           PLC (high)                         48/34     S7comm[server]
  192.168.178.32: Engineering Workstation [high] - sends S7comm requests to 192.168.178.230; program/block transfer operations (1 PDU(s)); PLC password/security functions (1 PDU(s))
  192.168.178.230: PLC [high] - responds as S7comm server/outstation to 192.168.178.32; 16 ICS response PDU(s) sent (payload-confirmed); MAC vendor is an automation vendor (Siemens AG)

Communications grouped by client -> server:port (top 5 of 1; 1 flows)
Client           Server:port            Protocol                        Flows     Pkts      Bytes
-------------------------------------------------------------------------------------------------
192.168.178.32   192.168.178.230:102    S7comm                              1       82       6276

Suspicious-activity hints: 6
  [medium] S7comm password / security function use from 192.168.178.32 to 192.168.178.230
      - 1 request PDU(s) decoded from payload: Userdata Security: PLC password x1
  [high] S7comm program / firmware transfer operations from 192.168.178.32 to 192.168.178.230
      - 1 request PDU(s) decoded from payload: Job Request Download x1
  [high] S7comm control operations (start/stop/restart/operate) from 192.168.178.32 to 192.168.178.230
      - 1 request PDU(s) decoded from payload: Job PI-Service (_INSE) x1
  ...
```

JSON excerpt (one device):

```json
{
  "ip": "192.168.178.230",
  "observed": { "mac": "00:0e:8c:bc:83:53", "server_ports": ["TCP/102"], "tx_packets": 48, "...": "..." },
  "derived":  { "vendor": { "name": "Siemens AG", "oui": "00:0E:8C", "source": "bundled OUI subset (...)" } },
  "inferences": { "role": { "role": "PLC", "confidence": "high",
      "evidence": ["responds as S7comm server/outstation to 192.168.178.32",
                   "16 ICS response PDU(s) sent (payload-confirmed)",
                   "MAC vendor is an automation vendor (Siemens AG)"], "alternatives": [] } }
}
```

## Tests and validation

```sh
uv run pytest -q          # includes the TUI tests (Textual Pilot)
uv run python scripts/validate_tshark.py path/to/*.pcap   # needs tshark + capinfos
```

Packet/byte totals, IPv4/TCP/UDP conversations, endpoints, TCP client (SYN sender), industrial
requester→responder pairs and per-protocol frame counts match tshark 4.6 on 11 development captures and
the 246k-packet Mystery3 capture. On the 1.2 M / 2.3 M-packet Mystery captures, totals, IPv4/UDP
conversations and endpoints match exactly; remaining small differences (≤0.1 %, mostly reassembly and
stream-splitting definitions) are explained in [docs/validation.md](docs/validation.md).

### Independent requirements review

A separate QA review of public commit [`54b47df`](https://github.com/getsal/Pkt-Alyzr/tree/54b47df6f0b127a4c80f9c65e1831fbdba8dc364) reported:

- 81 existing tests passed in a fresh clone.
- 30 comparison items across Modbus and IEC 104 development captures and 18 items for Mystery3 matched the reference tools.
- Two medium-severity discrepancies were reproduced with synthetic captures: Markdown truncation despite `--all-flows`, and the default JSON cap truncating confirmed industrial flows.
- Requirements assessment: **CONDITIONAL PASS**. Mystery1/2 outputs, original generated submission reports and exhaustive protocol accuracy were not independently verified in that review.

The development validation above and the independent review are separate evidence sets. Security and license audits are outside the scope of that QA result.

## Known limitations

- No TCP stream reassembly or IP defragmentation: PDUs split across segments may be missed.
- Industrial protocols are decoded to header/function level only (no tag/object value decoding);
  S7comm-plus is detected but not decoded.
- Roles, client/server and suspicious hints are rule-based **inferences**; they carry confidence and
  evidence and can be wrong (e.g. a PLC with a built-in OPC UA server, gateways).
- MAC vendors come from a bundled subset of the IEEE OUI registry (ICS and common IT vendors). Behind a
  router, the observed MAC belongs to the router: when one MAC is the source of more than two IPs and the
  IP was not announced by ARP with it, the vendor is not attributed and `derived.mac_note` explains why.
- Very large captures with heavy scanning produce hundreds of thousands of flows; JSON/Markdown list the
  largest ones by default. `--all-flows` removes JSON flow/group limits (JSON can exceed 1 GB),
  but Markdown retains its display limits in the audited public revision. Confirmed industrial flows
  can also be truncated by the default JSON cap of 2,000 flows.
- Hostnames only when DNS/DHCP/NBNS/HTTP Host/TLS SNI were captured.
- IPv6 is parsed, but validation against tshark covered IPv4 only.
- Throughput is about 8k packets/s (scapy); a 2.3 M-packet capture takes roughly 5 minutes. Memory grows
  with the number of flows: a capture with ~930k flows (heavy port scanning) peaked at ~5 GB RSS.
- TCP connections that reuse a 4-tuple are split only when a SYN with a new ISN appears; tshark's
  stream splitting differs in ~0.1 % of conversations on scan-heavy captures (docs/validation.md §7).
- Periodicity thresholds and role rules are heuristic and were tuned on a small set of public captures.

## Project layout

```
src/ics_pcap_analyzer/
  reader.py      input validation, streaming pcap/pcapng reader
  dissect.py     per-packet record (MAC/IP/ports/flags/payload, DNS/DHCP/NBNS names)
  protocols/     payload signature detectors (ics.py, basic.py)
  analyzer.py    capture/device/flow aggregation, client/server resolution, periodicity
  features.py    per-device behaviour features
  roles.py       role inference rules
  suspicious.py  suspicious-activity hints
  report.py      report model (observed / derived / inferences)
  render.py      terminal / Markdown / JSON rendering
  progress.py    optional progress / cancel hooks for the analysis
  tui/           Pkt-Alyzr full-screen interface (Textual); tui/assets/ holds the ASCII art
  data/oui.tsv   OUI subset (IEEE registry via Wireshark manuf)
scripts/validate_tshark.py   comparison with tshark / capinfos
docs/validation.md           validation record
docs/mystery_report_template.md
docs/adr/                    design decisions
```

## Contributing and license

Bug reports and feature requests are welcome via [GitHub Issues](https://github.com/getsal/Pkt-Alyzr/issues). Include reproducible steps and, where possible, a sanitized or synthetic capture that you are authorized to share.

The audited public revision includes an MIT license file. The licensing and redistribution conditions of third-party dependencies and the bundled OUI subset (IEEE registration data obtained via Wireshark `manuf`) are pending review. See [LICENSE](LICENSE); do not assume that the project license covers all third-party material.


# Pkt-Alyzr

Packet capture analyzer with ICS/OT protocol awareness.

Pkt-Alyzr is a command-line and full-screen terminal tool that reads `.pcap` / `.pcapng` captures and reports
**which devices exist, which protocols they speak, who talks to whom, and what role each device probably has** —
with the evidence for every conclusion. It works on any capture, and its strength is industrial (ICS/OT) networks:
protocols such as Modbus/TCP, S7comm, EtherNet/IP, DNP3, IEC 104, BACnet and OPC UA are identified from payload signatures,
and roles such as PLC, HMI or engineering workstation are inferred from the observed behaviour.

Terminal only (no GUI); no full protocol decoding, but limitations are stated explicitly in every report.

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

## Installation

Requires [uv](https://docs.astral.sh/uv/). Python 3.12 is pinned in `.python-version`.

```sh
git clone https://github.com/getsal/Pkt-Alyzr.git && cd Pkt-Alyzr
uv sync            # creates .venv with scapy and Textual
uv run pkt-alz --help
```

To install the command on your PATH instead: `uv tool install git+https://github.com/getsal/Pkt-Alyzr`.

## Usage

```sh
uv run pkt-alz analyze <file.pcap|file.pcapng> [--json out.json] [--md out.md] [--top N] [-q]
```

| Option | Meaning |
|---|---|
| `--json OUT` | write the full report (all devices, flows, groups, matrix) as JSON |
| `--md OUT` | write a Markdown report (large captures: top 300 groups / 100 flows, rest in JSON) |
| `--top N` | rows per table in the terminal summary (default 10) |
| `--all-flows` | include every flow / flow group in JSON and Markdown (default: the 2000 largest flows plus all payload-confirmed industrial flows, and the 5000 largest groups; the remainder is summarised in `flow_summary`) |
| `-q`, `--quiet` | no terminal summary |

Exit codes: `0` ok, `2` file not found / is a directory / bad arguments, `3` permission denied,
`4` not a pcap/pcapng file (or empty), `5` corrupted capture / no readable packets, `6` cannot write
output, `1` unexpected error. Errors are one-line messages on stderr, never stack traces. A capture
that is truncated mid-file is analysed up to the damaged record and a warning is added to the report.

## Example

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

## TUI (full-screen interface)

```sh
uv run pkt-alz                      # start screen
uv run pkt-alz tui capture.pcap     # analyse a file immediately
```

It stays on screen until you quit, and needs an interactive terminal at least 100 columns wide (a warning
is shown below that). `analyze` is unchanged.

**Start screen** — pick a capture in the file tree (only `.pcap` / `.pcapng` / `.cap`), type or paste a path
(a directory re-roots the tree), or choose a recent file (`~/.config/pkt-alz/recent.json`).
The title is drawn in two colours (configurable, see below).

```text
                                             Pkt-Alyzr
 //////////////////////////////////////////////////////////////////////////////////////////////////
 //                                                                                              //
 // '########::'##:::'##:'########:::::::::::::'###::::'##:::::::'##:::'##:'########:'########:: //
 //  ##.... ##: ##::'##::... ##..:::::::::::::'## ##::: ##:::::::. ##:'##::..... ##:: ##.... ##: //
 //  ##:::: ##: ##:'##:::::: ##::::::::::::::'##:. ##:: ##::::::::. ####::::::: ##::: ##:::: ##: //
 //  ########:: #####::::::: ##::::'#######:'##:::. ##: ##:::::::::. ##::::::: ##:::: ########:: //
 //  ##.....::: ##. ##:::::: ##::::........: #########: ##:::::::::: ##:::::: ##::::: ##.. ##::: //
 //  ##:::::::: ##:. ##::::: ##::::::::::::: ##.... ##: ##:::::::::: ##::::: ##:::::: ##::. ##:: //
 //  ##:::::::: ##::. ##:::: ##::::::::::::: ##:::: ##: ########:::: ##:::: ########: ##:::. ##: //
 // ..:::::::::..::::..:::::..::::::::::::::..:::::..::........:::::..:::::........::..:::::..:: //
 //                                                                                              //
 //////////////////////////////////////////////////////////////////////////////////////////////////

╭──────────────────────────────────────────────────────────╮╭──────────────────────────────────────╮
│ Files (.pcap / .pcapng / .cap)                           ││ Recent files                         │
│📂 plant                                                  ││ (none yet)                           │
│└── 📄 plant.pcap                                         ││                                      │
│                                                          ││                                      │
│                                                          ││                                      │
│                                                          ││                                      │
│                                                          ││                                      │
│                                                          ││                                      │
│                                                          ││                                      │
╰──────────────────────────────────────────────────────────╯╰──────────────────────────────────────╯
▊▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▎
▊  Path to a capture file (or a directory to browse), then Enter                                   ▎
▊▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▎

 esc File tree  o Open  ? Help  q Quit
```

**While analysing** — packets, bytes, elapsed time and read position; the analysis runs in a worker thread
and `Esc` cancels it. A small animation plays while you wait: robots doing the wave, a flickering barcode,
balloons or a train with smoke. One is picked at random each time, or fixed in `loading.toml`.

```text
                                             Pkt-Alyzr

  Analysing plant.pcap

  Opening capture ...

  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━   0%

  Packets: 0   Packet bytes: 0 B   Elapsed: 0.2 s

                               _|_    _|_    _|_    _|_                                _|_
                        _|_   [O_O]  [^_^]  [o.o]  [O_O]   _|_                  _|_   [o.o]
         [O_O]  [^_^]  [o.o]  /[l]\  /[y]\  /[z]\  /[i]\  [o_o]  [o.o]  [O_O]  [o_o]  /[.]\
         /[A]\  /[n]\  /[a]\   | |    | |    | |    | |   /[n]\  /[g]\  /[.]\  /[.]\   | |
  …
 esc Cancel analysis  ? Help  q Quit
```

**Results** — tabs Summary, Devices, Flows, Protocols, Matrix and Suspicious, with a detail pane on the right.
`[O]` observed, `[D]` derived and `[I] ≈` inference are labelled and coloured differently; every inference
shows its confidence and evidence. Table headers and status values are short so that the columns stay narrow
(`L4` transport, `Proto` protocol, `Pkts` packets, `Tx`/`Rx` sent/received); the full wording is in the detail pane.

```text
                                             Pkt-Alyzr
 [O] observed  [D] derived  [I] ≈ inference = guess (confidence + evidence)  | plant.pcap
 1 Summary 2 Devices 3 Flows 4 Protocols 5 Matrix 6 Suspicious    │ TCP 10.0.0.10:40001 <->
━━━━━━━━━━━━━━━━━━━━╸━━━━━━━╺━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━│ 10.0.0.20:502
 2 shown                                                          │
 St: ok = payload-confirmed, port? = port only (unconfirmed), ? = │ INFERENCE (not a fact)
 unidentified                                                     │ Direction
 [O] A            [O] B            [O] L4  [D] Proto   [D] St  [O]│ ≈ client: 10.0.0.10:40001
 10.0.0.10:40001  10.0.0.20:502    TCP     Modbus/TCP  ok         │   ≈ confidence: high
 10.0.0.20:102    10.0.0.30:40100  TCP     S7comm      ok         │   ≈ evidence:
                                                                  │     ≈ sent TCP SYN
                                                                  │ (connection initiator)
                                                                  │ ≈ server: 10.0.0.20:502
                                                                  │   ≈ confidence: high         ▄▄
  …
tab Next tab e Export / Filter s Sort r Reverse d Detail 1-6 Tabs o Open ? Help q Quit
```

The `St` column shows how a protocol was identified: `ok` = confirmed by payload signature,
`port?` = only the port matches (a hint, not a confirmation), `?` = unidentified.
The same legend is shown above the Flows and Protocols tables and in the help (`?`).
The JSON and Markdown reports keep the full wording (`suspected (port-only)`, `unidentified`).

```text
                                             Pkt-Alyzr
 [O] observed  [D] derived  [I] ≈ inference = guess (confidence + evidence)  | plant.pcap
 1 Summary 2 Devices 3 Flows 4 Protocols 5 Matrix 6 Suspicious    │ Device 10.0.0.20
━━━━━━━━━━╸━━━━━━━━━╺━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━│
 3 shown                                                          │ INFERENCE (not a fact) Role
 Proto: X? = suspected from the port only. Tx / Rx: packets.      │ ≈ PLC
 [O] IP     [I] Role                         [O] MAC            [D│   ≈ confidence: high
 10.0.0.20  ≈ PLC (high)                     00:0e:8c:00:00:20  Si│   ≈ evidence:
 10.0.0.10  ≈ HMI (medium)                   00:0c:29:00:00:10  VM│     ≈ responds as Modbus/TCP
 10.0.0.30  ≈ Engineering Workstation (low)  00:1d:09:00:00:30  De│ server/outstation to
                                                                  │ 10.0.0.10
                                                                  │     ≈ responds as S7comm
                                                                  │ server/outstation to
                                                                  │ 10.0.0.30
  …
tab Next tab e Export / Filter s Sort r Reverse d Detail 1-6 Tabs o Open ? Help q Quit
```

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
contain the same flows as `analyze` without `--all-flows`; the matrix has columns for the 25 busiest receivers.
Large captures: on a 200 MB / 2.3 M-packet capture (about 5 GB of memory) analysis took a little over five
minutes in the TUI; keys kept responding, with occasional pauses of up to about 1.4 s. `Esc` returns to the
start screen at once; during the report-building step the worker may take some seconds longer to stop.

The title, its colours and the waiting animations are plain files you can replace or edit:
[docs/tui_assets.md](docs/tui_assets.md).

## Supported protocols and how they are identified

Protocols are identified **from payload signatures**, never from file or folder names. A flow whose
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
  largest ones by default (`--all-flows` for everything; the JSON can then exceed 1 GB).
- Hostnames only when DNS/DHCP/NBNS/HTTP Host/TLS SNI were captured.
- IPv6 is parsed, but validation against tshark covered IPv4 only.
- Throughput is about 8k packets/s (scapy); a 2.3 M-packet capture takes roughly 5 minutes. Memory grows
  with the number of flows: a capture with ~930k flows (heavy port scanning) peaked at ~5 GB RSS.
- TCP connections that reuse a 4-tuple are split only when a SYN with a new ISN appears; tshark's
  stream splitting differs in ~0.1 % of conversations on scan-heavy captures (docs/validation.md §7).
- Periodicity thresholds and role rules are heuristic and were tuned on a small set of public captures.

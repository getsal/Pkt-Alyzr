# Mystery PCAP Analysis Report (template)

> How to use: for each capture run
> `uv run pkt-alz analyze <Mystery.pcap> --json out/<name>.json --md out/<name>.md --top 30`
> and copy the values from the JSON paths / Markdown sections listed as "Source" below.
> Keep **observed**, **derived** and **inference** statements apart, and always give confidence and evidence with an inference.
> Do not guess the content from file names.

## 0. Input and run conditions

| Item | Value | Source |
|---|---|---|
| File | `<file>` | `capture.observed.file` |
| Format | | `capture.observed.format` |
| Start / end / duration | | `capture.observed.start / end / duration_s` |
| Packets / bytes | | `capture.observed.packets / bytes` |
| Tool / version | ics-pcap-analyzer x.y.z | `tool` |
| Validation | comparison with tshark (`scripts/validate_tshark.py`) | `docs/validation.md` |

---

## Q1. How many devices are there?

- Answer: **N** (unicast IPs) plus M L2-only devices
- Source: `capture.derived.device_count`, `capture.derived.l2_only_device_count` (Markdown "Capture summary")
- Note (observed): number of tshark endpoints = `capture.derived.ip_endpoint_count`. If they differ, state what was excluded (broadcast, multicast, ...).
- Caution: list IPs that only appear as a destination and never send (`tx_packets = 0`) separately, as "existence not confirmed".

## Q2. IP and MAC address of each device

| IP | MAC (observed) | Vendor (derived, source) | Hostname (derived, source) |
|---|---|---|---|
| | | | |

- Source: `devices[].observed.ip / mac / all_source_macs / arp_macs`, `devices[].derived.vendor / hostnames`
- Caution: when one MAC is the source of several IPs (`derived.mac_shared_by_ips`), mention that they may be behind a router.

## Q3. Which industrial protocols are used?

| Protocol | Status (confirmed / port-only) | Flows | Packets | Evidence |
|---|---|---:|---:|---|
| | | | | |

- Source: `capture.derived.protocols[]`, `ics_protocols_confirmed`, `ics_protocols_suspected`, `flows[].derived.protocol_evidence`
- Report port-only protocols as "not confirmed" and carry them over to Q11 / Q12.

## Q4. Which devices are OT equipment?

| IP | Inferred role | Confidence | Main evidence |
|---|---|---|---|
| | PLC / HMI / EWS / SCADA / Historian | | |

- Source: `devices[].inferences.role` (roles PLC, HMI, Engineering Workstation, SCADA Server, Historian)
- Supporting observation: who answers / sends industrial requests, `devices[].observed.ics_activity`

## Q5. Roles of the main hosts and the evidence

For each main host:

- **<IP>** — inference: `<role>` (confidence `<confidence>`)
  - Evidence (inference): `devices[].inferences.role.evidence[]`
  - Observed: counts and operations of industrial requests / responses `devices[].observed.ics_activity`, server ports `observed.server_ports`
  - Derived: vendor; identity strings `observed.protocol_fields` (Modbus Device ID / CIP Identity / S7 SZL, ...)
  - Alternative hypotheses: `inferences.role.alternatives[]`

## Q6. Who communicates with whom?

- Source: `flow_groups[]` (client → server:port), `communication_matrix` (Markdown "Communication matrix" and the Mermaid graph)
- Table: the largest groups (client, server:port, protocol, flows, packets, bytes, first/last)
- Figure: paste the mermaid block of the Markdown report

## Q7. Which hosts initiate industrial requests?

| Requester | Responder | Protocol | Requests | Main operations | Polling interval (derived) |
|---|---|---|---:|---|---|
| | | | | | |

- Source: Markdown "Industrial requests", `devices[].observed.ics_activity.<proto>.as_requester[]`, `flows[].inferences.requester`
- Evidence for the direction: `flows[].inferences.client.evidence` (sent the SYN) and the request/response decision from the payload

## Q8. Which hosts respond?

- Source: `devices[].observed.ics_activity.<proto>.as_responder[]`, `flows[].inferences.responder`
- Exception / error responses: `ics_error_responses` in `inferences.suspicious[]`

## Q9. Evidence for each conclusion

| Conclusion | Kind | Evidence (path / value) |
|---|---|---|
| e.g. 10.x.x.x is a PLC | inference (high) | `devices[i].inferences.role.evidence` = ... |
| e.g. S7comm is used | observed | `flows[j].derived.protocol_evidence` = "N packet(s) matched: TPKT + COTP + 0x32" |

- Example commands to re-check with tshark: `tshark -r <file> -q -z conv,tcp`, `-Y "s7comm.header.rosctr==1"`, ...

## Q10. Which conclusions are uncertain?

- Roles with low confidence (`inferences.role.confidence == "low"`) and why
- Cases with remaining alternatives (`alternatives` not empty)
- Port-only protocols, items that would need TCP reassembly, unknown MACs behind a router

## Q11. Suspicious communication

| Confidence | Finding | Evidence | Remarks |
|---|---|---|---|
| | | | |

- Source: `inferences.suspicious[]` (type: ics_write / ics_control / ics_program / ics_auth / ics_time / ics_recon / ics_error_responses / unexpected_requester / nonstandard_port / nonconforming_payload / empty_ics_connections / port_scan / host_sweep / icmp_sweep / arp_conflict)
- Caution: "the operation was observed" is not the same as "it is unauthorised". State that legitimacy must be checked against the asset inventory and operating records.

## Q12. What could not be identified?

- Devices with role Unknown: `inferences.role.role == "Unknown"` in `devices[]`
- Unidentified flows: `flows[].derived.protocol_status == "unidentified"` / `suspected (port-only)`
- Non-IP frames: `l2_only_devices[]`, `capture.derived.protocols` (entries named by EtherType)
- Name resolutions for hosts absent from the traffic: `name_resolutions_not_in_traffic`
- Items caused by tool limitations: `limitations[]`, `warnings[]`

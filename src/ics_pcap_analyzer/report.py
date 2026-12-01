"""Build the report model (observed / derived / inferences) from an Analysis."""

from __future__ import annotations

import os
from collections import Counter
from datetime import UTC, datetime

from . import __version__
from .analyzer import Analysis, resolved_direction
from .features import compute_features, polling_summary
from .oui import lookup
from .progress import CancelFlag, check_cancel
from .protocols import ICS_PROTOCOLS
from .roles import infer_role
from .suspicious import find_suspicious

LIMITATIONS = [
    "No TCP stream reassembly or IP defragmentation: signatures are matched per segment; PDUs split "
    "across segments may be missed or only partially decoded.",
    "Protocols are identified by payload signatures; flows with only port evidence are labelled "
    "'suspected (port-only)'. File and folder names are never used.",
    "Industrial protocols are decoded only to header/function level (no full object/tag decoding).",
    "S7comm-plus (S7-1200/1500) payload is detected but not decoded.",
    "Role and client/server results are rule-based inferences with confidence and evidence, not facts.",
    "MAC vendor lookup uses a bundled subset of the IEEE OUI registry (ICS/IT vendors); missing = not in subset.",
    "MAC addresses are only meaningful on the captured L2 segment; behind a router the MAC is the router's.",
    "Hostnames are only available when DNS answers, DHCP option 12, NBNS, HTTP Host or TLS SNI were captured.",
]


def ts(t: float | None) -> str | None:
    if t is None:
        return None
    return datetime.fromtimestamp(t, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _ep(e: tuple) -> dict:
    return {"ip": e[0], "port": e[1]}


DEFAULT_MAX_FLOWS = 2000
DEFAULT_MAX_GROUPS = 5000


def _select_flows(an: Analysis, max_flows: int | None) -> list:
    ordered = sorted(an.flows.values(), key=lambda f: (-f.packets, f.first))
    if max_flows is None or len(ordered) <= max_flows:
        return ordered
    # always keep payload-confirmed industrial flows, then fill with the largest flows
    ics = [f for f in ordered if f.protocol in ICS_PROTOCOLS and f.protocol_status == "confirmed"][:max_flows]
    keep = {id(f) for f in ics}
    rest = [f for f in ordered if id(f) not in keep][: max(max_flows - len(ics), 0)]
    return sorted(ics + rest, key=lambda f: (-f.packets, f.first))


def build_report(an: Analysis, max_flows: int | None = DEFAULT_MAX_FLOWS,
                 max_groups: int | None = DEFAULT_MAX_GROUPS, cancel: CancelFlag | None = None) -> dict:
    check_cancel(cancel)
    feats = compute_features(an)
    check_cancel(cancel)
    proto_summary: dict = {}
    for fl in an.flows.values():
        s = proto_summary.setdefault(fl.protocol, {"status": set(), "flows": 0, "packets": 0, "bytes": 0})
        s["status"].add(fl.protocol_status)
        s["flows"] += 1
        s["packets"] += fl.packets
        s["bytes"] += fl.bytes
    for k, n in an.l2_counts.items():
        if k in ("IPv4", "IPv6"):
            continue
        s = proto_summary.setdefault(k, {"status": {"confirmed"}, "flows": 0, "packets": 0, "bytes": 0})
        s["packets"] += n
    protocols = []
    for name, s in sorted(proto_summary.items(), key=lambda x: -x[1]["packets"]):
        status = "confirmed" if "confirmed" in s["status"] else sorted(s["status"])[0]
        protocols.append({"protocol": name, "status": status, "ics": name in ICS_PROTOCOLS,
                          "flows": s["flows"], "packets": s["packets"], "bytes": s["bytes"],
                          "packets_with_signature": an.sig_packets.get(name, 0)})

    devices = []
    for ip, dev in sorted(an.devices.items(), key=lambda x: -(x[1].tx_packets + x[1].rx_packets)):
        check_cancel(cancel)
        f = feats[ip]
        role = infer_role(an, ip, f)
        vendor = lookup(dev.mac)
        mac_note = None
        if f.mac_ip_count > 2 and dev.mac not in dev.arp_macs:
            mac_note = (f"MAC {dev.mac} is the source of {f.mac_ip_count} different IPs: it most likely belongs to a "
                        "router/gateway, so this host is probably behind it; vendor not attributable to this IP")
            vendor = None
        ics_detail = {}
        for side, table in (("as_requester", f.ics_client), ("as_responder", f.ics_server)):
            for proto, peers in table.items():
                for peer, st in peers.items():
                    entry = {"peer": peer, "requests" if side == "as_requester" else "responses":
                             st.requests if side == "as_requester" else st.responses,
                             "operations": dict(st.ops.most_common(15)),
                             "flags": dict(st.flags)}
                    if side == "as_requester":
                        ps = polling_summary(st)
                        if ps:
                            entry["polling"] = ps
                    ics_detail.setdefault(proto, {}).setdefault(side, []).append(entry)
        devices.append({
            "ip": ip,
            "observed": {
                "ip": ip,
                "mac": dev.mac,
                "all_source_macs": sorted(dev.src_macs),
                "arp_macs": sorted(dev.arp_macs),
                "server_ports": sorted(f"{t}/{p}" for t, p in dev.server_ports),
                "client_ports_count": len(dev.client_ports),
                "protocols": {p: sorted(r) for p, r in sorted(dev.protocols.items())},
                "tx_packets": dev.tx_packets, "tx_bytes": dev.tx_bytes,
                "rx_packets": dev.rx_packets, "rx_bytes": dev.rx_bytes,
                "first_seen": ts(dev.first), "last_seen": ts(dev.last),
                "peers": [{"ip": p, "packets": n} for p, n in dev.peers.most_common()],
                "protocol_fields": {k: {"value": v, "source": s} for k, (v, s) in sorted(dev.identity.items())},
                "ics_activity": ics_detail,
            },
            "derived": {
                "vendor": vendor,
                "hostnames": [{"name": n, "sources": sorted(s)} for n, s in sorted(dev.hostnames.items())],
                "mac_shared_by_ips": f.mac_ip_count if f.mac_ip_count > 1 else None,
                "mac_note": mac_note,
                "peer_count": len(dev.peers),
            },
            "inferences": {"role": role},
        })

    flows = []
    check_cancel(cancel)
    selected = _select_flows(an, max_flows)
    for i, fl in enumerate(selected):
        if i % 4096 == 0:
            check_cancel(cancel)
        ops = Counter()
        for (src, proto, direction, op), n in fl.ops.items():
            d = resolved_direction(fl, src, direction) or "?"
            ops[f"{src[0]} {d}: {op}"] += n
        responder = None
        if fl.requester:
            other = fl.b if (fl.requester["ip"], fl.requester["port"]) == fl.a else fl.a
            responder = {"ip": other[0], "port": other[1]}
        fields = {p: {k: sorted(map(str, v))[:20] for k, v in d.items()} for p, d in fl.fields.items()}
        flows.append({
            "id": fl.key,
            "observed": {
                "transport": fl.transport, "endpoint_a": _ep(fl.a), "endpoint_b": _ep(fl.b),
                "packets": fl.packets, "bytes": fl.bytes,
                "a_to_b": {"packets": fl.pkts_ab, "bytes": fl.bytes_ab},
                "b_to_a": {"packets": fl.pkts_ba, "bytes": fl.bytes_ba},
                "first_seen": ts(fl.first), "last_seen": ts(fl.last),
                "duration_s": round(fl.last - fl.first, 3),
                "payload_packets": fl.payload_packets,
                "tcp_retransmissions_skipped": fl.retransmissions,
                "protocol_fields": fields,
                "operations": dict(ops.most_common(50)),
            },
            "derived": {"protocol": fl.protocol, "protocol_status": fl.protocol_status,
                        "protocol_evidence": fl.protocol_evidence},
            "inferences": {"client": fl.client, "server": fl.server,
                           "requester": fl.requester, "responder": responder},
        })

    check_cancel(cancel)
    groups: dict = {}
    for fl in an.flows.values():
        if fl.client and fl.server:
            key = (fl.client["ip"], fl.server["ip"], fl.transport, fl.server["port"], fl.protocol,
                   fl.protocol_status)
        else:
            key = (fl.a[0], fl.b[0], fl.transport, None, fl.protocol, fl.protocol_status)
        g = groups.setdefault(key, {"flows": 0, "packets": 0, "bytes": 0, "first": fl.first, "last": fl.last,
                                    "flows_with_payload": 0, "client_bytes": 0, "server_bytes": 0})
        g["flows"] += 1
        g["packets"] += fl.packets
        g["bytes"] += fl.bytes
        g["first"] = min(g["first"], fl.first)
        g["last"] = max(g["last"], fl.last)
        g["flows_with_payload"] += 1 if fl.payload_packets else 0
    flow_groups = [{"client": k[0], "server": k[1], "transport": k[2], "server_port": k[3], "protocol": k[4],
                    "protocol_status": k[5], "flows": g["flows"], "flows_with_payload": g["flows_with_payload"],
                    "packets": g["packets"], "bytes": g["bytes"], "first_seen": ts(g["first"]),
                    "last_seen": ts(g["last"])}
                   for k, g in sorted(groups.items(), key=lambda x: -x[1]["packets"])]
    groups_other = None
    if max_groups is not None and len(flow_groups) > max_groups:
        rest = flow_groups[max_groups:]
        groups_other = {"groups": len(rest), "flows": sum(g["flows"] for g in rest),
                        "packets": sum(g["packets"] for g in rest), "bytes": sum(g["bytes"] for g in rest),
                        "clients": len({g["client"] for g in rest}), "servers": len({g["server"] for g in rest})}
        flow_groups = flow_groups[:max_groups]

    l2_only = []
    ip_macs = {d["observed"]["mac"] for d in devices}
    for mac, l2 in sorted(an.l2_devices.items()):
        if mac in ip_macs or an.mac_ips.get(mac):
            continue
        l2_only.append({"mac": mac, "vendor": lookup(mac), "packets": l2.packets, "bytes": l2.bytes,
                        "protocols": dict(l2.protocols), "first_seen": ts(l2.first), "last_seen": ts(l2.last),
                        "inferences": {"role": {"role": "Network Device", "confidence": "medium",
                                                "evidence": ["sends switch/bridge control frames "
                                                             f"({', '.join(sorted(l2.protocols))})"]}}
                        if set(l2.protocols) & {"STP", "LLDP", "CDP/VTP", "PVST+", "MRP"} else
                        {"role": {"role": "Unknown", "confidence": "low",
                                  "evidence": ["L2-only frames, no IP address observed"]}}})

    conv = [{"a": a, "b": b, "packets_a_to_b": v[0], "bytes_a_to_b": v[1], "packets_b_to_a": v[2],
             "bytes_b_to_a": v[3], "packets": v[0] + v[2], "bytes": v[1] + v[3],
             "first_seen": ts(v[4]), "last_seen": ts(v[5])}
            for (a, b), v in sorted(an.ip_conv.items(), key=lambda x: -(x[1][0] + x[1][2]))]
    check_cancel(cancel)
    matrix = _matrix(an)
    check_cancel(cancel)
    suspicious = find_suspicious(an)
    check_cancel(cancel)

    duration = (an.last - an.first) if an.first is not None else 0.0
    ics_found = sorted({p["protocol"] for p in protocols if p["ics"] and p["status"] == "confirmed"})
    return {
        "tool": {"name": "ics-pcap-analyzer", "version": __version__,
                 "generated_at": ts(datetime.now(UTC).timestamp())},
        "capture": {
            "observed": {
                "file": os.path.basename(an.file), "path": an.file, "format": an.file_format,
                "start": ts(an.first), "end": ts(an.last), "duration_s": round(duration, 3),
                "packets": an.packets, "bytes": an.bytes, "undecoded_packets": an.undecoded,
            },
            "derived": {
                "device_count": len(devices), "l2_only_device_count": len(l2_only),
                "ip_endpoint_count": len(an.endpoints),
                "protocols": protocols, "ics_protocols_confirmed": ics_found,
                "signature_packet_counts": dict(an.sig_packets.most_common()),
                "ics_protocols_suspected": sorted({p["protocol"] for p in protocols
                                                   if p["ics"] and p["status"] != "confirmed"}),
            },
        },
        "devices": devices,
        "l2_only_devices": l2_only,
        "flow_summary": {"flows_total": len(an.flows), "flows_in_report": len(flows),
                         "flow_groups_total": len(groups), "flow_groups_in_report": len(flow_groups),
                         "flow_groups_not_listed": groups_other,
                         "note": ("flows/flow_groups truncated: largest and all payload-confirmed industrial flows "
                                  "kept; use --all-flows for everything")
                         if len(flows) < len(an.flows) or groups_other else None},
        "flow_groups": flow_groups,
        "flows": flows,
        "name_resolutions_not_in_traffic": {
            ip: [{"name": n, "sources": sorted(src)} for n, src in names.items()]
            for ip, names in sorted(an.unattached_names.items())},
        "ip_conversations": conv,
        "communication_matrix": matrix,
        "inferences": {"suspicious": suspicious},
        "warnings": an.warnings,
        "limitations": LIMITATIONS,
    }


def _matrix(an: Analysis) -> dict:
    hosts = sorted(an.devices, key=lambda ip: tuple(int(x) if x.isdigit() else 0 for x in ip.split(".")))
    cells = []
    for (a, b), v in an.ip_conv.items():
        if v[0]:
            cells.append({"src": a, "dst": b, "packets": v[0], "bytes": v[1]})
        if v[2]:
            cells.append({"src": b, "dst": a, "packets": v[2], "bytes": v[3]})
    edges = Counter()
    for fl in an.flows.values():
        if fl.client and fl.server:
            c, s = fl.client["ip"], fl.server["ip"]
        else:
            c, s = fl.a[0], fl.b[0]
        label = fl.protocol + ("?" if fl.protocol_status != "confirmed" else "")
        edges[(c, s, label)] += fl.packets
    return {"hosts": hosts, "cells": sorted(cells, key=lambda c: -c["packets"]),
            "edges": [{"from": c, "to": s, "protocol": p, "packets": n} for (c, s, p), n in edges.most_common()]}

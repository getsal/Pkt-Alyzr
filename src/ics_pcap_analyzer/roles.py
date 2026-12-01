"""Rule-based device role inference.

Every inference carries ``confidence`` (high/medium/low) and human-readable
``evidence``. When no rule fires the role is ``Unknown``.
"""

from __future__ import annotations

from .analyzer import Analysis
from .features import DeviceFeatures, polling_summary
from .oui import lookup, vendor_category
from .protocols import HISTORIAN_PORTS
from .protocols.base import AUTH, CONTROL, PROGRAM, RECON, TIME, WRITE

ROLES = ["PLC", "HMI", "Engineering Workstation", "SCADA Server", "Historian", "Server",
         "Workstation", "Network Device", "Unknown"]
CONF_RANK = {"high": 3, "medium": 2, "low": 1}
FIELD_PROTOCOLS = {"Modbus/TCP", "S7comm", "S7comm-plus", "EtherNet/IP", "DNP3", "IEC 60870-5-104",
                   "BACnet/IP", "COTP (ISO-on-TCP)"}
OUTSTATION_PROTOCOLS = {"DNP3", "IEC 60870-5-104"}


def _cand(role, conf, score, evidence):
    return {"role": role, "confidence": conf, "score": score, "evidence": evidence}


def infer_role(an: Analysis, ip: str, f: DeviceFeatures) -> dict:
    dev = an.devices[ip]
    cands = []
    vendor = lookup(dev.mac)
    if f.mac_ip_count > 2 and dev.mac not in dev.arp_macs:
        vendor = None  # MAC belongs to a router in front of this host
    vcat = vendor_category(vendor["name"]) if vendor else set()

    # ---------------- field device (responder of ICS protocols)
    srv_protocols = {p for p, peers in f.ics_server.items() if p in FIELD_PROTOCOLS}
    if srv_protocols:
        responses = sum(st.responses for p in srv_protocols for st in f.ics_server[p].values())
        clients = sorted({peer for p in srv_protocols for peer in f.ics_server[p]} & set(an.devices))
        ev = [f"responds as {p} server/outstation to "
              f"{', '.join(sorted(set(f.ics_server[p]) - {'?'})) or '?'}"
              for p in sorted(srv_protocols)]
        if responses == 0:
            conf, score = "low", 2
            ev.append("received ICS requests but no responses were observed")
        else:
            ev.append(f"{responses} ICS response PDU(s) sent (payload-confirmed)")
            conf, score = "medium", 6
            strong = []
            if "ics" in vcat:
                strong.append(f"MAC vendor is an automation vendor ({vendor['name']})")
            ident = [k for k in dev.identity if k.startswith(("modbus_", "cip_", "s7_", "bacnet_"))
                     and k != "bacnet_device"]
            if ident:
                strong.append(f"device identity returned in protocol payload ({', '.join(ident)})")
            if len(clients) >= 2:
                strong.append(f"polled by {len(clients)} different clients")
            if strong:
                conf, score = "high", 8
                ev += strong
        if srv_protocols & OUTSTATION_PROTOCOLS:
            ev.append("DNP3/IEC 104 outstation behaviour: PLC/RTU/IED class field device")
        if srv_protocols == {"BACnet/IP"}:
            ev.append("BACnet device (i-Am / ACK responses): building-automation controller class")
        if srv_protocols == {"COTP (ISO-on-TCP)"}:
            conf, score = "low", 2
            ev.append("only COTP connection setup seen (S7 payload not observed)")
        cands.append(_cand("PLC", conf, score, ev))

    if "OPC UA" in f.ics_server:
        cands.append(_cand("SCADA Server", "low", 3,
                           ["acts as OPC UA server (could also be a PLC with built-in OPC UA server)"]))

    # ---------------- ICS clients
    # bare COTP connection requests (no S7 payload) are not evidence of an HMI/SCADA poller
    cli = {p: peers for p, peers in f.ics_client.items() if peers and p != "COTP (ISO-on-TCP)"}
    if cli:
        servers = sorted({peer for peers in cli.values() for peer in peers})
        flags = {}
        ops = {}
        for p, peers in cli.items():
            for st in peers.values():
                for k, v in st.flags.items():
                    flags[k] = flags.get(k, 0) + v
                for k, v in st.ops.items():
                    ops[k] = ops.get(k, 0) + v
        polls = []
        for p, peers in cli.items():
            for peer, st in peers.items():
                ps = polling_summary(st)
                if ps and ps["periodic"]:
                    polls.append(f"periodic {p} polling of {peer} every ~{ps['interval_s']}s "
                                 f"({ps['regularity']:.0%} of {ps['cycles'] - 1} intervals within 25% of median)")
        base_ev = [f"sends {p} requests to {', '.join(sorted(peers))}" for p, peers in sorted(cli.items())]

        eng = []
        if flags.get(PROGRAM):
            eng.append(f"program/block transfer operations ({flags[PROGRAM]} PDU(s))")
        if flags.get(AUTH):
            eng.append(f"PLC password/security functions ({flags[AUTH]} PDU(s))")
        if flags.get(TIME):
            eng.append(f"sets PLC clock ({flags[TIME]} PDU(s))")
        ctl = sum(st.flags.get(CONTROL, 0) for p, peers in cli.items() if p not in OUTSTATION_PROTOCOLS
                  for st in peers.values())
        if ctl:
            eng.append(f"control operations: start/stop/restart ({ctl} PDU(s))")
        recon = flags.get(RECON, 0)
        if recon:
            eng.append(f"device identification/diagnostic reads ({recon} PDU(s))")
        reads = sum(v for k, v in ops.items() if "Read" in k or "read" in k)
        if flags.get(WRITE) and not polls and reads == 0:
            eng.append(f"ad-hoc write operations ({flags[WRITE]} PDU(s)) without any reads or periodic polling "
                       "(not typical HMI behaviour)")
        if len(ops) >= 6:
            eng.append(f"wide variety of function codes/services ({len(ops)} distinct)")
        if eng:
            strong = bool(flags.get(PROGRAM) or flags.get(AUTH))
            conf = "high" if strong and len(eng) >= 2 else ("medium" if strong or len(eng) >= 2 else "low")
            cands.append(_cand("Engineering Workstation", conf, {"high": 9, "medium": 7, "low": 4}[conf],
                               base_ev + eng))

        master_proto = set(cli) & OUTSTATION_PROTOCOLS
        if len(servers) >= 3 or master_proto:
            ev = base_ev + ([f"polls {len(servers)} field devices"] if len(servers) >= 3 else [])
            ev += [f"{p} master / controlling station (sends commands, outstation answers)"
                   for p in sorted(master_proto)] + polls
            oc = sum(st.flags.get(CONTROL, 0) for p in master_proto for st in cli[p].values())
            if oc:
                ev.append(f"issues {oc} control command PDU(s) (select/operate/restart) - normal SCADA master duty, "
                          "but also impactful")
            conf = "medium" if (len(servers) >= 3 and polls) or master_proto else "low"
            cands.append(_cand("SCADA Server", conf, 8 if master_proto else (6 if conf == "medium" else 4), ev))

        if polls or not eng:
            writes = flags.get(WRITE, 0)
            ev = base_ev + (polls or ["no periodic polling detected"])
            if writes:
                ev.append(f"also writes values ({writes} write PDU(s)) - typical for operator set-points")
            conf = "medium" if polls and len(servers) <= 2 else "low"
            cands.append(_cand("HMI", conf, 5 if conf == "medium" else 3, ev))

        db_ports = {port for (t, port) in dev.server_ports if port in HISTORIAN_PORTS}
        if db_ports or (polls and not flags.get(WRITE) and not eng):
            ev = base_ev + polls
            if db_ports:
                ev.append(f"also serves database/historian port(s) {sorted(db_ports)}")
            else:
                ev.append("read-only periodic collection (no writes) - consistent with a data collector")
            conf = "medium" if db_ports else "low"
            cands.append(_cand("Historian", conf, 6 if db_ports else 2, ev))

    if f.bacnet_forwarded:
        cands.append(_cand("Network Device", "low", 3,
                           [f"re-broadcasts {f.bacnet_forwarded} BACnet NPDU(s) of other devices "
                            "(Forwarded-NPDU): acts as a BACnet BBMD / router function"]))

    if f.scan_targets:
        hosts, ports = f.scan_targets
        cands.append(_cand("Workstation", "medium", 9,
                           [f"scan-like behaviour: TCP SYN to {ports} distinct port(s) on {hosts} host(s) "
                            "(most not completed) - likely a scanning/assessment or attacker host",
                            "industrial requests from this host are probes, not process control"]))

    # ---------------- IT / infrastructure
    if f.l2_infra:
        cands.append(_cand("Network Device", "high", 8,
                           [f"MAC {dev.mac} sends switch/bridge control frames ({', '.join(sorted(f.l2_infra))})"]))
    if f.mac_ip_count > 2 and dev.mac in dev.arp_macs:
        cands.append(_cand("Network Device", "medium", 5,
                           [f"MAC {dev.mac} is the source for {f.mac_ip_count} different IPs "
                            "(router/gateway forwarding off-subnet traffic)"]))
    if "network" in vcat and not cli and not srv_protocols:
        cands.append(_cand("Network Device", "low", 2, [f"MAC vendor is a network equipment vendor ({vendor['name']})"]))

    if f.it_server:
        ev = [f"serves {p} to {len(f.it_server_peers[p])} client(s)" for p in sorted(f.it_server)]
        conf = "medium" if sum(len(v) for v in f.it_server_peers.values()) >= 2 or len(f.it_server) >= 2 else "low"
        cands.append(_cand("Server", conf, 5 if conf == "medium" else 3, ev))
    elif f.suspected_server:
        cands.append(_cand("Server", "low", 1,
                           [f"answers on well-known port(s) of {', '.join(sorted(f.suspected_server))} "
                            "(port-only, protocol not confirmed)"]))
    if f.it_client and not f.it_server and not srv_protocols:
        ev = [f"client of {p} ({n} flow(s))" for p, n in sorted(f.it_client.items())]
        cands.append(_cand("Workstation", "low", 2 if cli else 3, ev))

    if not cands:
        ev = ["insufficient evidence: no confirmed protocol role, no infrastructure frames"]
        if dev.tx_packets == 0:
            ev.append("device never transmitted (only seen as a destination)")
        return {"role": "Unknown", "confidence": "low", "evidence": ev, "alternatives": []}

    cands.sort(key=lambda c: (c["score"], CONF_RANK[c["confidence"]]), reverse=True)
    best = cands[0]
    alts = []
    seen = {best["role"]}
    for c in cands[1:]:
        if c["role"] in seen:
            continue
        seen.add(c["role"])
        alts.append({"role": c["role"], "confidence": c["confidence"], "evidence": c["evidence"]})
    return {"role": best["role"], "confidence": best["confidence"], "evidence": best["evidence"],
            "alternatives": alts}

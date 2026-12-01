"""Hints of potentially suspicious communication (all are inferences)."""

from __future__ import annotations

from collections import Counter, defaultdict

from .analyzer import Analysis, resolved_direction
import ipaddress

from .protocols import ICS_PROTOCOLS, PORT_HINTS, REMOTE_ACCESS
from .protocols.base import AUTH, CONTROL, EXCEPTION, PROGRAM, RECON, TIME, WRITE

FLAG_TEXT = {
    WRITE: "write / configuration-change operations",
    CONTROL: "control operations (start/stop/restart/operate)",
    PROGRAM: "program / firmware transfer operations",
    AUTH: "password / security function use",
    TIME: "PLC clock set / time synchronisation",
    RECON: "device identification / enumeration requests",
}
FLAG_CONF = {PROGRAM: "high", CONTROL: "high", AUTH: "medium", WRITE: "medium", TIME: "medium", RECON: "low"}
STD_PORTS = {
    "Modbus/TCP": {502}, "S7comm": {102}, "S7comm-plus": {102}, "COTP (ISO-on-TCP)": {102},
    "EtherNet/IP": {44818, 2222}, "DNP3": {20000}, "IEC 60870-5-104": {2404}, "BACnet/IP": {47808},
    "OPC UA": {4840, 4843},
}


def _ts(t: float) -> str:
    from datetime import UTC, datetime

    return datetime.fromtimestamp(t, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast


def find_suspicious(an: Analysis) -> list[dict]:
    hints: list[dict] = []

    # 1. impactful ICS operations, grouped per (requester, responder, protocol, flag)
    groups: dict = defaultdict(lambda: {"count": 0, "first": None, "ops": Counter()})
    exc: dict = defaultdict(lambda: {"count": 0, "first": None, "ops": Counter()})
    for fl in an.flows.values():
        if fl.protocol not in ICS_PROTOCOLS:
            continue
        for (src, _proto, direction, flag, op), (n, t) in fl.flagged.items():
            proto = fl.protocol
            d = resolved_direction(fl, src, direction)
            peer = fl.b if src == fl.a else fl.a
            if flag == EXCEPTION:
                g = exc[(src[0], peer[0], proto)]
            elif d == "request":
                g = groups[(src[0], peer[0], proto, flag)]
            else:
                continue
            g["count"] += n
            g["first"] = t if g["first"] is None else min(g["first"], t)
            g["ops"][op] += n
    for (src, dst, proto, flag), g in sorted(groups.items(), key=lambda x: x[1]["first"]):
        ops = ", ".join(f"{o} x{n}" for o, n in g["ops"].most_common(6))
        note = "Operation is observed; whether it is authorised cannot be determined from traffic."
        if proto == "S7comm" and any("Download Block" in o or "Download Ended" in o for o in g["ops"]):
            note += (" In S7 block download the PLC itself sends 'Download Block' Job requests to pull the "
                     "block from the programming device, so the PLC appears as the requester here.")
        hints.append({
            "type": f"ics_{flag}",
            "title": f"{proto} {FLAG_TEXT[flag]} from {src} to {dst}",
            "confidence": FLAG_CONF[flag],
            "evidence": [f"{g['count']} request PDU(s) decoded from payload: {ops}",
                         f"first seen {_ts(g['first'])}"],
            "note": note,
            "hosts": [src, dst],
        })
    for (src, dst, proto), g in exc.items():
        ops = ", ".join(f"{o} x{n}" for o, n in g["ops"].most_common(4))
        hints.append({
            "type": "ics_error_responses",
            "title": f"{proto} error/exception messages from {src} to {dst}",
            "confidence": "medium",
            "evidence": [f"{g['count']} PDU(s) with error/exception status: {ops}"],
            "note": "May indicate invalid/unsupported requests (probing, misconfiguration or malformed traffic).",
            "hosts": [src, dst],
        })

    # 2. several requesters for one ICS responder; flag minority ones
    per_server: dict = defaultdict(Counter)
    for fl in an.flows.values():
        if fl.protocol in ICS_PROTOCOLS and fl.protocol_status == "confirmed" and fl.requester and fl.server:
            if fl.requester["ip"] != fl.server["ip"]:
                per_server[(fl.server["ip"], fl.protocol)][fl.requester["ip"]] += fl.packets
    for (srv, proto), reqs in per_server.items():
        if len(reqs) < 2:
            continue
        total = sum(reqs.values())
        for r, n in reqs.items():
            share = n / total
            if share < 0.10:
                hints.append({
                    "type": "unexpected_requester",
                    "title": f"Infrequent {proto} requester {r} -> {srv}",
                    "confidence": "low",
                    "evidence": [f"{r} accounts for {max(share * 100, 0.1):.1f}% ({n} of {total}) of {proto} packets to {srv}; "
                                 f"main requester(s): {', '.join(x for x, _ in reqs.most_common(2) if x != r)}"],
                    "note": "Could be a legitimate maintenance host; verify against the asset inventory.",
                    "hosts": [r, srv],
                })

    # 3. ICS protocol confirmed on a non-standard port
    nonconf: dict = defaultdict(lambda: [0, 0, []])
    nonstd: dict = defaultdict(lambda: [0, set(), 0])
    for fl in an.flows.values():
        if fl.protocol in STD_PORTS and fl.protocol_status == "confirmed" and fl.a[1] is not None:
            if not ({fl.a[1], fl.b[1]} & STD_PORTS[fl.protocol]):
                cli = fl.client["ip"] if fl.client else fl.a[0]
                srv = fl.server if fl.server else {"ip": fl.b[0], "port": fl.b[1]}
                g = nonstd[(cli, srv["ip"], fl.protocol)]
                g[0] += 1
                g[1].add(srv["port"])
                g[2] += fl.det_packets.get(fl.protocol, 0)
        # 4. payload on an ICS port that does not match the ICS signature (aggregated per server)
        if fl.protocol_status.startswith("suspected") and fl.unmatched_payload_packets and \
                fl.protocol in STD_PORTS:
            srv = fl.server["ip"] if fl.server else fl.b[0]
            cli = fl.client["ip"] if fl.client else fl.a[0]
            g = nonconf[(cli, srv, fl.protocol)]
            g[0] += 1
            g[1] += fl.unmatched_payload_packets
            g[2].append(fl.key)

    for (cli, srv, proto), (nflows, ports, npk) in nonstd.items():
        hints.append({
            "type": "nonstandard_port",
            "title": f"{proto} on non-standard port(s) {cli} -> {srv}",
            "confidence": "medium",
            "evidence": [f"{npk} packet(s) in {nflows} flow(s) matched the {proto} signature on server port(s) "
                         f"{', '.join(map(str, sorted(ports)[:10]))}"],
            "note": "Payload signature matched although the registered port was not used "
                    "(tunnelling, gateways, or scanners replaying ICS payloads to many ports).",
            "hosts": [cli, srv],
        })
    for (cli, srv, proto), (nflows, npk, keys) in nonconf.items():
        hints.append({
            "type": "nonconforming_payload",
            "title": f"Payload on {proto} port does not match its signature ({cli} -> {srv})",
            "confidence": "low",
            "evidence": [f"{npk} payload packet(s) in {nflows} flow(s) did not match the {proto} signature",
                         "example flows: " + "; ".join(keys[:3])],
            "note": "Could be another protocol, PDUs split across TCP segments, or malformed/fuzzed traffic.",
            "hosts": [cli, srv],
        })

    # 4b. repeated TCP connections to an ICS port that never carry application data
    empty: dict = defaultdict(lambda: [0, None, None])
    for fl in an.flows.values():
        if fl.transport == "TCP" and fl.client and fl.server and not fl.payload_packets \
                and fl.protocol in STD_PORTS and fl.client["evidence"].startswith("sent TCP SYN"):
            g = empty[(fl.client["ip"], fl.server["ip"], fl.server["port"], fl.protocol)]
            g[0] += 1
            g[1] = fl.first if g[1] is None else min(g[1], fl.first)
            g[2] = fl.last if g[2] is None else max(g[2], fl.last)
    for (cli, srv, port, proto), (n, first, last) in empty.items():
        if n >= 5:
            hints.append({
                "type": "empty_ics_connections",
                "title": f"{n} TCP connections from {cli} to {srv}:{port} ({proto} port) without application data",
                "confidence": "medium" if n >= 20 else "low",
                "evidence": [f"{n} connections established/attempted between {_ts(first)} and {_ts(last)}; "
                             "no payload other than TCP keep-alives"],
                "note": "Typical for connection checks, aborted sessions or reachability probing.",
                "hosts": [cli, srv],
            })

    # 5. scan-like behaviour: many distinct targets/ports with SYN, few established
    syn_targets: dict = defaultdict(set)
    syn_hosts: dict = defaultdict(set)
    failed: Counter = Counter()
    for fl in an.flows.values():
        if fl.transport != "TCP":
            continue
        for s in fl.syn_from:
            d = fl.b if s == fl.a else fl.a
            syn_targets[(s[0], d[0])].add(d[1])
            syn_hosts[(s[0], d[1])].add(d[0])
            if not fl.synack_from or fl.rst_from.get(d):
                failed[s[0]] += 1
    for (src, dst), ports in syn_targets.items():
        if len(ports) >= 10:
            hints.append({
                "type": "port_scan",
                "title": f"Port-scan-like behaviour {src} -> {dst}",
                "confidence": "high" if len(ports) >= 50 else "medium",
                "evidence": [f"TCP SYN to {len(ports)} distinct ports of {dst}",
                             f"{failed[src]} connection attempt(s) from {src} not completed/reset"],
                "note": "",
                "hosts": [src, dst],
            })
    sweeps: dict = defaultdict(lambda: [set(), set()])
    for (src, port), hosts in syn_hosts.items():
        if len(hosts) >= 10:
            sweeps[src][0].add(port)
            sweeps[src][1] |= hosts
    for src, (ports, hosts) in sweeps.items():
        names = sorted({PORT_HINTS[("TCP", p)] for p in ports if ("TCP", p) in PORT_HINTS})
        hints.append({
            "type": "host_sweep",
            "title": f"Host sweep from {src}: {len(ports)} TCP port(s) probed on >=10 hosts each",
            "confidence": "high" if len(ports) >= 10 else "medium",
            "evidence": [f"{len(hosts)} distinct target hosts; ports e.g. "
                         f"{', '.join(map(str, sorted(ports)[:15]))}"
                         + (f"; services: {', '.join(names[:12])}" if names else "")],
            "note": "",
            "hosts": [src],
        })
    scanners = {h["hosts"][0] for h in hints if h["type"] in ("port_scan", "host_sweep")}
    icmp_targets: dict = defaultdict(set)
    for (s, d, t), _n in an.icmp_counts.items():
        if t == 8:
            icmp_targets[s].add(d)
    for s, ds in icmp_targets.items():
        if len(ds) >= 10:
            hints.append({"type": "icmp_sweep", "title": f"ICMP echo sweep from {s}", "confidence": "medium",
                          "evidence": [f"ICMP echo requests to {len(ds)} distinct hosts"], "note": "",
                          "hosts": [s]})

    # 6a. remote-access / VPN services and traffic to public IP addresses
    remote: dict = defaultdict(lambda: [0, 0, None, set()])
    public: dict = defaultdict(lambda: defaultdict(int))
    for fl in an.flows.values():
        if fl.protocol in REMOTE_ACCESS and fl.client and fl.server and fl.pkts_ab and fl.pkts_ba \
                and fl.payload_packets and fl.client["ip"] not in scanners:
            g = remote[(fl.client["ip"], fl.protocol, fl.protocol_status)]
            g[0] += 1
            g[1] += fl.packets
            g[2] = fl.first if g[2] is None else min(g[2], fl.first)
            g[3].add(f"{fl.server['ip']}:{fl.server['port']}")
        for x, y in ((fl.a[0], fl.b[0]), (fl.b[0], fl.a[0])):
            if _private(x) and _public(y):
                public[x][y] += fl.packets
    for (cli, proto, status), (n, pk, first, servers) in remote.items():
        hints.append({
            "type": "remote_access",
            "title": f"Remote-access/VPN service {proto} used by {cli} ({len(servers)} server(s))",
            "confidence": "medium" if status == "confirmed" else "low",
            "evidence": [f"{n} bidirectional flow(s) with payload, {pk} packet(s), first seen {_ts(first)}; "
                         f"protocol {status}; servers: {', '.join(sorted(servers)[:8])}"],
            "note": "Remote access paths into OT networks should be inventoried and controlled.",
            "hosts": [cli] + sorted(servers)[:8],
        })
    for inside, outs in public.items():
        top = sorted(outs.items(), key=lambda x: -x[1])
        hints.append({
            "type": "public_ip_communication",
            "title": f"{inside} communicates with {len(outs)} public IP address(es)",
            "confidence": "low",
            "evidence": ["; ".join(f"{ip} ({n} pkts)" for ip, n in top[:5])],
            "note": "Internet connectivity from an ICS segment may be expected (DNS/NTP/updates) or a policy gap.",
            "hosts": [inside],
        })

    # 6. ARP: one IP announced by several MACs
    ip_macs: dict = defaultdict(set)
    for _ts_, op, psrc, hwsrc, _pdst, _smac in an.arp_events:
        if psrc and psrc != "0.0.0.0" and hwsrc:
            ip_macs[psrc].add(hwsrc)
    for ip, macs in ip_macs.items():
        if len(macs) > 1:
            hints.append({"type": "arp_conflict", "title": f"IP {ip} claimed by {len(macs)} MAC addresses (ARP)",
                          "confidence": "medium", "evidence": [f"ARP sender MACs: {', '.join(sorted(macs))}"],
                          "note": "Possible ARP spoofing, failover pair, or address change during capture.",
                          "hosts": [ip]})
    return hints

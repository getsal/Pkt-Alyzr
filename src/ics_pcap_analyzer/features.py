"""Per-device behavioural features derived from resolved flows (input to inference rules)."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .analyzer import Analysis, periodicity, resolved_direction
from .protocols import ICS_PROTOCOLS

L2_INFRA = {"STP", "LLDP", "CDP/VTP", "PVST+", "MRP"}


@dataclass
class IcsPeerStats:
    requests: int = 0
    responses: int = 0
    ops: Counter = field(default_factory=Counter)
    flags: Counter = field(default_factory=Counter)
    timestamps: list = field(default_factory=list)


@dataclass
class DeviceFeatures:
    ip: str
    # protocol -> peer ip -> stats, where this device is the requester
    ics_client: dict = field(default_factory=lambda: defaultdict(lambda: defaultdict(IcsPeerStats)))
    # protocol -> peer ip -> stats, where this device is the responder
    ics_server: dict = field(default_factory=lambda: defaultdict(lambda: defaultdict(IcsPeerStats)))
    it_server: Counter = field(default_factory=Counter)  # protocol -> flows
    it_client: Counter = field(default_factory=Counter)
    it_server_peers: dict = field(default_factory=lambda: defaultdict(set))
    suspected_server: Counter = field(default_factory=Counter)
    l2_infra: set = field(default_factory=set)
    mac_ip_count: int = 0
    bacnet_forwarded: int = 0
    scan_targets: tuple | None = None  # (distinct hosts, distinct ports) when scan-like


def compute_features(an: Analysis) -> dict[str, DeviceFeatures]:
    feats = {ip: DeviceFeatures(ip) for ip in an.devices}

    for fl in an.flows.values():
        endpoints = {fl.a, fl.b}
        if fl.protocol in ICS_PROTOCOLS and fl.protocol_status == "confirmed":
            for (src_ep, proto, direction, op), n in fl.ops.items():
                if proto not in ICS_PROTOCOLS:
                    continue
                proto = fl.protocol
                d = resolved_direction(fl, src_ep, direction)
                peer = next(iter(endpoints - {src_ep}), src_ep)
                if d == "request" and src_ep[0] in feats:
                    st = feats[src_ep[0]].ics_client[proto][peer[0]]
                    st.ops[op] += n
                    st.requests += n
                elif d == "response" and src_ep[0] in feats:
                    st = feats[src_ep[0]].ics_server[proto][peer[0]]
                    st.ops[op] += n
                    st.responses += n
            for (src_ep, _proto, direction, flag, _op), (n, _ts) in fl.flagged.items():
                proto = fl.protocol
                d = resolved_direction(fl, src_ep, direction)
                peer = next(iter(endpoints - {src_ep}), src_ep)
                if src_ep[0] not in feats:
                    continue
                side = feats[src_ep[0]].ics_client if d == "request" else feats[src_ep[0]].ics_server
                side[proto][peer[0]].flags[flag] += n
            for src_ep, items in fl.ics_ts.items():
                peer = next(iter(endpoints - {src_ep}), src_ep)
                reqs = [t for t, d in items if resolved_direction(fl, src_ep, d) == "request"]
                if src_ep[0] in feats and reqs:
                    feats[src_ep[0]].ics_client[fl.protocol][peer[0]].timestamps.extend(reqs)
            for (src_ep, proto, _d, op), n in fl.ops.items():
                if op.startswith("Forwarded-NPDU") and src_ep[0] in feats:
                    feats[src_ep[0]].bacnet_forwarded += n
            # requests seen towards a server that never answered
            if fl.server and fl.server["ip"] in feats:
                feats[fl.server["ip"]].ics_server[fl.protocol][fl.client["ip"] if fl.client else "?"]
            continue
        if fl.protocol_status == "confirmed" and fl.server and fl.client:
            s, c = fl.server["ip"], fl.client["ip"]
            if s in feats:
                feats[s].it_server[fl.protocol] += 1
                feats[s].it_server_peers[fl.protocol].add(c)
            if c in feats:
                feats[c].it_client[fl.protocol] += 1
        elif fl.protocol_status.startswith("suspected") and fl.server and fl.server["ip"] in feats:
            if fl.pkts_ab and fl.pkts_ba and fl.payload_packets:
                feats[fl.server["ip"]].suspected_server[fl.protocol] += 1

    syn_t: dict = defaultdict(set)
    for fl in an.flows.values():
        if fl.transport == "TCP" and fl.syn_from and not fl.payload_packets:
            for sfrom in fl.syn_from:
                d = fl.b if sfrom == fl.a else fl.a
                syn_t[sfrom[0]].add(d)
    for ip, targets in syn_t.items():
        hosts = {t[0] for t in targets}
        ports = {t[1] for t in targets}
        if ip in feats and (len(ports) >= 10 and len(targets) >= 20 or len(hosts) >= 10 and len(targets) >= 20):
            feats[ip].scan_targets = (len(hosts), len(ports))
    for ip, dev in an.devices.items():
        f = feats[ip]
        mac = dev.mac
        if mac:
            f.mac_ip_count = len(an.mac_ips.get(mac, ()))
            l2 = an.l2_devices.get(mac)
            if l2:
                f.l2_infra = set(l2.protocols) & L2_INFRA
    return feats


def polling_summary(stats: IcsPeerStats) -> dict | None:
    return periodicity(stats.timestamps)

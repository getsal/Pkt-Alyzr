"""Aggregation of dissected packets into capture / device / flow statistics.

This module only *counts what was observed* and resolves flow direction.
Interpretation (roles, suspicious activity) lives in :mod:`roles` and
:mod:`suspicious`.
"""

from __future__ import annotations

import ipaddress
import os
import statistics
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field

from .dissect import PacketInfo, dissect
from .progress import CancelFlag, Progress, check_cancel
from .protocols import ICS_PROTOCOLS, PORT_HINTS, port_hint
from .reader import check_input, iter_packets

SYN, ACK, RST, FIN = 0x02, 0x10, 0x04, 0x01
ICMP_TYPES = {0: "echo-reply", 3: "destination-unreachable", 4: "source-quench", 5: "redirect",
              8: "echo-request", 11: "time-exceeded", 12: "parameter-problem", 13: "timestamp", 14: "timestamp-reply"}
_ERR_WORDS = ("exception", "error", "Error", "status 0x", "return code", "IIN2", "unknown")
EPHEMERAL_MIN = 1024


# ---------------------------------------------------------------------------
@dataclass
class Flow:
    transport: str
    a: tuple  # (ip, port) canonical lower endpoint
    b: tuple
    packets: int = 0
    bytes: int = 0
    first: float = 0.0
    last: float = 0.0
    pkts_ab: int = 0
    bytes_ab: int = 0
    pkts_ba: int = 0
    bytes_ba: int = 0
    syn_from: set = field(default_factory=set)
    syn_seqs: set = field(default_factory=set)
    synack_from: set = field(default_factory=set)
    rst_from: Counter = field(default_factory=Counter)
    payload_packets: int = 0
    unmatched_payload_packets: int = 0
    retransmissions: int = 0
    keepalives: int = 0
    seen_segments: dict = field(default_factory=dict)  # bounded FIFO of recent segments
    det_packets: Counter = field(default_factory=Counter)  # protocol -> packets with signature match
    det_evidence: dict = field(default_factory=dict)
    basic_packets: Counter = field(default_factory=Counter)
    # (src endpoint, protocol, direction|None, operation) -> count
    ops: Counter = field(default_factory=Counter)
    # (src endpoint, protocol, direction|None, flag, operation) -> [count, first_ts]
    flagged: dict = field(default_factory=dict)
    # src endpoint -> list of timestamps of ICS PDUs (direction resolved later)
    ics_ts: dict = field(default_factory=lambda: defaultdict(list))
    dir_counts: Counter = field(default_factory=Counter)  # (src endpoint, direction) -> n
    fields: dict = field(default_factory=lambda: defaultdict(lambda: defaultdict(set)))
    # ---- resolved in finalize()
    protocol: str = ""
    protocol_status: str = ""
    protocol_evidence: str = ""
    client: dict | None = None
    server: dict | None = None
    requester: dict | None = None

    @property
    def key(self) -> str:
        if self.a[1] is None:
            return f"{self.transport} {self.a[0]} <-> {self.b[0]}"
        return f"{self.transport} {self.a[0]}:{self.a[1]} <-> {self.b[0]}:{self.b[1]}"


@dataclass
class Device:
    ip: str
    src_macs: Counter = field(default_factory=Counter)
    arp_macs: set = field(default_factory=set)
    dst_macs: Counter = field(default_factory=Counter)
    tx_packets: int = 0
    tx_bytes: int = 0
    rx_packets: int = 0
    rx_bytes: int = 0
    first: float | None = None
    last: float | None = None
    peers: Counter = field(default_factory=Counter)
    dst_bcast_rx: int = 0
    hostnames: dict = field(default_factory=dict)  # name -> set(sources)
    identity: dict = field(default_factory=dict)  # key -> (value, source)
    # filled from flows
    server_ports: set = field(default_factory=set)
    client_ports: Counter = field(default_factory=Counter)
    protocols: dict = field(default_factory=lambda: defaultdict(set))  # protocol -> {"client","server",...}

    def touch(self, ts: float) -> None:
        self.first = ts if self.first is None else min(self.first, ts)
        self.last = ts if self.last is None else max(self.last, ts)

    @property
    def mac(self) -> str | None:
        if self.arp_macs:
            return sorted(self.arp_macs)[0]
        if self.src_macs:
            return self.src_macs.most_common(1)[0][0]
        return None


@dataclass
class L2Device:
    mac: str
    packets: int = 0
    bytes: int = 0
    protocols: Counter = field(default_factory=Counter)
    first: float | None = None
    last: float | None = None


@dataclass
class Analysis:
    file: str
    file_format: str
    packets: int = 0
    bytes: int = 0
    first: float | None = None
    last: float | None = None
    warnings: list = field(default_factory=list)
    undecoded: int = 0
    l2_counts: Counter = field(default_factory=Counter)
    transport_counts: Counter = field(default_factory=Counter)
    sig_packets: Counter = field(default_factory=Counter)  # protocol -> packets with payload signature
    devices: dict = field(default_factory=dict)  # ip -> Device
    endpoints: dict = field(default_factory=dict)  # every IP (incl. broadcast) -> Device
    l2_devices: dict = field(default_factory=dict)  # mac -> L2Device (all MACs)
    flows: dict = field(default_factory=dict)  # ((transport, a, b), generation) -> Flow
    flow_gen: dict = field(default_factory=dict)
    ip_conv: dict = field(default_factory=dict)  # (ipA, ipB) -> [pkts_ab, bytes_ab, pkts_ba, bytes_ba, first, last]
    mac_ips: dict = field(default_factory=lambda: defaultdict(set))
    arp_events: list = field(default_factory=list)
    icmp_counts: Counter = field(default_factory=Counter)
    hostname_obs: list = field(default_factory=list)
    # name resolutions for IPs that never appeared in the traffic (kept for reference only)
    unattached_names: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
def _is_special(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return a.is_multicast or a.is_unspecified or ip == "255.255.255.255"


def _is_ip_literal(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        return False


def _bcast_mac(mac: str | None) -> bool:
    return bool(mac) and (mac == "ff:ff:ff:ff:ff:ff" or int(mac[:2], 16) & 1 == 1)


PROGRESS_INTERVAL_S = 0.1
CHECK_EVERY = 4096


def analyze_file(path: str, progress: Callable[[Progress], None] | None = None,
                 cancel: CancelFlag | None = None) -> Analysis:
    """Analyse a capture. ``progress`` and ``cancel`` are optional hooks for interactive front ends;
    a set ``cancel`` flag raises :class:`AnalysisCancelled`."""
    fmt = check_input(path)
    an = Analysis(file=str(path), file_format=fmt)
    from .reader import InputError

    position: list = []
    size = os.path.getsize(path) if progress else 0
    last_report = 0.0

    def report(stage: str) -> None:
        pos = position[0]() if position and stage == "reading" else size
        progress(Progress(an.packets, an.bytes, min(pos, size), size, stage))

    for pkt in iter_packets(path, an.warnings, position.append if progress else None):
        check_cancel(cancel)
        try:
            info = dissect(pkt)
        except Exception as e:  # malformed packet: count it, keep going
            an.undecoded += 1
            if an.undecoded <= 3:
                an.warnings.append(f"Packet {an.packets + 1} could not be dissected: {type(e).__name__}")
            info = PacketInfo(ts=float(pkt.time), length=int(getattr(pkt, "wirelen", None) or len(pkt)),
                              decoded=False)
        add_packet(an, info)
        if progress and (an.packets == 1 or time.monotonic() - last_report >= PROGRESS_INTERVAL_S):
            last_report = time.monotonic()
            report("reading")
    if an.packets == 0:
        raise InputError("Capture contains no readable packets.", 5)
    if progress:
        report("finalizing")
    finalize(an, cancel)
    return an


def add_packet(an: Analysis, info: PacketInfo) -> None:
    an.packets += 1
    an.bytes += info.length
    an.first = info.ts if an.first is None else min(an.first, info.ts)
    an.last = info.ts if an.last is None else max(an.last, info.ts)
    if not info.decoded:
        an.undecoded += 1

    if info.src_mac:
        l2 = an.l2_devices.setdefault(info.src_mac, L2Device(info.src_mac))
        l2.packets += 1
        l2.bytes += info.length
        l2.protocols[info.l2_proto or (f"IPv{info.ip_version}" if info.ip_version else "other")] += 1
        l2.first = info.ts if l2.first is None else min(l2.first, info.ts)
        l2.last = info.ts if l2.last is None else max(l2.last, info.ts)

    if info.l2_proto:
        an.l2_counts[info.l2_proto] += 1
    if info.arp:
        op, psrc, hwsrc, pdst = info.arp
        an.arp_events.append((info.ts, op, psrc, hwsrc, pdst, info.src_mac))
        if psrc and psrc != "0.0.0.0" and hwsrc:
            an.mac_ips[hwsrc].add(psrc)
    if info.src_ip is None:
        return

    an.transport_counts[info.transport] += 1
    if info.transport == "ICMP" and info.icmp_type is not None:
        an.icmp_counts[(info.src_ip, info.dst_ip, info.icmp_type)] += 1

    src = an.endpoints.setdefault(info.src_ip, Device(info.src_ip))
    dst = an.endpoints.setdefault(info.dst_ip, Device(info.dst_ip))
    src.tx_packets += 1
    src.tx_bytes += info.length
    dst.rx_packets += 1
    dst.rx_bytes += info.length
    src.touch(info.ts)
    dst.touch(info.ts)
    src.peers[info.dst_ip] += 1
    dst.peers[info.src_ip] += 1
    if info.src_mac:
        src.src_macs[info.src_mac] += 1
        an.mac_ips[info.src_mac].add(info.src_ip)
    if info.dst_mac:
        dst.dst_macs[info.dst_mac] += 1
        if _bcast_mac(info.dst_mac):
            dst.dst_bcast_rx += 1

    an.hostname_obs.extend(info.hostnames)

    # conversations (tshark conv,ip compatible)
    ka, kb = sorted((info.src_ip, info.dst_ip))
    conv = an.ip_conv.setdefault((ka, kb), [0, 0, 0, 0, info.ts, info.ts])
    if info.src_ip == ka:
        conv[0] += 1
        conv[1] += info.length
    else:
        conv[2] += 1
        conv[3] += info.length
    conv[4] = min(conv[4], info.ts)
    conv[5] = max(conv[5], info.ts)

    # flows
    s_ep = (info.src_ip, info.sport)
    d_ep = (info.dst_ip, info.dport)
    a, b = sorted((s_ep, d_ep), key=lambda e: (e[0], e[1] if e[1] is not None else -1))
    fkey = (info.transport, a, b)
    gen = an.flow_gen.get(fkey, 0)
    fl = an.flows.get((fkey, gen))
    if fl is not None and info.transport == "TCP" and info.tcp_flags & SYN and not info.tcp_flags & ACK \
            and fl.syn_seqs and info.tcp_seq not in fl.syn_seqs:
        # new connection re-using the same 4-tuple (new ISN): separate flow, like tshark's tcp.stream
        gen += 1
        an.flow_gen[fkey] = gen
        fl = None
    if fl is None:
        fl = an.flows[(fkey, gen)] = Flow(info.transport, a, b, first=info.ts, last=info.ts)
    fl.packets += 1
    fl.bytes += info.length
    fl.first = min(fl.first, info.ts)
    fl.last = max(fl.last, info.ts)
    if s_ep == a:
        fl.pkts_ab += 1
        fl.bytes_ab += info.length
    else:
        fl.pkts_ba += 1
        fl.bytes_ba += info.length
    if info.transport == "TCP":
        f = info.tcp_flags
        if f & SYN and not f & ACK:
            fl.syn_from.add(s_ep)
            fl.syn_seqs.add(info.tcp_seq)
        elif f & SYN and f & ACK:
            fl.synack_from.add(s_ep)
        if f & RST:
            fl.rst_from[s_ep] += 1
    if info.transport == "TCP" and info.payload_len == 1 and not info.app and info.tcp_flags & ACK \
            and not info.tcp_flags & (SYN | FIN | RST):
        fl.keepalives += 1  # TCP keep-alive probe (1 garbage byte): not application payload
        return
    if info.payload_len:
        fl.payload_packets += 1
        if info.transport == "TCP" and info.tcp_seq is not None:
            seg = (s_ep, info.tcp_seq, info.payload_len)
            if seg in fl.seen_segments:
                # TCP retransmission / duplicate capture: counted in packets and bytes like
                # tshark conv/endpoints, but not decoded again (tshark does not dissect them either).
                fl.retransmissions += 1
                return
            fl.seen_segments[seg] = None
            if len(fl.seen_segments) > 512:
                del fl.seen_segments[next(iter(fl.seen_segments))]
    if info.icmp_type is not None:
        fl.fields["ICMP"]["types"].add(f"{info.src_ip}: {ICMP_TYPES.get(info.icmp_type, info.icmp_type)}")
    if info.app_basic:
        fl.basic_packets[info.app_basic] += 1
        an.sig_packets[info.app_basic] += 1
        if info.basic_dir:
            fl.dir_counts[(s_ep, info.basic_dir)] += 1
        for k, v in info.basic_fields.items():
            if len(fl.fields[info.app_basic][k]) < 50:
                fl.fields[info.app_basic][k].add(v)
    elif info.app:
        det = info.app
        fl.det_packets[det.protocol] += 1
        fl.det_evidence.setdefault(det.protocol, det.evidence)
        an.sig_packets[det.protocol] += 1
        fl.dir_counts[(s_ep, det.direction)] += 1
        for op in det.operations or [det.protocol]:
            fl.ops[(s_ep, det.protocol, det.direction, op)] += 1
        err_ops = [o for o in det.operations if any(k in o for k in _ERR_WORDS)]
        for flag in det.flags:
            ops = err_ops if (flag == "exception" and err_ops) else (det.operations or [det.protocol])
            for op in ops:
                k = (s_ep, det.protocol, det.direction, flag, op)
                if k in fl.flagged:
                    fl.flagged[k][0] += 1
                else:
                    fl.flagged[k] = [1, info.ts]
        if det.protocol in ICS_PROTOCOLS:
            fl.ics_ts[s_ep].append((info.ts, det.direction))
        for k, v in det.fields.items():
            vals = v if isinstance(v, list) else [v]
            for x in vals:
                fl.fields[det.protocol][k].add(x)
        for k, v in det.identity.items():
            src.identity.setdefault(k, (v, f"{det.protocol} payload from {info.src_ip}"))
        if det.protocol == "HTTP":
            host = det.fields.get("host", "").split(":")[0]
            if det.direction == "request" and host and not _is_ip_literal(host):
                dst.hostnames.setdefault(host, set()).add(
                    f"HTTP Host header sent by {info.src_ip} (client-supplied)")
            if det.direction == "response" and "server" in det.fields:
                src.identity.setdefault("http_server", (det.fields["server"], "HTTP Server response header"))
        if det.protocol == "TLS" and "sni" in det.fields:
            dst.hostnames.setdefault(det.fields["sni"], set()).add(
                f"TLS SNI sent by {info.src_ip} (client-supplied)")
    elif info.payload_len:
        fl.unmatched_payload_packets += 1


# ---------------------------------------------------------------------------
def _well_known(transport: str, port: int | None) -> bool:
    return port is not None and (port < EPHEMERAL_MIN or (transport, port) in PORT_HINTS)


def _resolve_client(fl: Flow) -> None:
    a, b = fl.a, fl.b

    def ep(e, conf, ev):
        return {"ip": e[0], "port": e[1], "confidence": conf, "evidence": ev}

    other = {a: b, b: a}
    if fl.transport == "TCP" and len(fl.syn_from) == 1:
        c = next(iter(fl.syn_from))
        fl.client = ep(c, "high", "sent TCP SYN (connection initiator)")
        fl.server = ep(other[c], "high", "received TCP SYN" + (" and answered SYN/ACK" if other[c] in fl.synack_from else ""))
        return
    if fl.transport == "TCP" and len(fl.synack_from) == 1:
        s = next(iter(fl.synack_from))
        fl.server = ep(s, "high", "sent TCP SYN/ACK (SYN not captured)")
        fl.client = ep(other[s], "high", "received TCP SYN/ACK")
        return
    req = Counter({e: n for (e, d), n in fl.dir_counts.items() if d == "request"})
    resp = Counter({e: n for (e, d), n in fl.dir_counts.items() if d == "response"})
    for e in (a, b):
        score = req[e] + resp[other[e]]
        if score and req[other[e]] + resp[e] == 0:
            fl.client = ep(e, "high", f"sent {req[e]} protocol request(s) identified by payload; peer sent {resp[other[e]]} response(s)")
            fl.server = ep(other[e], "high", "answered protocol requests (payload signature)")
            return
    if a[1] is not None:
        wa, wb = _well_known(fl.transport, a[1]), _well_known(fl.transport, b[1])
        if wa != wb:
            s = a if wa else b
            conf = "medium" if (other[s][1] or 0) >= EPHEMERAL_MIN else "low"
            fl.server = ep(s, conf, f"uses well-known port {s[1]}; peer uses port {other[s][1]} (handshake not captured)")
            fl.client = ep(other[s], conf, f"uses non-well-known port {other[s][1]}")
            return
        if a[1] != b[1] and min(a[1], b[1]) < 49152 <= max(a[1], b[1]):
            s = a if a[1] < b[1] else b
            fl.server = ep(s, "low", f"lower port {s[1]} vs ephemeral port {other[s][1]}")
            fl.client = ep(other[s], "low", f"ephemeral port {other[s][1]}")


def _resolve_protocol(fl: Flow) -> None:
    ics = [(p, n) for p, n in fl.det_packets.items() if p in ICS_PROTOCOLS]
    if ics:
        rank = {"COTP (ISO-on-TCP)": 0}
        best = max(ics, key=lambda x: (rank.get(x[0], 1), x[1]))[0]
        fl.protocol, fl.protocol_status = best, "confirmed"
        fl.protocol_evidence = f"{fl.det_packets[best]} packet(s) matched: {fl.det_evidence[best]}"
        return
    if fl.det_packets or fl.basic_packets:
        allc = fl.det_packets + fl.basic_packets
        best = allc.most_common(1)[0][0]
        fl.protocol, fl.protocol_status = best, "confirmed"
        ev = fl.det_evidence.get(best) or "structure validated by scapy dissector"
        fl.protocol_evidence = f"{allc[best]} packet(s) matched: {ev}"
        return
    if fl.transport not in ("TCP", "UDP"):
        fl.protocol, fl.protocol_status = fl.transport, "confirmed"
        fl.protocol_evidence = "IP header protocol field"
        return
    hint = port_hint(fl.transport, fl.a[1], fl.b[1])
    if hint:
        fl.protocol = hint
        fl.protocol_status = "suspected (port-only)"
        if fl.payload_packets:
            fl.protocol_evidence = (f"well-known port only; {fl.unmatched_payload_packets} payload packet(s) "
                                    "did NOT match the protocol signature")
        else:
            fl.protocol_evidence = "well-known port only; no payload observed (e.g. handshake/scan only)"
        return
    fl.protocol = fl.transport
    fl.protocol_status = "unidentified"
    fl.protocol_evidence = ("no payload signature matched" if fl.payload_packets else "no payload")


def finalize(an: Analysis, cancel: CancelFlag | None = None) -> None:
    check_cancel(cancel)
    # Devices = unicast IPs (exclude multicast/broadcast-only destinations)
    for ip, dev in an.endpoints.items():
        if _is_special(ip):
            continue
        if dev.tx_packets == 0 and dev.rx_packets and dev.dst_bcast_rx == dev.rx_packets:
            continue  # subnet broadcast address (only ever an L2-broadcast destination)
        an.devices[ip] = dev
    for h in an.hostname_obs:
        target = h.ip
        if target is None and h.mac:
            ips = sorted(ip for ip in an.mac_ips.get(h.mac, ()) if ip in an.devices)
            target = ips[0] if ips else None
        if target in an.devices:
            an.devices[target].hostnames.setdefault(h.name, set()).add(h.source)
        elif target:
            an.unattached_names.setdefault(target, {}).setdefault(h.name, set()).add(h.source)
    for _, op, psrc, hwsrc, _pdst, _smac in an.arp_events:
        if op == 2 and psrc in an.devices and hwsrc:
            an.devices[psrc].arp_macs.add(hwsrc)

    for i, fl in enumerate(an.flows.values()):
        if i % CHECK_EVERY == 0:
            check_cancel(cancel)
        _resolve_protocol(fl)
        _resolve_client(fl)
        cli = (fl.client["ip"], fl.client["port"]) if fl.client else None
        # requester: client unless payload direction says otherwise
        req = Counter({e: n for (e, d), n in fl.dir_counts.items() if d == "request"})
        if req:
            r = req.most_common(1)[0][0]
            fl.requester = {"ip": r[0], "port": r[1], "requests": req[r],
                            "evidence": f"sent {req[r]} {fl.protocol} request PDU(s) (payload)"}
        elif any(d == "response" for (_e, d) in fl.dir_counts):
            resp = Counter({e: n for (e, d), n in fl.dir_counts.items() if d == "response"})
            r_ep = resp.most_common(1)[0][0]
            other = fl.b if r_ep == fl.a else fl.a
            fl.requester = {"ip": other[0], "port": other[1], "requests": None,
                            "evidence": f"peer sent {resp[r_ep]} {fl.protocol} response PDU(s); "
                                        "requests not decodable"}
        elif cli and fl.protocol_status == "confirmed" and fl.dir_counts:
            fl.requester = {"ip": cli[0], "port": cli[1], "requests": None,
                            "evidence": "connection initiator (direction not visible in payload)"}
        for e, role in ((fl.a, None), (fl.b, None)):
            dev = an.devices.get(e[0])
            if not dev:
                continue
            if fl.server and (fl.server["ip"], fl.server["port"]) == e:
                role = "server"
                if e[1] is not None:
                    dev.server_ports.add((fl.transport, e[1]))
            elif fl.client and (fl.client["ip"], fl.client["port"]) == e:
                role = "client"
                if e[1] is not None:
                    dev.client_ports[(fl.transport, e[1])] += 1
            else:
                role = "peer"
            label = fl.protocol if fl.protocol_status == "confirmed" else f"{fl.protocol} (suspected)"
            dev.protocols[label].add(role)


def resolved_direction(fl: Flow, src_ep: tuple, direction: str | None) -> str | None:
    if direction:
        return direction
    if fl.requester:
        return "request" if (fl.requester["ip"], fl.requester["port"]) == src_ep else "response"
    if fl.client:
        return "request" if (fl.client["ip"], fl.client["port"]) == src_ep else "response"
    return None


def periodicity(timestamps: list[float], burst_gap: float = 0.05) -> dict | None:
    """Detect periodic polling: cluster PDUs into bursts, then look at burst intervals."""
    if len(timestamps) < 5:
        return None
    ts = sorted(timestamps)
    starts = [ts[0]]
    for prev, cur in zip(ts, ts[1:]):
        if cur - prev > burst_gap:
            starts.append(cur)
    iv = [b - a for a, b in zip(starts, starts[1:])]
    if len(iv) < 4:
        return None
    mean = statistics.fmean(iv)
    med = statistics.median(iv)
    if mean <= 0 or med <= 0:
        return None
    cv = statistics.pstdev(iv) / mean
    # robust regularity: share of intervals within +-25 % of the median (tolerates capture gaps)
    regular = sum(1 for x in iv if abs(x - med) <= 0.25 * med) / len(iv)
    return {"interval_s": round(med, 3), "cv": round(cv, 2), "regularity": round(regular, 2),
            "cycles": len(starts), "periodic": regular >= 0.6}

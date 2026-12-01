"""Compare Pkt-Alyzr output with tshark / capinfos statistics.

Usage: uv run python scripts/validate_tshark.py pcaps/*/*.pcap* > out/validation_raw.md

Compares: capture totals (capinfos), IPv4 conversations (-z conv,ip),
TCP/UDP conversations (-z conv,tcp / conv,udp), IPv4 endpoints
(-z endpoints,ip) and protocol frame counts (-z io,phs).
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

from ics_pcap_analyzer.analyzer import analyze_file
from ics_pcap_analyzer.report import build_report

TSHARK = "/opt/homebrew/bin/tshark"
CAPINFOS = "/opt/homebrew/bin/capinfos"

# tshark phs name -> list of our protocol names whose signature packet counts are summed
PHS_MAP = {
    "mbtcp": ["Modbus/TCP"],
    "cotp": ["S7comm", "S7comm-plus", "COTP (ISO-on-TCP)"],
    "s7comm": ["S7comm"],
    "enip": ["EtherNet/IP"],
    "dnp3": ["DNP3"],
    "iec60870_104": ["IEC 60870-5-104"],
    "bvlc": ["BACnet/IP"],
    "opcua": ["OPC UA"],
    "http": ["HTTP"],
    "tls": ["TLS"],
    "dns": ["DNS"],
    "dhcp": ["DHCP"],
    "nbns": ["NBNS"],
    "arp": ["ARP"],
    "stp": ["STP"],
    "lldp": ["LLDP"],
}
_B = r"(\d+)\s+(\d+(?:\.\d+)?\s+(?:bytes|kB|MB|GB))"
CONV_RE = re.compile(rf"^(\S+)\s+<->\s+(\S+)\s+{_B}\s+{_B}\s+{_B}")
EP_RE = re.compile(rf"^(\S+)\s+{_B}\s+{_B}\s+{_B}")


class Size:
    """tshark prints large byte counts with SI units (e.g. '12 kB'); compare at that precision."""

    MULT = {"bytes": 1, "kB": 1000, "MB": 1000**2, "GB": 1000**3}

    def __init__(self, text: str):
        num, unit = text.split()
        self.value, self.unit = float(num), unit

    def matches(self, n: int) -> bool:
        if self.unit == "bytes":
            return int(self.value) == n
        # tshark truncates (12918 bytes -> "12 kB")
        return int(n / self.MULT[self.unit]) == int(self.value) or round(n / self.MULT[self.unit]) == round(self.value)

    def __repr__(self) -> str:
        return f"{self.value:g} {self.unit}"


def _same(t, a) -> bool:
    return a is not None and t[0] == a[0] and t[1].matches(a[1])


def run(*args: str) -> str:
    return subprocess.run(args, capture_output=True, text=True, check=False).stdout


def _num(s: str) -> int:
    return int(s.replace(",", ""))


def tshark_conv(path: str, kind: str) -> dict:
    out = {}
    for line in run(TSHARK, "-r", path, "-q", "-z", f"conv,{kind}").splitlines():
        m = CONV_RE.match(line.strip())
        if m:
            a, b = m.group(1), m.group(2)
            out.setdefault(frozenset((a, b)), []).append((_num(m.group(7)), Size(m.group(8))))
    return out


def tshark_endpoints(path: str) -> dict:
    out = {}
    for line in run(TSHARK, "-r", path, "-q", "-z", "endpoints,ip").splitlines():
        m = EP_RE.match(line.strip())
        if m:
            out[m.group(1)] = (_num(m.group(2)), Size(m.group(3)))
    return out


def tshark_phs(path: str) -> dict:
    out = {}
    for line in run(TSHARK, "-r", path, "-q", "-z", "io,phs").splitlines():
        m = re.match(r"^\s*(?:\.\.\.)?(\S+)\s+frames:(\d+)\s+bytes:(\d+)", line)
        if m and m.group(1) not in out:
            out[m.group(1)] = int(m.group(2))
    return out


# tshark display filter selecting *request* PDUs of each ICS protocol, and our protocol name
REQUEST_FILTERS = {
    "Modbus/TCP": 'mbtcp && _ws.col.info contains "Query"',
    "S7comm": "s7comm.header.rosctr == 1",
    "DNP3": "dnp3.al.func < 129",
    "EtherNet/IP": "cip.rr == 0",
    "IEC 60870-5-104": "iec60870_asdu.causetx == 6",
    "BACnet/IP": "bacapp.type == 0 || bvlc.function == 0x05 || (bacapp.unconfirmed_service == 8 && bvlc.function != 0x04)",
}


def tshark_request_pairs(path: str, flt: str) -> set:
    out = run(TSHARK, "-r", path, "-Y", flt, "-T", "fields", "-e", "ip.src", "-e", "ip.dst")
    return {tuple(line.split("\t")[:2]) for line in out.splitlines() if "\t" in line}


def tcp_syn_clients(path: str) -> set:
    out = run(TSHARK, "-r", path, "-Y", "tcp.flags.syn == 1 && tcp.flags.ack == 0", "-T", "fields",
              "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst", "-e", "tcp.dstport")
    return {tuple(line.split("\t")) for line in out.splitlines() if line}


def capinfos(path: str) -> dict:
    line = run(CAPINFOS, "-T", "-r", "-c", "-d", "-u", "-a", "-e", "-S", path).strip().split("\t")
    return {"packets": int(line[1]), "bytes": int(line[2]), "duration": float(line[3]),
            "start": float(line[4]), "end": float(line[5])}


def compare(path: str) -> tuple[list, list]:
    r = build_report(analyze_file(path), max_flows=None, max_groups=None)
    rows, diffs = [], []

    def row(metric, t, a, ok=None):
        ok = (t == a) if ok is None else ok
        rows.append((metric, t, a, "OK" if ok else "DIFF"))
        if not ok:
            diffs.append(metric)

    ci = capinfos(path)
    o = r["capture"]["observed"]
    row("packets", ci["packets"], o["packets"])
    row("bytes", ci["bytes"], o["bytes"])
    row("duration_s", round(ci["duration"], 3), o["duration_s"], abs(ci["duration"] - o["duration_s"]) < 0.002)

    tconv = {k: v[0] for k, v in tshark_conv(path, "ip").items()}
    aconv = {frozenset((c["a"], c["b"])): (c["packets"], c["bytes"]) for c in r["ip_conversations"]
             if ":" not in c["a"]}
    row("IPv4 conversations (count)", len(tconv), len(aconv))
    mism = [k for k in tconv if not _same(tconv[k], aconv.get(k))]
    row("IPv4 conversations with different pkts/bytes", 0, len(mism))

    for kind in ("tcp", "udp"):
        tc = tshark_conv(path, kind)
        af: dict = {}
        for f in r["flows"]:
            if f["observed"]["transport"] == kind.upper():
                a, b = f["observed"]["endpoint_a"], f["observed"]["endpoint_b"]
                af.setdefault(frozenset((f"{a['ip']}:{a['port']}", f"{b['ip']}:{b['port']}")), []).append(
                    (f["observed"]["packets"], f["observed"]["bytes"]))
        # a 4-tuple can carry several connections (port reuse): compare the sorted per-connection lists
        row(f"{kind.upper()} conversations (count)", sum(map(len, tc.values())), sum(map(len, af.values())))
        mism = [k for k in tc if k not in af or len(tc[k]) != len(af[k]) or not all(
            _same(t, x) for t, x in zip(sorted(tc[k], key=lambda y: y[0]), sorted(af[k], key=lambda y: y[0])))]
        row(f"{kind.upper()} conversations with different pkts/bytes", 0, len(mism))

    tep = tshark_endpoints(path)  # noqa: E501
    aep = defaultdict(lambda: [0, 0])
    for c in r["ip_conversations"]:
        for ip in (c["a"], c["b"]):
            aep[ip][0] += c["packets"]
            aep[ip][1] += c["bytes"]
    row("IPv4 endpoints (count)", len(tep), len([k for k in aep if ":" not in k]))
    mism = [k for k in tep if not _same(tep[k], tuple(aep.get(k, (0, 0))))]
    row("IPv4 endpoints with different pkts/bytes", 0, len(mism))
    devs = {d["ip"] for d in r["devices"]}
    excluded = sorted(set(tep) - devs)
    rows.append(("devices (app) vs endpoints (tshark)", len(tep), len(devs),
                 "OK" if not excluded else f"INFO excluded non-unicast: {', '.join(excluded)}"))

    syn = tcp_syn_clients(path)
    ours_cli = set()
    for f in r["flows"]:
        c, sv = f["inferences"]["client"], f["inferences"]["server"]
        if f["observed"]["transport"] == "TCP" and c and c["evidence"].startswith("sent TCP SYN"):
            ours_cli.add((c["ip"], str(c["port"]), sv["ip"], str(sv["port"])))
    row("TCP client = SYN sender (flows)", len(syn), len(ours_cli), syn == ours_cli)

    for proto, flt in REQUEST_FILTERS.items():
        tp = tshark_request_pairs(path, flt)
        ours = set()
        for f in r["flows"]:
            if f["derived"]["protocol"] != proto:
                continue
            a, b = f["observed"]["endpoint_a"]["ip"], f["observed"]["endpoint_b"]["ip"]
            for key in f["observed"]["operations"]:
                src, d = key.split(" ", 1)[0], key.split(" ", 2)[1].rstrip(":")
                if d == "request" and not key.split(": ", 1)[1].startswith("Forwarded-NPDU"):
                    ours.add((src, b if src == a else a))
        if not tp and not ours:
            continue
        row(f"{proto} requester->responder pairs", sorted(tp), sorted(ours), tp == ours)

    phs = tshark_phs(path)
    sig = r["capture"]["derived"]["signature_packet_counts"]
    l2 = {p["protocol"]: p["packets"] for p in r["capture"]["derived"]["protocols"]}
    for tname, ours in PHS_MAP.items():
        if tname not in phs and not any(sig.get(x) or (x in ("ARP", "STP", "LLDP") and l2.get(x)) for x in ours):
            continue
        a = sum(sig.get(x, 0) or (l2.get(x, 0) if x in ("ARP", "STP", "LLDP") else 0) for x in ours)
        row(f"frames: {tname}", phs.get(tname, 0), a)
    return rows, diffs


def main(paths: list[str]) -> None:
    print("| PCAP | Metric | tshark/capinfos | pkt-alz | Result |")
    print("|---|---|---:|---:|---|")
    summary = []
    for p in paths:
        rows, diffs = compare(p)
        for m, t, a, res in rows:
            print(f"| {Path(p).name} | {m} | {t} | {a} | {res} |")
        summary.append((Path(p).name, len(rows), len(diffs), diffs))
    print()
    print("| PCAP | checks | diffs | diff metrics |")
    print("|---|---:|---:|---|")
    for name, n, d, ds in summary:
        print(f"| {name} | {n} | {d} | {', '.join(ds) or '-'} |")


if __name__ == "__main__":
    main(sys.argv[1:])

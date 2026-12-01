"""Merge several Pkt-Alyzr JSON reports (e.g. consecutive capture files) into Markdown tables.

Usage: uv run python scripts/summarize_reports.py out/mystery/Mystery3.json out/mystery/Mystery2.json ...

Prints: capture overview, union device table (per-file role), industrial request matrix and
suspicious-hint counts. Values are copied from the reports; nothing is re-inferred here.
"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path


def _ip_key(ip: str):
    try:
        return (0, tuple(int(x) for x in ip.split(".")))
    except ValueError:
        return (1, ip)


def main(paths: list[str]) -> None:
    reps = [(Path(p).stem, json.loads(Path(p).read_text())) for p in paths]
    names = [n for n, _ in reps]

    print("### Capture overview\n")
    print("| File | Start (UTC) | End (UTC) | Duration s | Packets | Bytes | Devices | ICS confirmed | ICS port-only |")
    print("|---|---|---|---:|---:|---:|---:|---|---|")
    for n, r in reps:
        o, d = r["capture"]["observed"], r["capture"]["derived"]
        print(f"| {n} | {o['start']} | {o['end']} | {o['duration_s']} | {o['packets']} | {o['bytes']} | "
              f"{d['device_count']} | {', '.join(d['ics_protocols_confirmed'])} | "
              f"{', '.join(d['ics_protocols_suspected']) or '-'} |")

    devs: dict = defaultdict(dict)
    for n, r in reps:
        for dv in r["devices"]:
            devs[dv["ip"]][n] = dv
    print(f"\n### Devices (union of {len(devs)} unicast IPs)\n")
    print("| IP | MAC | Vendor (derived) | Hostname (derived) | Tx/Rx pkts (sum) | " +
          " | ".join(f"Role {n}" for n in names) + " |")
    print("|---|---|---|---|---:|" + "---|" * len(names))
    for ip in sorted(devs, key=_ip_key):
        per = devs[ip]
        any_d = next(iter(per.values()))
        macs = sorted({d["observed"]["mac"] for d in per.values() if d["observed"]["mac"]})
        vend = sorted({d["derived"]["vendor"]["name"] for d in per.values() if d["derived"]["vendor"]})
        gw = any(d["derived"].get("mac_note") for d in per.values())
        hosts = sorted({h["name"] for d in per.values() for h in d["derived"]["hostnames"]})
        tx = sum(d["observed"]["tx_packets"] for d in per.values())
        rx = sum(d["observed"]["rx_packets"] for d in per.values())
        roles = []
        for n in names:
            d = per.get(n)
            roles.append(f"{d['inferences']['role']['role']} ({d['inferences']['role']['confidence']})" if d else "-")
        del any_d
        print(f"| {ip} | {', '.join(macs) or '-'}{' (gateway MAC)' if gw else ''} | {', '.join(vend) or '-'} | "
              f"{', '.join(hosts)[:60] or '-'} | {tx}/{rx} | " + " | ".join(roles) + " |")

    print("\n### Industrial requests (requester -> responder, payload-confirmed PDUs, all files)\n")
    print("| Requester | Responder | Protocol | Requests | Main operations | Files |")
    print("|---|---|---|---:|---|---|")
    agg: dict = defaultdict(lambda: [0, Counter(), set()])
    for n, r in reps:
        for dv in r["devices"]:
            for proto, sides in dv["observed"]["ics_activity"].items():
                for e in sides.get("as_requester", []):
                    g = agg[(dv["ip"], e["peer"], proto)]
                    g[0] += e["requests"]
                    g[1].update(e["operations"])
                    g[2].add(n)
    for (req, resp, proto), (cnt, ops, files) in sorted(agg.items(), key=lambda x: -x[1][0]):
        top = ", ".join(f"{k} x{v}" for k, v in ops.most_common(4))
        print(f"| {req} | {resp} | {proto} | {cnt} | {top[:160]} | {', '.join(sorted(files))} |")

    print("\n### Suspicious-hint counts by type\n")
    print("| Type | " + " | ".join(names) + " |")
    print("|---|" + "---:|" * len(names))
    types = sorted({h["type"] for _, r in reps for h in r["inferences"]["suspicious"]})
    for t in types:
        print(f"| {t} | " + " | ".join(str(sum(1 for h in r["inferences"]["suspicious"] if h["type"] == t))
                                      for _, r in reps) + " |")


if __name__ == "__main__":
    main(sys.argv[1:])

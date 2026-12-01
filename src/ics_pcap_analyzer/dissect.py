"""Per-packet dissection into a flat :class:`PacketInfo` record."""

from __future__ import annotations

from dataclasses import dataclass, field

from .reader import logging  # noqa: F401  (ensures scapy logging is silenced first)

from scapy.layers.dhcp import BOOTP, DHCP  # noqa: E402
from scapy.layers.dns import DNS  # noqa: E402
from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: E402
from scapy.layers.inet6 import IPv6  # noqa: E402
from scapy.layers.l2 import ARP, Dot3, Ether  # noqa: E402

try:  # optional layer, available in scapy >= 2.4
    from scapy.layers.netbios import NBNSHeader  # noqa: E402
except ImportError:  # pragma: no cover
    NBNSHeader = None

from .protocols import Detection, detect_payload  # noqa: E402

L2_MULTICAST = {
    "01:80:c2:00:00:00": "STP",
    "01:80:c2:00:00:0e": "LLDP",
    "01:00:0c:cc:cc:cc": "CDP/VTP",
    "01:00:0c:cc:cc:cd": "PVST+",
}
ETHERTYPES = {0x9000: "Loopback (CTP)", 0x88CC: "LLDP", 0x8892: "PROFINET", 0x88A4: "EtherCAT", 0x88B8: "IEC 61850 GOOSE",
              0x88BA: "IEC 61850 SV", 0x88E3: "MRP", 0x88F7: "PTP", 0x86DD: "IPv6", 0x0800: "IPv4",
              0x0806: "ARP", 0x8100: "VLAN"}


@dataclass(slots=True)
class HostnameObs:
    name: str
    source: str
    ip: str | None = None
    mac: str | None = None


@dataclass(slots=True)
class PacketInfo:
    ts: float
    length: int
    src_mac: str | None = None
    dst_mac: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    ip_version: int | None = None
    transport: str | None = None  # TCP / UDP / ICMP / ICMPv6 / other IP proto name
    sport: int | None = None
    dport: int | None = None
    tcp_flags: int = 0
    tcp_seq: int | None = None
    payload_len: int = 0
    l2_proto: str | None = None  # non-IP frame protocol (ARP, STP, LLDP, ...)
    app: Detection | None = None  # payload signature match
    app_basic: str | None = None  # DNS / DHCP / NBNS from scapy dissection
    basic_dir: str | None = None  # request/response for DNS/DHCP/NBNS
    basic_fields: dict = field(default_factory=dict)
    arp: tuple | None = None  # (op, psrc, hwsrc, pdst)
    icmp_type: int | None = None
    hostnames: list[HostnameObs] = field(default_factory=list)
    decoded: bool = True


def _mac(v) -> str | None:
    return str(v).lower() if v else None


def dissect(pkt) -> PacketInfo:
    info = PacketInfo(ts=float(pkt.time), length=int(getattr(pkt, "wirelen", None) or len(pkt)))
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        info.src_mac, info.dst_mac = _mac(eth.src), _mac(eth.dst)
    elif pkt.haslayer(Dot3):
        d3 = pkt[Dot3]
        info.src_mac, info.dst_mac = _mac(d3.src), _mac(d3.dst)

    if pkt.haslayer(ARP):
        a = pkt[ARP]
        info.l2_proto = "ARP"
        info.arp = (int(a.op), a.psrc, _mac(a.hwsrc), a.pdst)
        return info

    ip = None
    if pkt.haslayer(IP):
        ip = pkt[IP]
        info.ip_version = 4
        info.src_ip, info.dst_ip = ip.src, ip.dst
    elif pkt.haslayer(IPv6):
        ip = pkt[IPv6]
        info.ip_version = 6
        info.src_ip, info.dst_ip = ip.src, ip.dst

    if ip is None:
        info.l2_proto = L2_MULTICAST.get(info.dst_mac or "")
        if not info.l2_proto and pkt.haslayer(Ether):
            et = pkt[Ether].type
            info.l2_proto = ETHERTYPES.get(et, f"EtherType 0x{et:04x}")
        if not info.l2_proto:
            info.l2_proto = "LLC" if pkt.haslayer(Dot3) else "unknown"
            info.decoded = pkt.haslayer(Dot3)
        return info

    if pkt.haslayer(TCP):
        l4 = pkt[TCP]
        info.transport = "TCP"
        info.tcp_flags = int(l4.flags)
        info.tcp_seq = int(l4.seq)
    elif pkt.haslayer(UDP):
        l4 = pkt[UDP]
        info.transport = "UDP"
    else:
        l4 = None
        if pkt.haslayer(ICMP):
            info.transport = "ICMP"
            info.icmp_type = int(pkt[ICMP].type)
        elif info.ip_version == 6 and ip.nh == 58:
            info.transport = "ICMPv6"
        else:
            proto = ip.proto if info.ip_version == 4 else ip.nh
            info.transport = f"IP proto {proto}"
        return info

    info.sport, info.dport = int(l4.sport), int(l4.dport)
    payload = _l4_payload(ip, l4, info)
    info.payload_len = len(payload)
    _basic_app(pkt, info)
    if payload and info.app_basic is None:
        info.app = detect_payload(payload, info.transport, info.sport, info.dport)
    return info


def _l4_payload(ip, l4, info: PacketInfo) -> bytes:
    """Transport payload trimmed by IP/UDP length fields (drops Ethernet padding)."""
    data = bytes(l4.payload)
    try:
        if info.transport == "UDP" and l4.len:
            return data[: max(int(l4.len) - 8, 0)]
        if info.transport == "TCP":
            hdr = int(l4.dataofs or 5) * 4
            if info.ip_version == 4 and ip.len:
                return data[: max(int(ip.len) - int(ip.ihl or 5) * 4 - hdr, 0)]
            if info.ip_version == 6 and ip.plen and ip.nh == 6:
                return data[: max(int(ip.plen) - hdr, 0)]
    except (TypeError, ValueError):
        pass
    return data


def _basic_app(pkt, info: PacketInfo) -> None:
    """DNS / DHCP / NBNS: structurally validated through scapy's dissector."""
    ports = {info.sport, info.dport}
    if pkt.haslayer(DHCP) and pkt.haslayer(BOOTP) and ports & {67, 68}:
        info.app_basic = "DHCP"
        b = pkt[BOOTP]
        info.basic_dir = "request" if int(b.op) == 1 else "response"
        opts = {o[0]: o[1] for o in pkt[DHCP].options if isinstance(o, tuple) and len(o) >= 2}
        name = opts.get("hostname")
        mt = opts.get("message-type")
        if mt is not None:
            info.basic_fields["message_types"] = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK",
                                                  6: "NAK", 7: "RELEASE", 8: "INFORM"}.get(mt, mt)
        if name:
            if isinstance(name, bytes):
                name = name.decode("latin-1", errors="replace")
            mac = ":".join(f"{c:02x}" for c in bytes(b.chaddr)[:6])
            ip = opts.get("requested_addr") or (b.ciaddr if b.ciaddr != "0.0.0.0" else None)
            info.hostnames.append(HostnameObs(name.strip("\x00"), "DHCP option 12 (client hostname)", ip, mac))
        return
    if pkt.haslayer(DNS) and ports & {53, 5353, 5355}:
        d = pkt[DNS]
        info.app_basic = "mDNS" if 5353 in ports else ("LLMNR" if 5355 in ports else "DNS")
        info.basic_dir = "response" if int(d.qr) else "request"
        try:
            if d.qdcount and d.qd is not None:
                q = d.qd[0] if hasattr(d.qd, "__getitem__") else d.qd
                qn = q.qname.decode(errors="replace") if isinstance(q.qname, bytes) else str(q.qname)
                info.basic_fields["query_names"] = qn.rstrip(".")
            if d.qr:
                rc = int(d.rcode)
                info.basic_fields["rcode"] = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
                                              4: "NOTIMP", 5: "REFUSED"}.get(rc, str(rc))
        except (IndexError, AttributeError):
            pass
        if d.qr and d.ancount:
            try:
                ans = d.an
                for i in range(min(int(d.ancount), 32)):
                    rr = ans[i] if hasattr(ans, "__getitem__") else None
                    if rr is None:
                        break
                    if getattr(rr, "type", None) in (1, 28):
                        name = rr.rrname.decode() if isinstance(rr.rrname, bytes) else str(rr.rrname)
                        info.hostnames.append(
                            HostnameObs(name.rstrip("."), f"{info.app_basic} answer (A/AAAA) from {info.src_ip}",
                                        str(rr.rdata), None))
            except (IndexError, AttributeError, UnicodeDecodeError):
                pass
        return
    if NBNSHeader is not None and 137 in ports and pkt.haslayer(NBNSHeader):
        info.app_basic = "NBNS"
        info.basic_dir = "response" if getattr(pkt[NBNSHeader], "RESPONSE", 0) else "request"
        try:
            layer = pkt[NBNSHeader].payload
            name = getattr(layer, "QUESTION_NAME", None) or getattr(layer, "RR_NAME", None)
            addr = getattr(layer, "NB_ADDRESS", None)
            if addr is None and hasattr(layer, "ADDR_ENTRY") and layer.ADDR_ENTRY:
                addr = layer.ADDR_ENTRY[0].NB_ADDRESS
            if name and addr and pkt[NBNSHeader].RESPONSE == 1 or (name and addr and pkt[NBNSHeader].OPCODE == 5):
                n = name.decode(errors="replace") if isinstance(name, bytes) else str(name)
                info.hostnames.append(HostnameObs(n.strip(), "NBNS registration/response", str(addr), None))
        except (AttributeError, IndexError):
            pass

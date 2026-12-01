"""Helpers that synthesise protocol payloads / pcaps for tests."""

from __future__ import annotations

import struct

from ics_pcap_analyzer.protocols.ics import dnp3_crc
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

HMI = ("10.0.0.10", "00:0c:29:00:00:10")
PLC = ("10.0.0.20", "00:0e:8c:00:00:20")  # Siemens OUI
EWS = ("10.0.0.30", "00:1d:09:00:00:30")  # Dell OUI


def mbap(tid: int, unit: int, pdu: bytes) -> bytes:
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def tpkt_cotp_dt(s7: bytes) -> bytes:
    cotp = b"\x02\xf0\x80"
    return b"\x03\x00" + struct.pack(">H", 4 + len(cotp) + len(s7)) + cotp + s7


def s7_job(func_param: bytes, data: bytes = b"") -> bytes:
    return b"\x32\x01\x00\x00\x00\x01" + struct.pack(">HH", len(func_param), len(data)) + func_param + data


def s7_ack_data(func_param: bytes, data: bytes = b"", err: bytes = b"\x00\x00") -> bytes:
    return b"\x32\x03\x00\x00\x00\x01" + struct.pack(">HH", len(func_param), len(data)) + err + func_param + data


def dnp3_frame(ctrl: int, dst: int, src: int, user: bytes) -> bytes:
    hdr = bytes([0x05, 0x64, 5 + len(user), ctrl]) + struct.pack("<HH", dst, src)
    out = hdr + struct.pack("<H", dnp3_crc(hdr))
    for i in range(0, len(user), 16):
        blk = user[i : i + 16]
        out += blk + struct.pack("<H", dnp3_crc(blk))
    return out


def enip(cmd: int, body: bytes, session: int = 0, status: int = 0) -> bytes:
    return struct.pack("<HHII8sI", cmd, len(body), session, status, b"\x00" * 8, 0) + body


def cpf_unconnected(cip: bytes) -> bytes:
    return struct.pack("<IHH", 0, 0, 2) + struct.pack("<HH", 0, 0) + struct.pack("<HH", 0xB2, len(cip)) + cip


class Conv:
    """Builds a TCP conversation with proper handshake and sequence numbers."""

    def __init__(self, cli, srv, cport, sport, t0=1_700_000_000.0):
        self.cli, self.srv, self.cport, self.sport = cli, srv, cport, sport
        self.cseq, self.sseq = 1000, 5000
        self.t = t0
        self.pkts = []

    def _pkt(self, from_client: bool, flags: str, payload: bytes = b"", dt: float = 0.001):
        self.t += dt
        a, b = (self.cli, self.srv) if from_client else (self.srv, self.cli)
        ap, bp = (self.cport, self.sport) if from_client else (self.sport, self.cport)
        seq, ack = (self.cseq, self.sseq) if from_client else (self.sseq, self.cseq)
        p = Ether(src=a[1], dst=b[1]) / IP(src=a[0], dst=b[0]) / TCP(sport=ap, dport=bp, flags=flags, seq=seq, ack=ack)
        if payload:
            p = p / payload
        p.time = self.t
        self.pkts.append(p)
        inc = len(payload) + (1 if "S" in flags or "F" in flags else 0)
        if from_client:
            self.cseq += inc
        else:
            self.sseq += inc

    def handshake(self):
        self._pkt(True, "S")
        self._pkt(False, "SA")
        self._pkt(True, "A")
        return self

    def req(self, payload: bytes, dt: float = 0.001):
        self._pkt(True, "PA", payload, dt)
        return self

    def resp(self, payload: bytes, dt: float = 0.001):
        self._pkt(False, "PA", payload, dt)
        return self


def udp(src, dst, sport, dport, payload, t):
    p = Ether(src=src[1], dst=dst[1]) / IP(src=src[0], dst=dst[0]) / UDP(sport=sport, dport=dport) / payload
    p.time = t
    return p


def write(path, pkts):
    wrpcap(str(path), sorted(pkts, key=lambda p: p.time))
    return path

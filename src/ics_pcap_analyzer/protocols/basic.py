"""Signature detectors for common IT application protocols carried in TCP/UDP payloads.

DNS, DHCP and NBNS are recognised from scapy's dissection in :mod:`dissect`
(their structure is validated there); this module handles text/record based
protocols that are identified from raw payload bytes.
"""

from __future__ import annotations

import re

from .base import Detection

_HTTP_REQ = re.compile(rb"^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE) \S+ HTTP/1\.[01]\r?\n")
_HTTP_RESP = re.compile(rb"^HTTP/1\.[01] (\d{3})")
_HDR = re.compile(rb"\r?\n(Host|Server|User-Agent): ?([^\r\n]{1,200})", re.I)


def detect_http(p: bytes) -> Detection | None:
    m = _HTTP_REQ.match(p)
    if m:
        det = Detection("HTTP", "request", evidence="HTTP/1.x request line")
        det.operations.append(f"HTTP {m.group(1).decode()}")
    else:
        m = _HTTP_RESP.match(p)
        if not m:
            return None
        det = Detection("HTTP", "response", evidence="HTTP/1.x status line")
        det.operations.append(f"HTTP response {m.group(1).decode()}")
    for k, v in _HDR.findall(p[:4096]):
        det.fields[k.decode().lower()] = v.decode("latin-1").strip()
    return det


TLS_CT = {0x14: "ChangeCipherSpec", 0x15: "Alert", 0x16: "Handshake", 0x17: "ApplicationData"}


def detect_tls(p: bytes) -> Detection | None:
    if len(p) < 5 or p[0] not in TLS_CT or p[1] != 0x03 or p[2] > 0x04:
        return None
    ln = (p[3] << 8) | p[4]
    if ln == 0 or ln > 18432:
        return None
    if p[0] != 0x16 and len(p) != 5 + ln and len(p) < 5 + ln:
        return None
    det = Detection("TLS", None, evidence="TLS record header (content type, version 0x03xx, length)")
    det.operations.append(f"TLS {TLS_CT[p[0]]}")
    if p[0] == 0x16 and len(p) >= 6:
        if p[5] == 0x01:
            det.direction = "request"
            det.operations[-1] = "TLS ClientHello"
            sni = _sni(p)
            if sni:
                det.fields["sni"] = sni
        elif p[5] == 0x02:
            det.direction = "response"
            det.operations[-1] = "TLS ServerHello"
    return det


def _sni(p: bytes) -> str | None:
    try:
        pos = 5 + 4 + 2 + 32
        pos += 1 + p[pos]
        pos += 2 + int.from_bytes(p[pos : pos + 2], "big")
        pos += 1 + p[pos]
        end = pos + 2 + int.from_bytes(p[pos : pos + 2], "big")
        pos += 2
        while pos + 4 <= min(end, len(p)):
            et = int.from_bytes(p[pos : pos + 2], "big")
            el = int.from_bytes(p[pos + 2 : pos + 4], "big")
            if et == 0 and el > 5:
                n = int.from_bytes(p[pos + 7 : pos + 9], "big")
                return p[pos + 9 : pos + 9 + n].decode("ascii", errors="replace")
            pos += 4 + el
    except IndexError:
        return None
    return None


def detect_ssh(p: bytes) -> Detection | None:
    if p.startswith(b"SSH-") and b"\n" in p[:256]:
        det = Detection("SSH", None, evidence="SSH identification string 'SSH-'")
        det.fields["banner"] = p.split(b"\n", 1)[0].decode("latin-1").strip()
        det.operations.append("SSH banner")
        return det
    return None

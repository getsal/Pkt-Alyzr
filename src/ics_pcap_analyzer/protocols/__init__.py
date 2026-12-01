"""Protocol identification by payload signature (port numbers are only hints)."""

from __future__ import annotations

from .base import Detection
from .basic import detect_http, detect_ssh, detect_tls
from .ics import (
    detect_bacnet,
    detect_dnp3,
    detect_enip,
    detect_iec104,
    detect_modbus,
    detect_opcua,
    detect_tpkt,
)

ICS_PROTOCOLS = {
    "Modbus/TCP", "S7comm", "S7comm-plus", "COTP (ISO-on-TCP)", "EtherNet/IP", "DNP3",
    "IEC 60870-5-104", "BACnet/IP", "OPC UA",
}

# Well-known ports, used ONLY for "suspected (port-only)" labelling when no
# payload signature matched.  (transport, port) -> protocol
PORT_HINTS: dict[tuple[str, int], str] = {
    ("TCP", 502): "Modbus/TCP",
    ("TCP", 102): "S7comm",
    ("TCP", 44818): "EtherNet/IP",
    ("UDP", 44818): "EtherNet/IP",
    ("UDP", 2222): "EtherNet/IP",
    ("TCP", 20000): "DNP3",
    ("UDP", 20000): "DNP3",
    ("TCP", 2404): "IEC 60870-5-104",
    ("UDP", 47808): "BACnet/IP",
    ("TCP", 4840): "OPC UA",
    ("TCP", 1911): "Niagara Fox",
    ("TCP", 4911): "Niagara Fox",
    ("TCP", 9600): "OMRON FINS",
    ("UDP", 9600): "OMRON FINS",
    ("TCP", 5007): "MELSEC",
    ("TCP", 20547): "ProConOS",
    ("TCP", 1962): "PCWorx",
    ("TCP", 789): "Red Lion Crimson",
    ("TCP", 18245): "GE SRTP",
    ("TCP", 80): "HTTP",
    ("TCP", 8080): "HTTP",
    ("TCP", 443): "TLS",
    ("TCP", 22): "SSH",
    ("TCP", 21): "FTP",
    ("TCP", 23): "Telnet",
    ("TCP", 25): "SMTP",
    ("TCP", 53): "DNS",
    ("UDP", 53): "DNS",
    ("UDP", 67): "DHCP",
    ("UDP", 68): "DHCP",
    ("UDP", 69): "TFTP",
    ("UDP", 123): "NTP",
    ("UDP", 137): "NBNS",
    ("UDP", 138): "NetBIOS Datagram",
    ("TCP", 139): "NetBIOS Session",
    ("UDP", 161): "SNMP",
    ("UDP", 162): "SNMP Trap",
    ("TCP", 445): "SMB",
    ("UDP", 514): "Syslog",
    ("TCP", 1433): "MS SQL",
    ("TCP", 3306): "MySQL",
    ("TCP", 5432): "PostgreSQL",
    ("TCP", 5450): "OSIsoft PI",
    ("TCP", 3389): "RDP",
    ("TCP", 5900): "VNC",
    ("UDP", 1194): "OpenVPN",
    ("TCP", 1194): "OpenVPN",
    ("TCP", 5938): "TeamViewer",
    ("UDP", 500): "IKE (IPsec)",
    ("UDP", 4500): "IPsec NAT-T",
    ("TCP", 1723): "PPTP",
    ("UDP", 1900): "SSDP",
    ("UDP", 5353): "mDNS",
    ("UDP", 5355): "LLMNR",
}

REMOTE_ACCESS = {"OpenVPN", "TeamViewer", "IKE (IPsec)", "IPsec NAT-T", "PPTP", "RDP", "VNC", "SSH", "Telnet"}

# Protocols whose server side is commonly a historian / database.
HISTORIAN_PORTS = {1433, 3306, 5432, 5450, 5457, 5459}


def detect_payload(payload: bytes, transport: str, sport: int, dport: int) -> Detection | None:
    """Try every signature; the first structural match wins.

    Order matters only for robustness: strict ICS signatures first, then IT
    protocols.  None of them needs a specific port except IEC 104 (weak
    signature, see :func:`detect_iec104`).
    """
    if not payload:
        return None
    if transport == "TCP":
        for fn in (detect_modbus, detect_tpkt, detect_dnp3, detect_opcua, detect_iec104):
            det = fn(payload, sport, dport)
            if det:
                return det
        det = detect_enip(payload, sport, dport, "TCP")
        if det:
            return det
        return detect_http(payload) or detect_tls(payload) or detect_ssh(payload)
    if transport == "UDP":
        det = detect_bacnet(payload, sport, dport) or detect_dnp3(payload, sport, dport)
        if det:
            return det
        if 44818 in (sport, dport) or 2222 in (sport, dport):
            return detect_enip(payload, sport, dport, "UDP")
    return None


def port_hint(transport: str, sport: int | None, dport: int | None) -> str | None:
    """Return the protocol a well-known port suggests (lower port preferred)."""
    cands = [p for p in (sport, dport) if p is not None and (transport, p) in PORT_HINTS]
    if not cands:
        return None
    return PORT_HINTS[(transport, min(cands))]


__all__ = ["Detection", "ICS_PROTOCOLS", "PORT_HINTS", "REMOTE_ACCESS", "HISTORIAN_PORTS", "detect_payload", "port_hint"]

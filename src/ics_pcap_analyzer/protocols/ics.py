"""Payload signature detectors for industrial protocols.

Every detector returns a :class:`Detection` only when the payload structure is
consistent with the protocol (header constants *and* length fields). Port
numbers are used only to decide request/response direction and, for the weak
IEC 104 signature, as an extra requirement.
"""

from __future__ import annotations

import re

from .base import (
    AUTH,
    CONTROL,
    EXCEPTION,
    PROGRAM,
    RECON,
    TIME,
    WRITE,
    Detection,
    printable,
    u16be,
    u16le,
    u32le,
)

# --------------------------------------------------------------------------
# Modbus/TCP
# --------------------------------------------------------------------------
MODBUS_PORT = 502
MODBUS_FC = {
    1: "Read Coils",
    2: "Read Discrete Inputs",
    3: "Read Holding Registers",
    4: "Read Input Registers",
    5: "Write Single Coil",
    6: "Write Single Register",
    7: "Read Exception Status",
    8: "Diagnostics",
    11: "Get Comm Event Counter",
    12: "Get Comm Event Log",
    15: "Write Multiple Coils",
    16: "Write Multiple Registers",
    17: "Report Server ID",
    20: "Read File Record",
    21: "Write File Record",
    22: "Mask Write Register",
    23: "Read/Write Multiple Registers",
    24: "Read FIFO Queue",
    43: "Encapsulated Interface Transport",
}
MODBUS_WRITE_FC = {5, 6, 15, 16, 21, 22, 23}
MODBUS_EXC = {
    1: "Illegal Function",
    2: "Illegal Data Address",
    3: "Illegal Data Value",
    4: "Server Device Failure",
    5: "Acknowledge",
    6: "Server Device Busy",
    8: "Memory Parity Error",
    10: "Gateway Path Unavailable",
    11: "Gateway Target Device Failed to Respond",
}
MODBUS_DEVID_OBJ = {0: "VendorName", 1: "ProductCode", 2: "MajorMinorRevision", 3: "VendorUrl",
                    4: "ProductName", 5: "ModelName", 6: "UserApplicationName"}


def detect_modbus(p: bytes, sport: int, dport: int) -> Detection | None:
    adus = []
    off = 0
    while off + 8 <= len(p):
        pid = u16be(p, off + 2)
        length = u16be(p, off + 4)
        if pid != 0 or length < 2 or off + 6 + length > len(p):
            return None
        unit = p[off + 6]
        fc = p[off + 7]
        if (fc & 0x7F) not in MODBUS_FC:
            return None
        adus.append((unit, fc, p[off + 8 : off + 6 + length]))
        off += 6 + length
    if not adus or off != len(p):
        return None

    if dport == MODBUS_PORT and sport != MODBUS_PORT:
        direction = "request"
    elif sport == MODBUS_PORT and dport != MODBUS_PORT:
        direction = "response"
    else:
        direction = None
    if any(fc & 0x80 for _, fc, _ in adus):
        direction = "response"

    det = Detection("Modbus/TCP", direction,
                    evidence="MBAP header (protocol id 0, length matches payload, valid function code)")
    det.fields = {"unit_ids": sorted({u for u, _, _ in adus}), "function_codes": [fc for _, fc, _ in adus]}
    for unit, fc, body in adus:
        base = fc & 0x7F
        name = MODBUS_FC[base]
        if fc & 0x80:
            code = body[0] if body else None
            det.operations.append(f"fc={base} {name} -> exception {code} {MODBUS_EXC.get(code, '')}".rstrip())
            det.flags.add(EXCEPTION)
            det.fields.setdefault("exception_codes", []).append(code)
            continue
        op = f"fc={base} {name}"
        if base in MODBUS_WRITE_FC:
            det.flags.add(WRITE)
        if base == 8 and len(body) >= 2:
            sub = u16be(body, 0)
            op += f" (sub-function {sub})"
            if sub in (1, 4):  # restart communications / force listen only
                det.flags.add(CONTROL)
        if base in (17, 43):
            det.flags.add(RECON)
        det.operations.append(op)
        if base == 43 and direction == "response" and len(body) >= 6 and body[0] == 0x0E:
            det.identity.update(_modbus_devid(body))
        if base == 17 and direction == "response" and body:
            s = printable(body[1 : 1 + body[0]])
            if len(s) >= 3:
                det.identity["modbus_server_id"] = s
    return det


def _modbus_devid(body: bytes) -> dict:
    out = {}
    n = body[5]
    pos = 6
    for _ in range(n):
        if pos + 2 > len(body):
            break
        oid, ln = body[pos], body[pos + 1]
        val = printable(body[pos + 2 : pos + 2 + ln])
        out[f"modbus_{MODBUS_DEVID_OBJ.get(oid, f'object_{oid}')}"] = val
        pos += 2 + ln
    return out


# --------------------------------------------------------------------------
# TPKT / COTP / S7comm
# --------------------------------------------------------------------------
S7_PORT = 102
S7_ROSCTR = {1: "Job", 2: "Ack", 3: "Ack_Data", 7: "Userdata"}
S7_FUNC = {
    0x00: "CPU services",
    0x04: "Read Var",
    0x05: "Write Var",
    0x1A: "Request Download",
    0x1B: "Download Block",
    0x1C: "Download Ended",
    0x1D: "Start Upload",
    0x1E: "Upload",
    0x1F: "End Upload",
    0x28: "PI-Service",
    0x29: "PLC Stop",
    0xF0: "Setup Communication",
}
S7_FUNC_FLAGS = {
    0x05: {WRITE},
    0x1A: {PROGRAM}, 0x1B: {PROGRAM}, 0x1C: {PROGRAM},
    0x1D: {PROGRAM}, 0x1E: {PROGRAM}, 0x1F: {PROGRAM},
    0x28: {CONTROL},
    0x29: {CONTROL},
}
S7_UD_GROUP = {1: "Programmer commands", 2: "Cyclic data", 3: "Block functions", 4: "CPU functions",
               5: "Security", 6: "PBC BSEND/BRECV", 7: "Time functions", 0xF: "NC programming"}
S7_UD_SUB = {
    (3, 1): ("List blocks", {RECON}),
    (3, 2): ("List blocks of type", {RECON}),
    (3, 3): ("Get block info", {RECON}),
    (4, 1): ("Read SZL", {RECON}),
    (4, 2): ("Message service", set()),
    (5, 1): ("PLC password", {AUTH}),
    (5, 2): ("Clean session", {AUTH}),
    (7, 1): ("Read clock", set()),
    (7, 2): ("Set clock", {TIME}),
    (7, 3): ("Read clock (following)", set()),
    (7, 4): ("Set clock", {TIME}),
    (1, 1): ("Request diag data", set()),
    (1, 2): ("VarTab", set()),
    (2, 1): ("Cyclic memory", set()),
}
COTP_TYPES = {0xE0: "CR", 0xD0: "CC", 0xF0: "DT", 0x80: "DR", 0xC0: "DC", 0x70: "ED", 0x50: "EA"}
_S7_STR = re.compile(rb"[\x20-\x7e]{6,}")


def detect_tpkt(p: bytes, sport: int, dport: int) -> Detection | None:
    """TPKT (RFC1006) + COTP, with S7comm / S7comm-plus inside DT TPDUs."""
    off = 0
    units = []
    while off + 7 <= len(p):
        if p[off] != 0x03 or p[off + 1] != 0x00:
            return None
        tlen = u16be(p, off + 2)
        if tlen < 7 or off + tlen > len(p):
            return None
        li = p[off + 4]
        ptype = p[off + 5] & 0xF0
        if ptype not in COTP_TYPES or 4 + 1 + li > tlen:
            return None
        units.append((ptype, p[off + 5 + li : off + tlen]))
        off += tlen
    if not units or off != len(p):
        return None

    if dport == S7_PORT and sport != S7_PORT:
        direction = "request"
    elif sport == S7_PORT and dport != S7_PORT:
        direction = "response"
    else:
        direction = None

    s7 = [u for u in units if u[0] == 0xF0 and u[1][:1] == b"\x32"]
    s7p = [u for u in units if u[0] == 0xF0 and u[1][:1] == b"\x72"]
    if s7:
        det = Detection("S7comm", direction,
                        evidence="TPKT (0x03 0x00) + COTP DT + S7 protocol id 0x32")
        for _, data in s7:
            _parse_s7(data, det)
        return det
    if s7p:
        det = Detection("S7comm-plus", direction,
                        evidence="TPKT (0x03 0x00) + COTP DT + S7comm-plus protocol id 0x72")
        det.operations.append("S7comm-plus PDU (not decoded)")
        return det
    det = Detection("COTP (ISO-on-TCP)", direction, evidence="TPKT (0x03 0x00) + valid COTP header")
    for ptype, _ in units:
        det.operations.append(f"COTP {COTP_TYPES[ptype]}")
    if any(t == 0xE0 for t, _ in units):
        det.direction = "request"
    elif any(t == 0xD0 for t, _ in units):
        det.direction = "response"
    return det


def _parse_s7(d: bytes, det: Detection) -> None:
    if len(d) < 10:
        det.operations.append("S7 truncated header")
        return
    rosctr = d[1]
    plen = u16be(d, 6)
    dlen = u16be(d, 8)
    hlen = 12 if rosctr in (2, 3) else 10
    det.fields.setdefault("rosctr", []).append(S7_ROSCTR.get(rosctr, f"0x{rosctr:02x}"))
    param = d[hlen : hlen + plen]
    data = d[hlen + plen : hlen + plen + dlen]
    if rosctr == 1:
        det.direction = "request"
    elif rosctr in (2, 3):
        det.direction = "response"
        if len(d) >= 12 and (d[10] or d[11]):
            det.flags.add(EXCEPTION)
            det.operations.append(f"S7 error class=0x{d[10]:02x} code=0x{d[11]:02x}")
            det.fields.setdefault("errors", []).append(f"0x{d[10]:02x}{d[11]:02x}")
    if rosctr in (1, 3) and param:
        fn = param[0]
        name = S7_FUNC.get(fn, f"function 0x{fn:02x}")
        op = f"{S7_ROSCTR.get(rosctr)} {name}"
        if fn == 0x28:
            m = re.search(rb"P_PROGRAM|_[A-Z]{4,8}", param)
            if m:
                op += f" ({m.group().decode()})"
        det.operations.append(op)
        det.fields.setdefault("functions", []).append(name)
        if rosctr == 1:
            det.flags |= S7_FUNC_FLAGS.get(fn, set())
    elif rosctr == 7 and len(param) >= 8 and param[:3] == b"\x00\x01\x12":
        method = param[4]
        tg = param[5]
        group = tg & 0x0F
        sub = param[6]
        det.direction = "request" if (tg >> 4) == 4 or method == 0x11 else "response"
        name, flags = S7_UD_SUB.get((group, sub), (f"subfunction {sub}", set()))
        op = f"Userdata {S7_UD_GROUP.get(group, f'group {group}')}: {name}"
        if group == 4 and sub == 1 and len(data) >= 6:
            szl_id = u16be(data, 4)
            op += f" (SZL-ID 0x{szl_id:04x})"
            det.fields.setdefault("szl_ids", []).append(f"0x{szl_id:04x}")
        det.operations.append(op)
        det.fields.setdefault("functions", []).append(f"{S7_UD_GROUP.get(group, group)}: {name}")
        if det.direction == "request":
            det.flags |= flags
        if det.direction == "response" and len(data) >= 1 and data[0] != 0xFF:
            det.flags.add(EXCEPTION)
            det.operations.append(f"Userdata return code 0x{data[0]:02x}")
        if det.direction == "response" and group == 4 and sub == 1:
            strings = [s.decode().strip() for s in _S7_STR.findall(data)]
            if strings:
                det.identity["s7_szl_strings"] = "; ".join(dict.fromkeys(strings))
    else:
        det.operations.append(f"{S7_ROSCTR.get(rosctr, rosctr)}")


# --------------------------------------------------------------------------
# EtherNet/IP + CIP
# --------------------------------------------------------------------------
ENIP_PORT = 44818
ENIP_IO_PORT = 2222
ENIP_CMD = {
    0x0001: "NOP?",
    0x0004: "ListServices",
    0x0063: "ListIdentity",
    0x0064: "ListInterfaces",
    0x0065: "RegisterSession",
    0x0066: "UnRegisterSession",
    0x006F: "SendRRData",
    0x0070: "SendUnitData",
    0x0072: "IndicateStatus",
    0x0073: "Cancel",
}
CIP_SERVICE = {
    0x01: "Get_Attributes_All", 0x02: "Set_Attributes_All", 0x03: "Get_Attribute_List",
    0x04: "Set_Attribute_List", 0x05: "Reset", 0x06: "Start", 0x07: "Stop", 0x08: "Create",
    0x09: "Delete", 0x0A: "Multiple_Service_Packet", 0x0D: "Apply_Attributes",
    0x0E: "Get_Attribute_Single", 0x10: "Set_Attribute_Single", 0x11: "Find_Next_Object_Instance",
    0x4B: "Execute_PCCC?", 0x4C: "Read_Tag?", 0x4D: "Write_Tag?", 0x4E: "Read_Modify_Write?",
    0x52: "Read_Tag_Fragmented?", 0x53: "Write_Tag_Fragmented?",
}
CIP_CM_SERVICE = {0x4E: "Forward_Close", 0x52: "Unconnected_Send", 0x54: "Forward_Open",
                  0x5B: "Large_Forward_Open"}
CIP_SERVICE_FLAGS = {0x02: {WRITE}, 0x04: {WRITE}, 0x10: {WRITE}, 0x4D: {WRITE}, 0x53: {WRITE},
                     0x05: {CONTROL}, 0x06: {CONTROL}, 0x07: {CONTROL},
                     0x08: {PROGRAM}, 0x09: {PROGRAM}}
CIP_STATUS = {0x01: "Connection failure", 0x02: "Resource unavailable", 0x04: "Path segment error",
              0x05: "Path destination unknown", 0x08: "Service not supported",
              0x0C: "Object state conflict", 0x0E: "Attribute not settable", 0x0F: "Privilege violation",
              0x10: "Device state conflict", 0x13: "Not enough data", 0x14: "Attribute not supported",
              0x15: "Too much data", 0x1E: "Embedded service error", 0x26: "Path size invalid"}


def detect_enip(p: bytes, sport: int, dport: int, transport: str) -> Detection | None:
    if transport == "UDP" and ENIP_IO_PORT in (sport, dport):
        io = _detect_cip_io(p)
        if io:
            return io
    off = 0
    encs = []
    while off + 24 <= len(p):
        cmd = u16le(p, off)
        ln = u16le(p, off + 2)
        if cmd not in ENIP_CMD or off + 24 + ln > len(p):
            return None
        encs.append((cmd, u32le(p, off + 8), p[off + 24 : off + 24 + ln]))
        off += 24 + ln
    if not encs or off != len(p):
        return None
    if dport == ENIP_PORT and sport != ENIP_PORT:
        direction = "request"
    elif sport == ENIP_PORT and dport != ENIP_PORT:
        direction = "response"
    else:
        direction = None
    det = Detection("EtherNet/IP", direction,
                    evidence="ENIP encapsulation header (known command, length matches payload)")
    for cmd, status, body in encs:
        cname = ENIP_CMD[cmd]
        det.fields.setdefault("enip_commands", []).append(cname)
        if cmd in (0x0004, 0x0063, 0x0064):
            det.direction = "request" if not body else "response"
            det.flags.add(RECON)
        if status:
            det.flags.add(EXCEPTION)
            det.operations.append(f"{cname} encapsulation status 0x{status:x}")
        if cmd == 0x0063 and body:
            det.identity.update(_enip_identity(body))
        if cmd in (0x006F, 0x0070):
            cip = _cpf_cip(body)
            if cip:
                _parse_cip(cip, det)
                continue
        det.operations.append(cname)
    return det


def _cpf_items(body: bytes, start: int):
    if len(body) < start + 2:
        return
    count = u16le(body, start)
    pos = start + 2
    for _ in range(min(count, 8)):
        if pos + 4 > len(body):
            return
        itype, ilen = u16le(body, pos), u16le(body, pos + 2)
        yield itype, body[pos + 4 : pos + 4 + ilen]
        pos += 4 + ilen


def _cpf_cip(body: bytes) -> bytes | None:
    for itype, data in _cpf_items(body, 6):
        if itype == 0x00B2:
            return data
        if itype == 0x00B1 and len(data) > 2:
            return data[2:]
    return None


def _cip_path(path: bytes) -> dict:
    out = {}
    i = 0
    keys = {0x20: "class", 0x24: "instance", 0x30: "attribute"}
    while i < len(path):
        seg = path[i]
        if seg in keys and i + 1 < len(path):
            out[keys[seg]] = path[i + 1]
            i += 2
        elif seg - 1 in keys and i + 3 < len(path):  # 16-bit logical segment, padded
            out[keys[seg - 1]] = u16le(path, i + 2)
            i += 4
        elif seg == 0x91 and i + 1 < len(path):  # ANSI extended symbol (tag name)
            n = path[i + 1]
            out["symbol"] = printable(path[i + 2 : i + 2 + n])
            i += 2 + n + (n & 1)
        else:
            break
    return out


def _parse_cip(cip: bytes, det: Detection, depth: int = 0) -> None:
    if len(cip) < 2:
        return
    service = cip[0]
    svc = service & 0x7F
    if service & 0x80:
        det.direction = "response"
        status = cip[2] if len(cip) > 2 else 0
        name = CIP_SERVICE.get(svc) or CIP_CM_SERVICE.get(svc) or f"service 0x{svc:02x}"
        op = f"CIP {name} response"
        det.fields.setdefault("cip_services", []).append(f"0x{service:02x}")
        if status:
            det.flags.add(EXCEPTION)
            op += f" status 0x{status:02x} {CIP_STATUS.get(status, '')}".rstrip()
            det.fields.setdefault("cip_status", []).append(f"0x{status:02x}")
        det.operations.append(op)
        if svc == 0x01 and not status and len(cip) > 4:
            det.identity.update(_cip_identity_attrs(cip[4 + 2 * cip[3] :]))
        return
    det.direction = det.direction or "request"
    psize = cip[1]
    path = _cip_path(cip[2 : 2 + 2 * psize])
    cls = path.get("class")
    if cls == 0x06 and svc in CIP_CM_SERVICE:
        name = CIP_CM_SERVICE[svc]
    else:
        name = CIP_SERVICE.get(svc, f"service 0x{svc:02x}")
    det.fields.setdefault("cip_services", []).append(f"0x{service:02x}")
    target = ", ".join(f"{k}=0x{v:x}" if isinstance(v, int) else f"{k}={v}" for k, v in path.items())
    det.operations.append(f"CIP {name}" + (f" [{target}]" if target else ""))
    if not (cls == 0x06 and svc in CIP_CM_SERVICE):
        det.flags |= CIP_SERVICE_FLAGS.get(svc, set())
    if cls == 0x06 and svc == 0x52 and depth == 0:
        rest = cip[2 + 2 * psize :]
        if len(rest) >= 4:
            mlen = u16le(rest, 2)
            _parse_cip(rest[4 : 4 + mlen], det, depth + 1)


def _cip_identity_attrs(d: bytes) -> dict:
    """Identity object attributes 1-7 (vendor, type, product code, revision, status, serial, name)."""
    if len(d) < 15:
        return {}
    n = d[14]
    name = d[15 : 15 + n]
    if len(name) != n or not n or not all(0x20 <= c < 0x7F for c in name):
        return {}
    return {
        "cip_vendor_id": u16le(d, 0),
        "cip_device_type": u16le(d, 2),
        "cip_product_code": u16le(d, 4),
        "cip_revision": f"{d[6]}.{d[7]}",
        "cip_serial": f"0x{u32le(d, 10):08x}",
        "cip_product_name": name.decode(),
    }


def _enip_identity(body: bytes) -> dict:
    for itype, data in _cpf_items(body, 0):
        if itype == 0x000C and len(data) > 18:
            return _cip_identity_attrs(data[18:])
    return {}


def _detect_cip_io(p: bytes) -> Detection | None:
    items = list(_cpf_items(p, 0))
    if not items or len(p) < 2 or u16le(p, 0) != len(items):
        return None
    consumed = 2 + sum(4 + len(d) for _, d in items)
    if consumed != len(p) or items[0][0] not in (0x8002, 0x0000):
        return None
    det = Detection("EtherNet/IP", None, evidence="CIP class 0/1 I/O CPF (sequenced address item) on UDP 2222")
    det.operations.append("CIP implicit I/O (cyclic)")
    det.fields["enip_commands"] = ["CIP I/O"]
    return det


# --------------------------------------------------------------------------
# DNP3
# --------------------------------------------------------------------------
DNP3_PORT = 20000
DNP3_FC = {
    0: "Confirm", 1: "Read", 2: "Write", 3: "Select", 4: "Operate", 5: "Direct Operate",
    6: "Direct Operate No Ack", 7: "Immediate Freeze", 8: "Immediate Freeze No Ack", 9: "Freeze Clear",
    10: "Freeze Clear No Ack", 11: "Freeze At Time", 12: "Freeze At Time No Ack", 13: "Cold Restart",
    14: "Warm Restart", 15: "Initialize Data", 16: "Initialize Application", 17: "Start Application",
    18: "Stop Application", 19: "Save Configuration", 20: "Enable Unsolicited", 21: "Disable Unsolicited",
    22: "Assign Class", 23: "Delay Measurement", 24: "Record Current Time", 25: "Open File",
    26: "Close File", 27: "Delete File", 28: "Get File Info", 29: "Authenticate File", 30: "Abort File",
    129: "Response", 130: "Unsolicited Response", 131: "Authentication Response",
}
DNP3_FLAGS = {2: {WRITE}, 3: {CONTROL}, 4: {CONTROL}, 5: {CONTROL}, 6: {CONTROL},
              13: {CONTROL}, 14: {CONTROL}, 15: {CONTROL}, 16: {CONTROL}, 17: {CONTROL}, 18: {CONTROL},
              21: {CONTROL}, 24: {TIME}, 25: {PROGRAM}, 27: {PROGRAM}}
DNP3_LINK_PRI = {0: "Reset Link States", 1: "Reset User Process", 2: "Test Link States",
                 3: "Confirmed User Data", 4: "Unconfirmed User Data", 9: "Request Link Status"}
DNP3_LINK_SEC = {0: "ACK", 1: "NACK", 11: "Link Status", 14: "Link Not Functioning", 15: "Not Supported"}


def dnp3_crc(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return (~crc) & 0xFFFF


def detect_dnp3(p: bytes, sport: int, dport: int) -> Detection | None:
    off = 0
    frames = []
    while off + 10 <= len(p):
        if p[off] != 0x05 or p[off + 1] != 0x64:
            return None
        ln = p[off + 2]
        if ln < 5 or dnp3_crc(p[off : off + 8]) != u16le(p, off + 8):
            return None
        ud = ln - 5
        total = 10 + ud + 2 * ((ud + 15) // 16)
        frames.append(p[off : off + total])
        off += total
    # off > len(p) means the last frame continues in the next segment (accepted).
    if not frames or off < len(p):
        return None
    det = Detection("DNP3", None, evidence="DNP3 start bytes 0x05 0x64 + valid header CRC")
    for fr in frames:
        ctrl = fr[3]
        dir_bit = bool(ctrl & 0x80)
        prm = bool(ctrl & 0x40)
        dst, src = u16le(fr, 4), u16le(fr, 6)
        det.fields.setdefault("link_addresses", []).append(f"{src}->{dst}")
        det.direction = "request" if dir_bit else "response"
        lfc = ctrl & 0x0F
        if len(fr) > 12 and (fr[10] & 0x40):  # transport FIR
            fc = fr[12]
            name = DNP3_FC.get(fc, f"fc {fc}")
            det.fields.setdefault("function_codes", []).append(fc)
            det.operations.append(f"fc={fc} {name}")
            if fc >= 129:
                det.direction = "response"
                if len(fr) > 14 and (fr[14] & 0x07):  # IIN2: no func / object unknown / param error
                    det.flags.add(EXCEPTION)
                    det.operations.append(f"IIN2=0x{fr[14]:02x} (error bits)")
            else:
                det.direction = "request"
                det.flags |= DNP3_FLAGS.get(fc, set())
        elif len(fr) <= 10:
            table = DNP3_LINK_PRI if prm else DNP3_LINK_SEC
            det.operations.append(f"link {table.get(lfc, f'fc {lfc}')}")
    det.fields["dir_bit_master"] = det.direction == "request"
    return det


# --------------------------------------------------------------------------
# IEC 60870-5-104
# --------------------------------------------------------------------------
IEC104_PORT = 2404
IEC104_U = {0x07: "STARTDT act", 0x0B: "STARTDT con", 0x13: "STOPDT act", 0x23: "STOPDT con",
            0x43: "TESTFR act", 0x83: "TESTFR con"}
IEC104_TYPES = {
    1: "M_SP_NA_1", 3: "M_DP_NA_1", 5: "M_ST_NA_1", 7: "M_BO_NA_1", 9: "M_ME_NA_1", 11: "M_ME_NB_1",
    13: "M_ME_NC_1", 15: "M_IT_NA_1", 30: "M_SP_TB_1", 31: "M_DP_TB_1", 36: "M_ME_TF_1",
    45: "C_SC_NA_1", 46: "C_DC_NA_1", 47: "C_RC_NA_1", 48: "C_SE_NA_1", 49: "C_SE_NB_1",
    50: "C_SE_NC_1", 51: "C_BO_NA_1", 58: "C_SC_TA_1", 59: "C_DC_TA_1", 60: "C_RC_TA_1",
    61: "C_SE_TA_1", 62: "C_SE_TB_1", 63: "C_SE_TC_1", 64: "C_BO_TA_1", 70: "M_EI_NA_1",
    100: "C_IC_NA_1", 101: "C_CI_NA_1", 102: "C_RD_NA_1", 103: "C_CS_NA_1", 104: "C_TS_NA_1",
    105: "C_RP_NA_1", 106: "C_CD_NA_1", 107: "C_TS_TA_1", 110: "P_ME_NA_1", 111: "P_ME_NB_1",
    112: "P_ME_NC_1", 113: "P_AC_NA_1",
}
IEC104_COT = {1: "per/cyc", 2: "back", 3: "spont", 4: "init", 5: "req", 6: "act", 7: "actcon",
              8: "deact", 9: "deactcon", 10: "actterm", 20: "inrogen", 44: "unknown type",
              45: "unknown cause", 46: "unknown CA", 47: "unknown IOA"}


def detect_iec104(p: bytes, sport: int, dport: int) -> Detection | None:
    if IEC104_PORT not in (sport, dport):
        return None  # 0x68 + length is a weak signature; require the registered port
    off = 0
    apdus = []
    while off + 6 <= len(p):
        if p[off] != 0x68:
            return None
        ln = p[off + 1]
        if ln < 4 or off + 2 + ln > len(p):
            return None
        apdus.append(p[off + 2 : off + 2 + ln])
        off += 2 + ln
    if not apdus or off != len(p):
        return None
    det = Detection("IEC 60870-5-104", None, evidence="APCI start 0x68 + APDU length matches + valid control field")
    for a in apdus:
        c1 = a[0]
        if c1 & 0x01 == 0:
            if len(a) < 10:
                return None
            tid, cot_b = a[4], a[6]
            cot = cot_b & 0x3F
            tname = IEC104_TYPES.get(tid, f"type {tid}")
            det.fields.setdefault("type_ids", []).append(tid)
            det.fields.setdefault("cot", []).append(cot)
            det.fields.setdefault("common_addresses", []).append(u16le(a, 8))
            det.operations.append(f"I {tname} cot={IEC104_COT.get(cot, cot)}")
            if cot_b & 0x40 or cot in (44, 45, 46, 47):
                det.flags.add(EXCEPTION)
            if 45 <= tid <= 69 or 100 <= tid <= 113:
                if cot in (6, 8):
                    det.direction = "request"
                    if 45 <= tid <= 64:
                        det.flags.add(CONTROL)
                    elif tid == 103:
                        det.flags.add(TIME)
                    elif tid in (105, 106) or 110 <= tid <= 113:
                        det.flags.add(CONTROL if tid in (105, 106) else WRITE)
                else:
                    det.direction = "response"
            else:
                det.direction = det.direction or "response"
        elif c1 & 0x03 == 0x01:
            det.operations.append("S-frame")
        else:
            if c1 not in IEC104_U:
                return None
            name = IEC104_U[c1]
            det.operations.append(f"U {name}")
            if name.startswith(("STARTDT", "STOPDT")):
                det.direction = "request" if name.endswith("act") else "response"
    if det.direction is None:
        det.direction = "request" if dport == IEC104_PORT else "response"
    return det


# --------------------------------------------------------------------------
# BACnet/IP
# --------------------------------------------------------------------------
BACNET_PORT = 47808
BVLC_FUNC = {0x00: "BVLC-Result", 0x01: "Write-BDT", 0x02: "Read-BDT", 0x03: "Read-BDT-Ack",
             0x04: "Forwarded-NPDU", 0x05: "Register-Foreign-Device", 0x06: "Read-FDT",
             0x07: "Read-FDT-Ack", 0x08: "Delete-FDT-Entry", 0x09: "Distribute-Broadcast-To-Network",
             0x0A: "Original-Unicast-NPDU", 0x0B: "Original-Broadcast-NPDU", 0x0C: "Secure-BVLL"}
BAC_CONFIRMED = {0: "acknowledgeAlarm", 1: "confirmedCOVNotification", 2: "confirmedEventNotification",
                 5: "subscribeCOV", 6: "atomicReadFile", 7: "atomicWriteFile", 8: "addListElement",
                 9: "removeListElement", 10: "createObject", 11: "deleteObject", 12: "readProperty",
                 14: "readPropertyMultiple", 15: "writeProperty", 16: "writePropertyMultiple",
                 17: "deviceCommunicationControl", 18: "confirmedPrivateTransfer",
                 19: "confirmedTextMessage", 20: "reinitializeDevice", 26: "readRange"}
BAC_UNCONFIRMED = {0: "i-Am", 1: "i-Have", 2: "unconfirmedCOVNotification", 3: "unconfirmedEventNotification",
                   4: "unconfirmedPrivateTransfer", 5: "unconfirmedTextMessage", 6: "timeSynchronization",
                   7: "who-Has", 8: "who-Is", 9: "utcTimeSynchronization", 10: "writeGroup"}
BAC_CONF_FLAGS = {7: {WRITE}, 8: {WRITE}, 9: {WRITE}, 10: {WRITE}, 11: {WRITE}, 15: {WRITE},
                  16: {WRITE}, 17: {CONTROL}, 20: {CONTROL}}
BAC_UNCONF_FLAGS = {6: {TIME}, 9: {TIME}, 7: {RECON}, 8: {RECON}, 10: {WRITE}}
BAC_PDU = {0: "Confirmed-Request", 1: "Unconfirmed-Request", 2: "SimpleACK", 3: "ComplexACK",
           4: "SegmentACK", 5: "Error", 6: "Reject", 7: "Abort"}
BAC_OBJTYPE = {0: "analog-input", 1: "analog-output", 2: "analog-value", 3: "binary-input",
               4: "binary-output", 5: "binary-value", 6: "calendar", 8: "device", 10: "file",
               13: "multi-state-input", 14: "multi-state-output", 17: "schedule", 19: "multi-state-value",
               20: "trend-log"}
BAC_PROP = {12: "application-software-version", 28: "description", 44: "firmware-revision",
            70: "model-name", 75: "object-identifier", 76: "object-list", 77: "object-name",
            85: "present-value", 112: "system-status", 120: "vendor-identifier", 121: "vendor-name",
            123: "weekly-schedule", 38: "exception-schedule"}
BAC_ID_PROPS = {77: "bacnet_object_name", 121: "bacnet_vendor_name", 70: "bacnet_model_name",
                44: "bacnet_firmware", 12: "bacnet_app_version"}


def _bac_objid(v: int) -> str:
    t, inst = v >> 22, v & 0x3FFFFF
    return f"{BAC_OBJTYPE.get(t, f'type-{t}')}:{inst}"


def detect_bacnet(p: bytes, sport: int, dport: int) -> Detection | None:
    if len(p) < 4 or p[0] != 0x81 or p[1] not in BVLC_FUNC or u16be(p, 2) != len(p):
        return None
    func = p[1]
    det = Detection("BACnet/IP", None, evidence="BVLC type 0x81 + known function + BVLC length matches")
    det.fields["bvlc_function"] = BVLC_FUNC[func]
    if func not in (0x04, 0x09, 0x0A, 0x0B):
        det.operations.append(BVLC_FUNC[func])
        return det
    npdu = p[10:] if func == 0x04 else p[4:]
    forwarded = None
    if func == 0x04 and len(p) >= 10:
        forwarded = f"{p[4]}.{p[5]}.{p[6]}.{p[7]}:{u16be(p, 8)}"
        det.fields["forwarded_from"] = forwarded
    if len(npdu) < 2 or npdu[0] != 0x01:
        return None
    ctrl = npdu[1]
    pos = 2
    if ctrl & 0x20:
        if pos + 3 > len(npdu):
            return None
        pos += 3 + npdu[pos + 2]
    if ctrl & 0x08:
        if pos + 3 > len(npdu):
            return None
        pos += 3 + npdu[pos + 2]
    if ctrl & 0x20:
        pos += 1
    if ctrl & 0x80:
        det.operations.append("NPDU network layer message")
        return det
    apdu = npdu[pos:]
    if not apdu:
        return None
    ptype = apdu[0] >> 4
    seg = bool(apdu[0] & 0x08)
    det.fields["apdu_type"] = BAC_PDU.get(ptype, ptype)
    svc = None
    body = b""
    if ptype == 0 and len(apdu) >= 4:
        idx = 5 if seg else 3
        if len(apdu) > idx:
            svc = apdu[idx]
            body = apdu[idx + 1 :]
        det.direction = "request"
        name = BAC_CONFIRMED.get(svc, f"service {svc}")
        det.flags |= BAC_CONF_FLAGS.get(svc, set())
    elif ptype == 1 and len(apdu) >= 2:
        svc = apdu[1]
        body = apdu[2:]
        name = BAC_UNCONFIRMED.get(svc, f"service {svc}")
        det.direction = "response" if svc in (0, 1) else "request"
        det.flags |= BAC_UNCONF_FLAGS.get(svc, set())
        if svc == 0 and len(body) >= 5 and body[0] == 0xC4:
            dev = _bac_objid(int.from_bytes(body[1:5], "big"))
            det.fields.setdefault("objects", []).append(dev + (f" (forwarded from {forwarded})" if forwarded else ""))
            if not forwarded:
                det.identity["bacnet_device"] = dev
    elif ptype in (2, 3, 5) and len(apdu) >= 3:
        idx = 4 if (ptype == 3 and seg) else 2
        svc = apdu[idx] if len(apdu) > idx else None
        body = apdu[idx + 1 :]
        name = BAC_CONFIRMED.get(svc, f"service {svc}")
        det.direction = "response"
        if ptype == 5:
            det.flags.add(EXCEPTION)
    else:
        name = ""
        det.direction = "response"
        if ptype in (6, 7):
            det.flags.add(EXCEPTION)
    det.fields.setdefault("services", []).append(name)
    op = f"{BAC_PDU.get(ptype, ptype)} {name}".strip()
    if svc in (12, 15) and ptype in (0, 3) and len(body) >= 7 and body[0] == 0x0C:
        obj = _bac_objid(int.from_bytes(body[1:5], "big"))
        prop = body[6] if body[5] == 0x19 else None
        op += f" {obj} {BAC_PROP.get(prop, prop)}"
        det.fields.setdefault("objects", []).append(obj)
        if ptype == 3 and prop in BAC_ID_PROPS:
            s = _bac_charstring(body[7:])
            if s:
                det.identity[BAC_ID_PROPS[prop]] = s
    if forwarded:
        # A BBMD re-broadcasts another device's NPDU: the sender is not the originator.
        op = f"Forwarded-NPDU from {forwarded}: {op}"
        det.direction = None
        det.flags.discard(RECON)
    det.operations.append(op)
    return det


def _bac_charstring(b: bytes) -> str | None:
    i = b.find(b"\x3e")
    if i < 0 or i + 2 >= len(b):
        return None
    t = b[i + 1]
    if t >> 4 != 7:
        return None
    ln = t & 0x07
    pos = i + 2
    if ln == 5:
        ln = b[pos]
        pos += 1
    s = b[pos + 1 : pos + ln]  # skip encoding byte
    return printable(s) or None


# --------------------------------------------------------------------------
# OPC UA binary (UA TCP)
# --------------------------------------------------------------------------
OPCUA_PORT = 4840
OPCUA_TYPES = {b"HEL": "Hello", b"ACK": "Acknowledge", b"ERR": "Error", b"RHE": "ReverseHello",
               b"OPN": "OpenSecureChannel", b"MSG": "Message", b"CLO": "CloseSecureChannel"}


def _ua_string(b: bytes, pos: int) -> str | None:
    if pos + 4 > len(b):
        return None
    n = int.from_bytes(b[pos : pos + 4], "little", signed=True)
    if n <= 0 or pos + 4 + n > len(b):
        return None
    return b[pos + 4 : pos + 4 + n].decode("utf-8", errors="replace")


def detect_opcua(p: bytes, sport: int, dport: int) -> Detection | None:
    if len(p) < 8 or p[:3] not in OPCUA_TYPES or p[3:4] not in (b"F", b"C", b"A"):
        return None
    size = u32le(p, 4)
    if size < 8 or size > len(p):
        return None
    mt = p[:3]
    det = Detection("OPC UA", None, evidence="UA TCP message type (HEL/ACK/OPN/MSG/...) + chunk flag + size")
    det.operations.append(OPCUA_TYPES[mt])
    det.fields.setdefault("message_types", []).append(mt.decode())
    if mt in (b"HEL", b"OPN", b"CLO", b"RHE"):
        det.direction = "request" if mt != b"RHE" else "response"
    elif mt in (b"ACK", b"ERR"):
        det.direction = "response"
    elif dport == OPCUA_PORT:
        det.direction = "request"
    elif sport == OPCUA_PORT:
        det.direction = "response"
    if mt == b"HEL":
        url = _ua_string(p, 28)
        if url:
            det.fields["endpoint_url"] = url
            det.identity["opcua_endpoint_url"] = url
    elif mt == b"OPN":
        pol = _ua_string(p, 12)
        if pol:
            det.fields["security_policy"] = pol
    elif mt == b"ERR" and len(p) >= 12:
        det.flags.add(EXCEPTION)
        det.fields["error_code"] = f"0x{u32le(p, 8):08x}"
        det.operations.append(f"Error 0x{u32le(p, 8):08x} {(_ua_string(p, 12) or '')}".rstrip())
    return det

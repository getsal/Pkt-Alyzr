import struct

from ics_pcap_analyzer.protocols import detect_payload, port_hint
from ics_pcap_analyzer.protocols.base import CONTROL, EXCEPTION, PROGRAM, RECON, TIME, WRITE
from ics_pcap_analyzer.protocols.basic import detect_http, detect_tls
from ics_pcap_analyzer.protocols.ics import (
    detect_bacnet,
    detect_dnp3,
    detect_enip,
    detect_iec104,
    detect_modbus,
    detect_opcua,
    detect_tpkt,
)

from helpers import cpf_unconnected, dnp3_frame, enip, mbap, s7_ack_data, s7_job, tpkt_cotp_dt


# ---------------- Modbus
def test_modbus_read_request():
    d = detect_modbus(mbap(1, 1, b"\x03\x00\x00\x00\x0a"), 40000, 502)
    assert d.protocol == "Modbus/TCP" and d.direction == "request"
    assert d.fields["unit_ids"] == [1] and d.fields["function_codes"] == [3]
    assert "fc=3 Read Holding Registers" in d.operations[0]
    assert not d.flags


def test_modbus_write_and_exception():
    w = detect_modbus(mbap(2, 1, b"\x06\x00\x01\x00\x05"), 40000, 502)
    assert WRITE in w.flags
    e = detect_modbus(mbap(2, 1, b"\x86\x02"), 502, 40000)
    assert e.direction == "response" and EXCEPTION in e.flags
    assert e.fields["exception_codes"] == [2]


def test_modbus_rejects_bad_protocol_id_and_length():
    bad_pid = struct.pack(">HHHB", 1, 7, 6, 1) + b"\x03\x00\x00\x00\x01"
    assert detect_modbus(bad_pid, 1, 502) is None
    bad_len = struct.pack(">HHHB", 1, 0, 40, 1) + b"\x03\x00\x00\x00\x01"
    assert detect_modbus(bad_len, 1, 502) is None
    assert detect_modbus(mbap(1, 1, b"\x63\x00"), 1, 502) is None  # invalid function code


def test_modbus_detected_on_nonstandard_port_without_direction():
    d = detect_payload(mbap(1, 1, b"\x03\x00\x00\x00\x01"), "TCP", 40000, 5020)
    assert d and d.protocol == "Modbus/TCP" and d.direction is None


def test_modbus_device_identification_response():
    objs = b"\x00\x07Siemens" + b"\x01\x04ABCD"
    body = b"\x2b\x0e\x01\x01\x00\x00\x02" + objs
    d = detect_modbus(mbap(1, 1, body), 502, 40000)
    assert RECON in d.flags
    assert d.identity["modbus_VendorName"] == "Siemens"


# ---------------- S7comm
def test_s7_write_var_job_and_ack():
    job = tpkt_cotp_dt(s7_job(b"\x05\x01" + b"\x12\x0a\x10\x02\x00\x01\x00\x01\x84\x00\x00\x00"))
    d = detect_tpkt(job, 1100, 102)
    assert d.protocol == "S7comm" and d.direction == "request" and WRITE in d.flags
    assert d.fields["rosctr"] == ["Job"]
    ack = tpkt_cotp_dt(s7_ack_data(b"\x05\x01", b"\xff"))
    d2 = detect_tpkt(ack, 102, 1100)
    assert d2.direction == "response" and "Ack_Data" in d2.fields["rosctr"]


def test_s7_stop_and_download_flags():
    assert CONTROL in detect_tpkt(tpkt_cotp_dt(s7_job(b"\x29" + b"\x00" * 9)), 1, 102).flags
    assert PROGRAM in detect_tpkt(tpkt_cotp_dt(s7_job(b"\x1a" + b"\x00" * 9)), 1, 102).flags


def test_s7_error_ack():
    d = detect_tpkt(tpkt_cotp_dt(s7_ack_data(b"\x04\x01", b"", err=b"\x81\x04")), 102, 1)
    assert EXCEPTION in d.flags


def test_s7_userdata_set_clock():
    param = b"\x00\x01\x12\x04\x11\x47\x02\x00"
    d = detect_tpkt(tpkt_cotp_dt(b"\x32\x07\x00\x00\x00\x01" + struct.pack(">HH", len(param), 0) + param), 1, 102)
    assert TIME in d.flags and d.direction == "request"


def test_cotp_connection_request_only():
    cr = b"\x03\x00\x00\x16\x11\xe0\x00\x00\x00\x01\x00\xc0\x01\x0a\xc1\x02\x01\x00\xc2\x02\x01\x02"
    d = detect_tpkt(cr, 1100, 102)
    assert d.protocol == "COTP (ISO-on-TCP)" and d.direction == "request"


def test_tpkt_rejects_garbage():
    assert detect_tpkt(b"\x03\x00\x00\x50garbage", 1, 102) is None
    assert detect_tpkt(b"\x04\x00\x00\x07\x02\xf0\x80", 1, 102) is None


# ---------------- EtherNet/IP / CIP
def test_enip_register_session_and_port_direction():
    d = detect_enip(enip(0x65, b"\x01\x00\x00\x00"), 3000, 44818, "TCP")
    assert d.protocol == "EtherNet/IP" and d.direction == "request"


def test_enip_cip_set_attribute_is_write():
    cip = b"\x10\x03\x20\x01\x24\x01\x30\x07" + b"\x01"
    d = detect_enip(enip(0x6F, cpf_unconnected(cip), session=1), 3000, 44818, "TCP")
    assert WRITE in d.flags and any("Set_Attribute_Single" in o for o in d.operations)


def test_enip_cip_error_response():
    cip = b"\x8e\x00\x14\x00"
    d = detect_enip(enip(0x6F, cpf_unconnected(cip), session=1), 44818, 3000, "TCP")
    assert d.direction == "response" and EXCEPTION in d.flags


def test_enip_list_identity_response_identity():
    name = b"1756-L61/B LOGIX5561"
    ident = (struct.pack("<H", 1) + b"\x00" * 16 + struct.pack("<HHHBBHI", 1, 14, 54, 20, 11, 0x60, 0x12345678)
             + bytes([len(name)]) + name + b"\x03")
    body = struct.pack("<H", 1) + struct.pack("<HH", 0x0C, len(ident)) + ident
    d = detect_enip(enip(0x63, body), 44818, 3000, "UDP")
    assert d.direction == "response" and RECON in d.flags
    assert d.identity["cip_product_name"] == name.decode()
    assert d.identity["cip_vendor_id"] == 1


def test_enip_rejects_length_mismatch():
    bad = struct.pack("<HHII8sI", 0x65, 10, 0, 0, b"\x00" * 8, 0) + b"\x01\x00"
    assert detect_enip(bad, 3000, 44818, "TCP") is None


# ---------------- DNP3
def test_dnp3_read_request_and_crc():
    frame = dnp3_frame(0xC4, 10, 1, b"\xc0\xc1\x01\x3c\x02\x06")
    d = detect_dnp3(frame, 3000, 20000)
    assert d.protocol == "DNP3" and d.direction == "request"
    assert d.fields["function_codes"] == [1]
    broken = bytearray(frame)
    broken[8] ^= 0xFF
    assert detect_dnp3(bytes(broken), 3000, 20000) is None


def test_dnp3_operate_and_response():
    op = detect_dnp3(dnp3_frame(0xC4, 10, 1, b"\xc0\xc2\x04\x0c\x01"), 1, 20000)
    assert CONTROL in op.flags
    resp = detect_dnp3(dnp3_frame(0x44, 1, 10, b"\xc0\xc2\x81\x00\x00"), 20000, 1)
    assert resp.direction == "response"


# ---------------- IEC 104
def test_iec104_u_and_i_frames():
    start = detect_iec104(b"\x68\x04\x07\x00\x00\x00", 3000, 2404)
    assert start.direction == "request" and "STARTDT act" in start.operations[0]
    asdu = bytes([45, 1, 6, 0, 1, 0, 1, 0, 0, 1])  # C_SC_NA_1 act
    i = detect_iec104(b"\x68" + bytes([4 + len(asdu)]) + b"\x00\x00\x00\x00" + asdu, 3000, 2404)
    assert CONTROL in i.flags and i.direction == "request"


def test_iec104_requires_port():
    assert detect_iec104(b"\x68\x04\x07\x00\x00\x00", 3000, 4000) is None


# ---------------- BACnet
def test_bacnet_who_is_and_write_property():
    who = b"\x81\x0b\x00\x08\x01\x20\xff\xff\x00\xff\x10\x08"
    who = b"\x81\x0b" + struct.pack(">H", 12) + who[4:]
    d = detect_bacnet(who, 47808, 47808)
    assert d and "who-Is" in d.operations[0]
    apdu = b"\x00\x05\x01\x0f" + b"\x0c\x01\x00\x00\x01\x19\x55"
    npdu = b"\x01\x04" + apdu
    pkt = b"\x81\x0a" + struct.pack(">H", 4 + len(npdu)) + npdu
    w = detect_bacnet(pkt, 47808, 47808)
    assert WRITE in w.flags and "binary-output:1" in w.operations[0]


def test_bacnet_rejects_wrong_length():
    assert detect_bacnet(b"\x81\x0a\x00\x40\x01\x00\x10\x08", 47808, 47808) is None


# ---------------- OPC UA
def test_opcua_hello_endpoint():
    url = b"opc.tcp://plc.local:4840"
    body = struct.pack("<IIIII", 0, 65536, 65536, 0, 0) + struct.pack("<i", len(url)) + url
    msg = b"HELF" + struct.pack("<I", 8 + len(body)) + body
    d = detect_opcua(msg, 50000, 4840)
    assert d.direction == "request" and d.fields["endpoint_url"] == url.decode()


# ---------------- IT
def test_http_and_tls():
    assert detect_http(b"GET / HTTP/1.1\r\nHost: plc\r\n\r\n").fields["host"] == "plc"
    assert detect_http(b"HTTP/1.0 200 OK\r\nServer: Boa\r\n\r\n").direction == "response"
    assert detect_http(b"GETX / HTTP/1.1\r\n") is None
    rec = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00"
    assert detect_tls(rec).protocol == "TLS"
    assert detect_tls(b"\x16\x09\x01\x00\x05") is None


def test_port_hint_is_only_a_hint():
    assert port_hint("TCP", 50000, 502) == "Modbus/TCP"
    # random bytes on port 502 are NOT Modbus
    assert detect_payload(b"\xde\xad\xbe\xef\x00\x01\x02", "TCP", 50000, 502) is None

import json
import os
import struct

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from ics_pcap_analyzer.analyzer import analyze_file, periodicity
from ics_pcap_analyzer.cli import main
from ics_pcap_analyzer.report import build_report

from helpers import EWS, HMI, PLC, Conv, mbap, s7_job, tpkt_cotp_dt, write


def _modbus_scenario(tmp_path, name="capture.pcap"):
    c = Conv(HMI, PLC, 40001, 502).handshake()
    for i in range(10):
        c.req(mbap(i, 1, b"\x03\x00\x00\x00\x02"), dt=1.0)
        c.resp(mbap(i, 1, b"\x03\x04\x00\x01\x00\x02"), dt=0.01)
    c.req(mbap(99, 1, b"\x06\x00\x01\x00\x07"), dt=0.5)
    c.resp(mbap(99, 1, b"\x06\x00\x01\x00\x07"))
    e = Conv(EWS, PLC, 40100, 102, t0=1_700_000_005.0).handshake()
    e.req(tpkt_cotp_dt(s7_job(b"\x29" + b"\x00" * 9)))
    # SYN-only probe to 502 from EWS: port-only, no payload
    probe = Ether(src=EWS[1], dst=PLC[1]) / IP(src=EWS[0], dst=PLC[0]) / TCP(sport=40200, dport=502, flags="S")
    probe.time = 1_700_000_007.0
    return write(tmp_path / name, c.pkts + e.pkts + [probe])


def test_end_to_end_devices_flows_roles(tmp_path):
    an = analyze_file(str(_modbus_scenario(tmp_path)))
    r = build_report(an)
    assert r["capture"]["observed"]["packets"] == an.packets
    assert r["capture"]["derived"]["device_count"] == 3
    roles = {d["ip"]: d["inferences"]["role"] for d in r["devices"]}
    assert roles[PLC[0]]["role"] == "PLC" and roles[PLC[0]]["evidence"]
    assert roles[HMI[0]]["role"] == "HMI"
    assert any("periodic" in e for e in roles[HMI[0]]["evidence"])
    assert roles[EWS[0]]["role"] == "Engineering Workstation"
    for d in r["devices"]:
        assert d["inferences"]["role"]["confidence"] in {"high", "medium", "low"}
        assert set(d) >= {"observed", "derived", "inferences"}

    def flow(a, b):
        return next(f for f in r["flows"]
                    if {f"{e['ip']}:{e['port']}" for e in (f["observed"]["endpoint_a"], f["observed"]["endpoint_b"])}
                    == {a, b})

    mb = flow(f"{HMI[0]}:40001", f"{PLC[0]}:502")
    assert mb["derived"]["protocol"] == "Modbus/TCP" and mb["derived"]["protocol_status"] == "confirmed"
    assert mb["inferences"]["client"]["ip"] == HMI[0] and mb["inferences"]["client"]["confidence"] == "high"
    assert mb["inferences"]["requester"]["ip"] == HMI[0]
    probe = flow(f"{EWS[0]}:40200", f"{PLC[0]}:502")
    assert probe["derived"]["protocol_status"] == "suspected (port-only)"

    types = {h["type"] for h in r["inferences"]["suspicious"]}
    assert "ics_write" in types and "ics_control" in types
    plc = next(d for d in r["devices"] if d["ip"] == PLC[0])
    assert plc["derived"]["vendor"]["name"].startswith("Siemens")
    assert "source" in plc["derived"]["vendor"]


def test_filename_does_not_influence_protocol(tmp_path):
    an = analyze_file(str(_modbus_scenario(tmp_path, name="dnp3_iec104_bacnet.pcap")))
    r = build_report(an)
    assert "DNP3" not in r["capture"]["derived"]["ics_protocols_confirmed"]
    assert "Modbus/TCP" in r["capture"]["derived"]["ics_protocols_confirmed"]


def test_cli_writes_json_and_markdown(tmp_path, capsys):
    pcap = _modbus_scenario(tmp_path)
    js, md = tmp_path / "o" / "r.json", tmp_path / "o" / "r.md"
    assert main(["analyze", str(pcap), "--json", str(js), "--md", str(md), "--top", "3"]) == 0
    out = capsys.readouterr().out
    assert "Devices (IP)" in out and "Modbus/TCP" in out
    data = json.loads(js.read_text())
    assert {"capture", "devices", "flows", "inferences", "limitations", "communication_matrix"} <= set(data)
    text = md.read_text()
    assert "## Devices" in text and "```mermaid" in text and "Communication matrix" in text


def test_periodicity():
    assert periodicity([0, 1, 2, 3, 4, 5])["periodic"]
    assert not periodicity([0, 0.2, 3, 3.1, 9, 20, 21])["periodic"]
    assert periodicity([0, 1]) is None


# ---------------- input errors
@pytest.mark.parametrize("content,code", [(b"", 4), (b"hello world, not a pcap", 4)])
def test_bad_inputs(tmp_path, capsys, content, code):
    p = tmp_path / "x.pcap"
    p.write_bytes(content)
    assert main(["analyze", str(p)]) == code
    err = capsys.readouterr().err
    assert err.startswith("error:") and "Traceback" not in err


def test_missing_file_and_directory(tmp_path, capsys):
    assert main(["analyze", str(tmp_path / "nope.pcap")]) == 2
    assert main(["analyze", str(tmp_path)]) == 2
    assert "Traceback" not in capsys.readouterr().err


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read anything")
def test_permission_denied(tmp_path, capsys):
    p = _modbus_scenario(tmp_path)
    os.chmod(p, 0)
    try:
        assert main(["analyze", str(p)]) == 3
    finally:
        os.chmod(p, 0o644)


def test_truncated_capture_warns(tmp_path, capsys):
    p = _modbus_scenario(tmp_path)
    data = p.read_bytes()
    t = tmp_path / "trunc.pcap"
    t.write_bytes(data[:-30])
    assert main(["analyze", str(t), "-q", "--json", str(tmp_path / "t.json")]) == 0
    r = json.loads((tmp_path / "t.json").read_text())
    assert r["capture"]["observed"]["packets"] >= 1


def test_header_only_pcap(tmp_path, capsys):
    p = tmp_path / "h.pcap"
    p.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    assert main(["analyze", str(p)]) == 5
    assert "no readable packets" in capsys.readouterr().err


def test_keepalive_and_empty_connections(tmp_path):
    from ics_pcap_analyzer.suspicious import find_suspicious

    pkts = []
    for i in range(6):
        c = Conv(EWS, PLC, 41000 + i, 102, t0=1_700_000_000.0 + i * 10).handshake()
        c._pkt(False, "A", b"\x03")  # 1-byte keep-alive
        pkts += c.pkts
    an = analyze_file(str(write(tmp_path / "k.pcap", pkts)))
    assert all(f.unmatched_payload_packets == 0 and f.keepalives == 1 for f in an.flows.values())
    types = [h["type"] for h in find_suspicious(an)]
    assert "empty_ics_connections" in types and "nonconforming_payload" not in types
    r = build_report(an)
    g = r["flow_groups"][0]
    assert g["flows"] == 6 and g["client"] == EWS[0] and g["server_port"] == 102


def test_retransmission_not_double_counted(tmp_path):
    c = Conv(HMI, PLC, 40001, 502).handshake()
    c.req(mbap(1, 1, b"\x03\x00\x00\x00\x01"))
    dup = c.pkts[-1].copy()
    dup.time = c.pkts[-1].time + 0.2
    c.pkts.append(dup)
    an = analyze_file(str(write(tmp_path / "r.pcap", c.pkts)))
    fl = next(iter(an.flows.values()))
    assert fl.packets == 5 and fl.retransmissions == 1 and fl.det_packets["Modbus/TCP"] == 1


def test_flow_truncation_keeps_ics_flows(tmp_path):
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether

    pkts = list(_modbus_pkts())
    for i in range(30):  # scan noise: SYN to many ports
        p = Ether(src=EWS[1], dst=PLC[1]) / IP(src=EWS[0], dst=PLC[0]) / TCP(sport=50000, dport=1000 + i, flags="S")
        p.time = 1_700_000_100.0 + i
        pkts.append(p)
    an = analyze_file(str(write(tmp_path / "s.pcap", pkts)))
    r = build_report(an, max_flows=3, max_groups=2)
    fs = r["flow_summary"]
    assert fs["flows_total"] == 31 and fs["flows_in_report"] == 3 and fs["note"]
    assert any(f["derived"]["protocol"] == "Modbus/TCP" for f in r["flows"])
    assert fs["flow_groups_not_listed"]["groups"] == 29
    assert any(h["type"] == "port_scan" for h in r["inferences"]["suspicious"])
    scanner = next(d for d in r["devices"] if d["ip"] == EWS[0])["inferences"]["role"]
    assert scanner["role"] == "Workstation" and "scan" in scanner["evidence"][0]


def test_router_mac_not_attributed(tmp_path):
    from scapy.layers.inet import IP, UDP
    from scapy.layers.l2 import Ether

    router_mac = "00:07:7c:1a:61:83"  # Westermo OUI
    pkts = []
    for i, ip in enumerate(["172.16.0.5", "172.16.0.6", "172.16.0.7"]):
        p = Ether(src=router_mac, dst=HMI[1]) / IP(src=ip, dst=HMI[0]) / UDP(sport=5000, dport=6000) / b"x"
        p.time = 1_700_000_000.0 + i
        pkts.append(p)
    r = build_report(analyze_file(str(write(tmp_path / "r.pcap", pkts))))
    remote = next(d for d in r["devices"] if d["ip"] == "172.16.0.5")
    assert remote["derived"]["vendor"] is None and "router" in remote["derived"]["mac_note"]
    assert remote["inferences"]["role"]["role"] != "Network Device"


def _modbus_pkts():
    c = Conv(HMI, PLC, 40001, 502).handshake()
    for i in range(6):
        c.req(mbap(i, 1, b"\x03\x00\x00\x00\x02"), dt=1.0)
        c.resp(mbap(i, 1, b"\x03\x04\x00\x01\x00\x02"), dt=0.01)
    return c.pkts


def test_port_reuse_creates_separate_flows(tmp_path):
    c1 = Conv(EWS, PLC, 45000, 22).handshake()
    c2 = Conv(EWS, PLC, 45000, 22, t0=1_700_000_050.0)
    c2.cseq = 900000  # new ISN on the same 4-tuple
    c2.handshake()
    an = analyze_file(str(write(tmp_path / "p.pcap", c1.pkts + c2.pkts)))
    assert len(an.flows) == 2 and all(f.packets == 3 for f in an.flows.values())

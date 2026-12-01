# Mystery PCAP Analysis Report

This report follows the template (`docs/mystery_report_template.md`) and answers its 12 questions **mainly from the output of this tool**.
Observed values, derived values and inferences (with confidence and evidence) are kept apart.
File names were not used to judge the content.

## 0. Input and run conditions

- Input: the three captures distributed with the assignment. They were extracted to a directory outside the repository
  and treated as untrusted data.
- Command (for each file):
  `uv run pkt-alz analyze MysteryN.pcap --json out/mystery/MysteryN.json --md out/mystery/MysteryN.md --top 40`
- Combined tables: `uv run python scripts/summarize_reports.py out/mystery/Mystery3.json out/mystery/Mystery2.json out/mystery/Mystery1.json`
- Comparison with tshark 4.6: `scripts/validate_tshark.py` (results in `docs/validation.md` §7).
- Observed: the times of the three files are contiguous (end of Mystery3 = start of Mystery2, end of Mystery2 = start of Mystery1;
  2015-10-20 15:10 to 2015-10-22 13:17 UTC, about 46 hours). They are therefore treated as consecutive captures of one network,
  and per-file differences are noted where needed.
- Observed: almost every frame in the 10.10.10.0/24 segment is recorded twice (it appears as TCP retransmission with the same seq;
  presumably a mirror port capturing twice). Both copies count in packets/bytes; protocol analysis skips the duplicate.

## Summary tables (output of `scripts/summarize_reports.py`, unchanged)

### Capture overview

| File | Start (UTC) | End (UTC) | Duration s | Packets | Bytes | Devices | ICS confirmed | ICS port-only |
|---|---|---|---:|---:|---:|---:|---|---|
| Mystery3 | 2015-10-20T15:10:34.524Z | 2015-10-20T22:10:32.197Z | 25197.673 | 246137 | 21772866 | 12 | S7comm | - |
| Mystery2 | 2015-10-20T22:10:32.198Z | 2015-10-21T22:10:34.995Z | 86402.796 | 1253100 | 119949197 | 47 | COTP (ISO-on-TCP), Modbus/TCP, S7comm | DNP3, EtherNet/IP |
| Mystery1 | 2015-10-21T22:10:34.995Z | 2015-10-22T13:17:37.089Z | 54422.094 | 2274747 | 172840026 | 99 | COTP (ISO-on-TCP), DNP3, EtherNet/IP, Modbus/TCP, S7comm | IEC 60870-5-104, OPC UA |

### Devices (union of 111 unicast IPs)

| IP | MAC | Vendor (derived) | Hostname (derived) | Tx/Rx pkts (sum) | Role Mystery3 | Role Mystery2 | Role Mystery1 |
|---|---|---|---|---:|---|---|---|
| 8.8.8.8 | - | - | - | 0/18206 | Server (low) | Server (medium) | Server (low) |
| 10.0.1.1 | - | - | - | 0/52 | - | Unknown (low) | - |
| 10.10.10.10 | 28:63:36:89:59:82 | Siemens AG | - | 565647/836542 | PLC (high) | PLC (high) | PLC (high) |
| 10.10.10.20 | 00:1c:06:27:64:11 | Siemens Numerical Control Ltd., Nanjing | - | 652917/352526 | HMI (medium) | HMI (medium) | HMI (medium) |
| 10.10.10.30 | 54:ee:75:3f:4a:db | - | - | 183467/212991 | Engineering Workstation (low) | HMI (low) | HMI (low) |
| 10.100.152.10 | 1c:e8:5d:69:c5:c2 | Cisco Systems, Inc | - | 2/0 | - | - | Server (low) |
| 10.100.152.15 | - | - | - | 0/12 | - | - | Workstation (low) |
| 10.100.152.119 | - | - | - | 0/30 | - | - | Workstation (low) |
| 10.100.152.128 | 00:0c:be:04:f3:0a | - | - | 7915/8494 | - | - | Workstation (low) |
| 10.100.158.168 | - | - | - | 0/5 | - | - | Unknown (low) |
| 10.100.158.185 | - | - | - | 0/8 | - | - | Workstation (low) |
| 10.100.159.27 | - | - | - | 0/5 | - | - | Unknown (low) |
| 10.100.159.125 | - | - | - | 0/2 | - | - | Workstation (low) |
| 10.100.159.151 | - | - | - | 0/19 | - | - | Workstation (low) |
| 10.100.159.207 | - | - | - | 0/12 | - | - | Workstation (low) |
| 10.100.159.218 | - | - | - | 0/1 | - | - | Workstation (low) |
| 10.100.159.227 | - | - | - | 0/13 | - | - | Workstation (low) |
| 10.100.159.228 | - | - | - | 0/10 | - | - | Workstation (low) |
| 10.100.159.247 | - | - | - | 0/2 | - | - | Workstation (low) |
| 10.100.159.253 | - | - | - | 0/2 | - | - | Workstation (low) |
| 10.218.104.244 | - | - | - | 0/4 | - | - | Server (medium) |
| 17.110.224.213 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 8/0 | - | - | Server (low) |
| 17.110.230.30 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 8/0 | - | - | Server (low) |
| 17.130.137.73 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 1/0 | - | - | Unknown (low) |
| 17.130.137.75 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 1/0 | - | - | Unknown (low) |
| 17.253.34.253 | - | - | - | 0/16 | Unknown (low) | Unknown (low) | Unknown (low) |
| 17.253.54.251 | - | - | - | 0/1 | - | - | Unknown (low) |
| 21.2.2.1 | - | - | - | 0/130 | - | Unknown (low) | - |
| 21.2.2.2 | 00:07:7c:1a:61:83, 00:0c:29:51:a9:47 (gateway MAC) | VMware, Inc., Westermo Network Technologies AB | - | 593/0 | Network Device (low) | Workstation (medium) | Unknown (low) |
| 52.4.151.114 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 3/0 | - | - | Server (low) |
| 52.5.95.205 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 1/0 | - | - | Server (low) |
| 54.210.217.83 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 3/0 | - | - | Server (low) |
| 54.241.179.26 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 8/0 | - | - | Unknown (low) |
| 74.125.205.188 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 13/0 | - | - | Server (low) |
| 77.245.33.76 | a2:f4:01:00:01:d6 (gateway MAC) | - | machine-gw1.stage1.mguard.com | 8491/7914 | - | - | Unknown (low) |
| 83.140.27.11 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 2/1 | - | - | Server (medium) |
| 93.158.94.210 | - | - | - | 0/114 | - | - | Unknown (low) |
| 93.158.110.200 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 5/0 | - | - | Unknown (low) |
| 93.158.110.218 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 5/0 | - | - | Unknown (low) |
| 108.160.163.110 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 2/0 | - | - | Server (low) |
| 141.82.217.52 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 30/0 | - | - | Server (low) |
| 172.16.184.40 | - | - | - | 0/8 | - | - | Unknown (low) |
| 173.252.90.4 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 2/0 | - | - | Server (low) |
| 192.168.0.2 | 00:0c:29:51:a9:47 | VMware, Inc. | - | 1636/0 | - | Unknown (low) | - |
| 192.168.0.3 | - | - | - | 0/40 | - | - | Unknown (low) |
| 192.168.0.100 | - | - | - | 0/1636 | - | Unknown (low) | - |
| 192.168.1.2 | - | - | - | 0/35 | - | - | Unknown (low) |
| 192.168.1.10 | 04:18:d6:83:db:16 | Ubiquiti Inc | - | 162/126 | - | HMI (low) | HMI (low) |
| 192.168.1.68 | - | - | - | 0/7 | - | - | Unknown (low) |
| 192.168.1.71 | - | - | - | 0/61 | - | - | Unknown (low) |
| 192.168.1.79 | - | - | - | 0/5 | - | - | Unknown (low) |
| 192.168.2.21 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 2303/2029 | - | - | Workstation (medium) |
| 192.168.2.22 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 280145/227663 | - | - | Workstation (medium) |
| 192.168.2.42 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 62019/56457 | - | Workstation (medium) | - |
| 192.168.2.44 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 5700/1669 | - | - | Workstation (medium) |
| 192.168.2.53 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 107961/77702 | - | Workstation (medium) | Workstation (medium) |
| 192.168.2.64 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 19487/17494 | - | Workstation (medium) | Unknown (low) |
| 192.168.2.67 | 00:0e:8c:a3:4e:cf | Siemens AG | - | 1/0 | - | Unknown (low) | - |
| 192.168.2.88 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 29520/26632 | - | Workstation (medium) | - |
| 192.168.2.110 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 12/9 | - | Unknown (low) | Unknown (low) |
| 192.168.2.111 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 24990/21166 | - | Workstation (medium) | - |
| 192.168.2.113 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 2614/1844 | - | Workstation (medium) | - |
| 192.168.2.133 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 6502/4519 | - | - | Workstation (medium) |
| 192.168.2.137 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 203975/190762 | - | - | Workstation (medium) |
| 192.168.2.151 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 1325/1264 | - | Unknown (low) | - |
| 192.168.2.166 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 69827/66768 | - | - | Workstation (medium) |
| 192.168.2.199 | 00:07:7c:1a:61:83 (gateway MAC) | - | - | 396051/188979 | - | - | Workstation (medium) |
| 192.168.57.2 | 00:71:00:ff:11:a2 | - | - | 14/9 | - | Unknown (low) | Unknown (low) |
| 192.168.57.3 | 00:1e:ec:26:d2:ac | - | - | 9/0 | - | Unknown (low) | Unknown (low) |
| 192.168.57.10 | - | - | - | 0/14 | - | Unknown (low) | - |
| 192.168.88.1 | 00:07:7c:1a:61:83 | Westermo Network Technologies AB | - | 82248/82374 | Server (medium) | Network Device (medium) | Network Device (medium) |
| 192.168.88.2 | 00:0a:dc:64:85:c3 | RuggedCom Inc. | - | 0/5243 | - | Network Device (low) | Network Device (low) |
| 192.168.88.10 | - | - | - | 0/14 | - | Unknown (low) | - |
| 192.168.88.15 | 00:e0:62:00:17:0a | - | - | 72/59210 | - | Unknown (low) | Unknown (low) |
| 192.168.88.20 | 00:a0:45:6f:4b:83 | Phoenix Contact GmbH & Co. KG | - | 19609/24345 | - | PLC (high) | PLC (high) |
| 192.168.88.25 | 00:d0:c9:a5:c9:2d | Advantech Co., Ltd. | - | 45003/45701 | - | Server (medium) | Server (medium) |
| 192.168.88.30 | 00:1c:06:01:d4:23 | Siemens Numerical Control Ltd., Nanjing | - | 54931/57475 | - | PLC (high) | Server (medium) |
| 192.168.88.49 | 00:40:8c:7f:0b:bc | - | - | 57413/58056 | - | Server (medium) | Server (medium) |
| 192.168.88.50 | 00:05:e4:01:24:d3 | Red Lion Controls Inc. | - | 174907/178160 | - | PLC (high) | PLC (high) |
| 192.168.88.51 | 00:d0:c9:bd:2e:57 | Advantech Co., Ltd. | - | 65537/66155 | - | Server (medium) | Server (medium) |
| 192.168.88.52 | 20:c9:d0:44:d1:e7, 28:cf:e9:18:b5:ed (gateway MAC) | Apple, Inc. | - | 788/2759 | Workstation (low) | Workstation (low) | Workstation (low) |
| 192.168.88.53 | a0:99:9b:1c:d8:65 | Apple, Inc. | - | 172/124 | - | - | Network Device (medium) |
| 192.168.88.54 | a0:99:9b:1c:d8:65 | Apple, Inc. | - | 9/9 | - | - | Network Device (medium) |
| 192.168.88.55 | a0:99:9b:1c:d8:65 | Apple, Inc. | - | 17/17 | - | - | Network Device (medium) |
| 192.168.88.60 | 00:90:e8:26:40:23 | Moxa Technologies Corp., Ltd. | 192.168.88.60 | 211313/220573 | - | Server (medium) | PLC (high) |
| 192.168.88.61 | 00:90:e8:27:8c:37 | Moxa Technologies Corp., Ltd. | 192.168.88.61 | 125255/128038 | Workstation (low) | Server (medium) | PLC (high) |
| 192.168.88.75 | 00:80:63:b5:b6:bb | Hirschmann Automation and Control GmbH | - | 76767/171385 | - | Server (medium) | Server (medium) |
| 192.168.88.80 | 00:90:e8:26:7b:17 | Moxa Technologies Corp., Ltd. | - | 0/4178 | - | Network Device (low) | Network Device (low) |
| 192.168.88.85 | ac:cf:23:02:23:6e | - | - | 0/76791 | - | Unknown (low) | Unknown (low) |
| 192.168.88.95 | 00:0a:dc:5b:27:a0 | RuggedCom Inc. | 192.168.88.95 | 51740/53668 | - | Server (medium) | PLC (high) |
| 192.168.88.100 | 00:e0:62:40:57:66 | - | - | 46389/46835 | - | PLC (high) | PLC (high) |
| 192.168.88.105 | 00:11:22:7b:c5:50 | - | - | 2/6307 | - | Unknown (low) | Unknown (low) |
| 192.168.88.115 | 00:40:9d:28:ee:0d | - | 192.168.88.115 | 37663/39002 | - | Server (medium) | Server (medium) |
| 192.168.88.130 | 00:90:e8:10:af:c8 | Moxa Technologies Corp., Ltd. | - | 3/51059 | - | Network Device (low) | Network Device (low) |
| 192.168.88.254 | 00:0c:be:04:f3:0b | - | - | 98/34 | - | - | Workstation (medium) |
| 192.168.89.1 | 00:0a:dc:64:85:c2 | RuggedCom Inc. | - | 18280/0 | Network Device (low) | Network Device (low) | Network Device (low) |
| 192.168.89.2 | 70:71:bc:3a:0d:e8 | - | - | 18285/18280 | Workstation (low) | Workstation (low) | Workstation (low) |
| 192.168.143.1 | - | - | - | 0/4 | - | - | Server (low) |
| 192.168.143.155 | a0:99:9b:1c:d8:65 (gateway MAC) | - | kali | 4/0 | - | - | Workstation (low) |
| 192.168.143.254 | - | - | - | 0/14 | - | - | Server (low) |
| 192.195.142.13 | - | - | - | 0/79 | Unknown (low) | Unknown (low) | Unknown (low) |
| 192.195.142.14 | - | - | - | 0/13 | - | - | Unknown (low) |
| 193.182.190.178 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 9/0 | - | - | Unknown (low) |
| 193.209.237.4 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 2/0 | - | - | Unknown (low) |
| 199.16.156.48 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 1/0 | - | - | Server (low) |
| 199.16.156.70 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 2/0 | - | - | Server (low) |
| 199.16.156.72 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 2/0 | - | - | Server (low) |
| 199.16.156.198 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 2/0 | - | - | Server (low) |
| 199.16.156.231 | a2:f4:01:00:01:d6 (gateway MAC) | - | - | 12/0 | - | - | Server (low) |
| fe80::5e51:4fff:fe7b:e6c5 | - | - | - | 0/26 | - | - | Unknown (low) |
| fe80::baae:edff:fe75:7041 | b8:ae:ed:75:70:41 | - | - | 26/0 | - | - | Unknown (low) |

### Industrial requests (requester -> responder, payload-confirmed PDUs, all files)

| Requester | Responder | Protocol | Requests | Main operations | Files |
|---|---|---|---:|---|---|
| 10.10.10.20 | 10.10.10.10 | S7comm | 163228 | Job Read Var x163223, Job Write Var x5 | Mystery1, Mystery2, Mystery3 |
| 192.168.2.166 | 192.168.88.60 | Modbus/TCP | 16599 | fc=1 Read Coils x8556, fc=15 Write Multiple Coils x3432, fc=23 Read/Write Multiple Registers x3432, fc=4 Read Input Registers x416 | Mystery1 |
| 192.168.2.166 | 192.168.88.61 | Modbus/TCP | 16592 | fc=1 Read Coils x8556, fc=15 Write Multiple Coils x3432, fc=23 Read/Write Multiple Registers x3432, fc=4 Read Input Registers x414 | Mystery1 |
| 192.168.2.166 | 192.168.88.95 | Modbus/TCP | 16483 | fc=1 Read Coils x8552, fc=15 Write Multiple Coils x3432, fc=23 Read/Write Multiple Registers x3432, fc=4 Read Input Registers x314 | Mystery1 |
| 10.10.10.30 | 10.10.10.10 | S7comm | 71 | Job Write Var x62, COTP CR x3, Job Setup Communication x3, Job Read Var x3 | Mystery1, Mystery2, Mystery3 |
| 192.168.1.10 | 10.10.10.10 | S7comm | 54 | Job Setup Communication x18, Job Read Var x18, Job Write Var x18 | Mystery1, Mystery2 |
| 192.168.2.166 | 192.168.88.50 | Modbus/TCP | 38 | fc=1 Read Coils x20, fc=4 Read Input Registers x7, fc=2 Read Discrete Inputs x5, fc=3 Read Holding Registers x4 | Mystery1 |
| 192.168.2.166 | 192.168.88.95 | DNP3 | 27 | link Request Link Status x11, fc=21 Disable Unsolicited x9, fc=1 Read x7 | Mystery1 |
| 192.168.2.53 | 192.168.88.60 | COTP (ISO-on-TCP) | 9 | COTP CR x9 | Mystery1 |
| 192.168.2.53 | 192.168.88.61 | COTP (ISO-on-TCP) | 8 | COTP CR x8 | Mystery1 |
| 192.168.2.42 | 192.168.88.30 | S7comm | 6 | COTP CR x2, Job Setup Communication x2, Userdata CPU functions: Read SZL (SZL-ID 0x0011) x1, Userdata CPU functions: Read SZL (SZL-ID 0x001c) x1 | Mystery2 |
| 192.168.2.137 | 192.168.88.60 | COTP (ISO-on-TCP) | 6 | COTP CR x6 | Mystery1 |
| 192.168.2.137 | 192.168.88.61 | COTP (ISO-on-TCP) | 6 | COTP CR x6 | Mystery1 |
| 192.168.2.53 | 192.168.88.95 | COTP (ISO-on-TCP) | 6 | COTP CR x6 | Mystery1 |
| 192.168.2.44 | 192.168.88.100 | Modbus/TCP | 6 | fc=17 Report Server ID x4, fc=43 Encapsulated Interface Transport x2 | Mystery1 |
| 192.168.2.166 | 192.168.88.61 | COTP (ISO-on-TCP) | 5 | COTP CR x5 | Mystery1 |
| 192.168.2.166 | 192.168.88.60 | COTP (ISO-on-TCP) | 5 | COTP CR x5 | Mystery1 |
| 192.168.2.42 | 192.168.88.100 | Modbus/TCP | 4 | fc=43 Encapsulated Interface Transport x4 | Mystery2 |
| 192.168.2.137 | 192.168.88.95 | COTP (ISO-on-TCP) | 4 | COTP CR x4 | Mystery1 |
| 192.168.2.133 | 192.168.88.30 | COTP (ISO-on-TCP) | 4 | COTP CR x4 | Mystery1 |
| 192.168.2.133 | 192.168.88.95 | Modbus/TCP | 4 | fc=17 Report Server ID x2, fc=43 Encapsulated Interface Transport x2 | Mystery1 |
| 192.168.2.133 | 192.168.88.50 | Modbus/TCP | 4 | fc=17 Report Server ID x2, fc=43 Encapsulated Interface Transport x2 | Mystery1 |
| 192.168.2.133 | 192.168.88.61 | Modbus/TCP | 4 | fc=17 Report Server ID x2, fc=43 Encapsulated Interface Transport x2 | Mystery1 |
| 192.168.2.133 | 192.168.88.60 | Modbus/TCP | 4 | fc=17 Report Server ID x2, fc=43 Encapsulated Interface Transport x2 | Mystery1 |
| 192.168.2.44 | 192.168.88.50 | Modbus/TCP | 4 | fc=17 Report Server ID x2, fc=43 Encapsulated Interface Transport x2 | Mystery1 |
| 192.168.2.44 | 192.168.88.20 | Modbus/TCP | 4 | fc=17 Report Server ID x2, fc=43 Encapsulated Interface Transport x2 | Mystery1 |
| 192.168.2.44 | 192.168.88.60 | Modbus/TCP | 4 | fc=17 Report Server ID x2, fc=43 Encapsulated Interface Transport x2 | Mystery1 |
| 192.168.2.44 | 192.168.88.61 | Modbus/TCP | 4 | fc=17 Report Server ID x2, fc=43 Encapsulated Interface Transport x2 | Mystery1 |
| 192.168.2.64 | 192.168.88.60 | COTP (ISO-on-TCP) | 3 | COTP CR x3 | Mystery2 |
| 192.168.2.199 | 192.168.88.61 | COTP (ISO-on-TCP) | 3 | COTP CR x3 | Mystery1 |
| 192.168.2.22 | 192.168.88.61 | COTP (ISO-on-TCP) | 3 | COTP CR x3 | Mystery1 |
| 192.168.2.137 | 192.168.88.30 | COTP (ISO-on-TCP) | 3 | COTP CR x3 | Mystery1 |
| 192.168.2.53 | 192.168.88.51 | COTP (ISO-on-TCP) | 3 | COTP CR x3 | Mystery1 |
| 192.168.2.53 | 192.168.88.25 | COTP (ISO-on-TCP) | 3 | COTP CR x3 | Mystery1 |
| 192.168.2.166 | 192.168.88.95 | COTP (ISO-on-TCP) | 3 | COTP CR x3 | Mystery1 |
| 192.168.2.133 | 192.168.88.20 | COTP (ISO-on-TCP) | 3 | COTP CR x3 | Mystery1 |
| 192.168.2.133 | 192.168.88.60 | COTP (ISO-on-TCP) | 3 | COTP CR x3 | Mystery1 |
| 192.168.2.42 | 192.168.88.20 | Modbus/TCP | 2 | fc=43 Encapsulated Interface Transport x2 | Mystery2 |
| 192.168.2.42 | 192.168.88.50 | Modbus/TCP | 2 | fc=43 Encapsulated Interface Transport x2 | Mystery2 |
| 192.168.2.42 | 192.168.88.30 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery2 |
| 192.168.2.88 | 192.168.88.95 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery2 |
| 192.168.2.64 | 192.168.88.25 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery2 |
| 192.168.2.64 | 192.168.88.95 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery2 |
| 192.168.2.199 | 192.168.88.60 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery1 |
| 192.168.2.22 | 192.168.88.60 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery1 |
| 192.168.2.137 | 192.168.88.100 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery1 |
| 192.168.2.137 | 192.168.88.51 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery1 |
| 192.168.2.137 | 192.168.88.49 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery1 |
| 192.168.2.53 | 192.168.88.30 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery1 |
| 192.168.2.166 | 192.168.88.25 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery1 |
| 192.168.2.133 | 192.168.88.25 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery1 |
| 192.168.2.133 | 192.168.88.61 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery1 |
| 192.168.2.133 | 192.168.88.95 | COTP (ISO-on-TCP) | 2 | COTP CR x2 | Mystery1 |
| 192.168.2.133 | 192.168.88.20 | Modbus/TCP | 2 | fc=17 Report Server ID x1, fc=43 Encapsulated Interface Transport x1 | Mystery1 |
| 192.168.2.44 | 192.168.88.60 | EtherNet/IP | 2 | ListIdentity x2 | Mystery1 |
| 192.168.2.42 | 192.168.88.60 | Modbus/TCP | 1 | fc=43 Encapsulated Interface Transport x1 | Mystery2 |
| 192.168.2.42 | 192.168.88.61 | Modbus/TCP | 1 | fc=43 Encapsulated Interface Transport x1 | Mystery2 |
| 192.168.2.42 | 192.168.88.95 | Modbus/TCP | 1 | fc=43 Encapsulated Interface Transport x1 | Mystery2 |
| 192.168.2.88 | 192.168.88.51 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery2 |
| 192.168.2.88 | 192.168.88.100 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery2 |
| 192.168.2.64 | 192.168.88.100 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery2 |
| 192.168.2.64 | 192.168.88.51 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery2 |
| 192.168.2.64 | 192.168.88.61 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery2 |
| 192.168.2.199 | 192.168.88.30 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery1 |
| 192.168.2.199 | 192.168.88.51 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery1 |
| 192.168.2.199 | 192.168.88.95 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery1 |
| 192.168.2.22 | 192.168.88.30 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery1 |
| 192.168.2.22 | 192.168.88.51 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery1 |
| 192.168.2.22 | 192.168.88.95 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery1 |
| 192.168.2.137 | 192.168.88.50 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery1 |
| 192.168.2.53 | 192.168.88.49 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery1 |
| 192.168.2.166 | 192.168.88.30 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery1 |
| 192.168.2.166 | 192.168.88.51 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery1 |
| 192.168.2.166 | 192.168.88.50 | COTP (ISO-on-TCP) | 1 | COTP CR x1 | Mystery1 |

### Suspicious-hint counts by type

| Type | Mystery3 | Mystery2 | Mystery1 |
|---|---:|---:|---:|
| arp_conflict | 0 | 1 | 1 |
| empty_ics_connections | 1 | 1 | 26 |
| host_sweep | 0 | 6 | 7 |
| icmp_sweep | 0 | 3 | 4 |
| ics_control | 0 | 0 | 1 |
| ics_error_responses | 0 | 4 | 15 |
| ics_recon | 0 | 7 | 15 |
| ics_write | 2 | 2 | 5 |
| nonconforming_payload | 0 | 2 | 18 |
| nonstandard_port | 0 | 10 | 37 |
| port_scan | 0 | 77 | 73 |
| public_ip_communication | 2 | 3 | 23 |
| remote_access | 0 | 1 | 0 |
| unexpected_requester | 1 | 2 | 18 |

---

## Q1. How many devices are there?

- **Answer (observed/derived)**: unicast IPs: **Mystery3: 12 / Mystery2: 47 / Mystery1: 99, 111 in the union of the three files**.
  There is **one** L2-only device without an IP (MAC 00:0e:38:95:1d:8b, Cisco OUI, sends only Loopback/CTP frames).
- Source: `capture.derived.device_count`, `l2_only_device_count`. The counts match tshark `-z endpoints,ip` (`docs/validation.md`).
- **Caution (inference)**: the number of devices that really exist is smaller.
  - Many IPs never send anything (`tx_packets = 0`): scanned addresses and external destinations. Their existence cannot be confirmed.
  - All sources in 192.168.2.0/24 use the same MAC 00:07:7c:1a:61:83 (Westermo router 192.168.88.1), so they are presumably
    hosts behind that router (`derived.mac_note`).
  - The 10.100.x.x addresses and the public IPs in Mystery1 share the MAC a2:f4:01:00:01:d6.
    They are hosts behind a gateway, not devices attached directly to the OT segment.
- The core OT / network equipment is 3 devices in 10.10.10.0/24, about 20 in 192.168.88.0/24 and 2 in 192.168.89.0/24.

## Q2. IP and MAC address of each device

See the "Devices" table above (all 111 IPs). Main devices:

| IP | MAC (observed) | Vendor (derived: bundled OUI table) | Identity (observed, source) |
|---|---|---|---|
| 10.10.10.10 | 28:63:36:89:59:82 | Siemens AG | — |
| 10.10.10.20 | 00:1c:06:27:64:11 | Siemens (Numerical Control Ltd., Nanjing) | — |
| 10.10.10.30 | 54:ee:75:3f:4a:db | not in the bundled table | — |
| 192.168.1.10 | 04:18:d6:83:db:16 | Ubiquiti | — |
| 192.168.88.1 | 00:07:7c:1a:61:83 | Westermo | Source of DNS responses. A second MAC b0:99:28:d9:1a:24 also claims this IP by ARP (Mystery2) |
| 192.168.88.20 | 00:a0:45:6f:4b:83 | Phoenix Contact | HTTP Server: `NET+ARM Web Server/1.00` |
| 192.168.88.25 / .51 | 00:d0:c9:a5:c9:2d / 00:d0:c9:bd:2e:57 | Advantech | .51 HTTP Server: `Microsoft-WinCE/5.0` |
| 192.168.88.30 | 00:1c:06:01:d4:23 | Siemens (Numerical Control) | String in the S7 SZL response `6ES7 212-1BD30-0XB0` (S7-1200 family order number) |
| 192.168.88.49 | 00:40:8c:7f:0b:bc | not in the bundled table | HTTP Server: `Linux/2.6.14, UPnP/1.0, Intel SDK for UPnP devices /1.2` |
| 192.168.88.50 | 00:05:e4:01:24:d3 | Red Lion Controls | — |
| 192.168.88.60 / .61 / .80 / .130 | 00:90:e8:… | Moxa | — |
| 192.168.88.75 | 00:80:63:b5:b6:bb | Hirschmann | — |
| 192.168.88.95 / .2 | 00:0a:dc:5b:27:a0 / 00:0a:dc:64:85:c3 | RuggedCom | — |
| 192.168.88.100 / .15 | 00:e0:62:40:57:66 / 00:e0:62:00:17:0a | not in the bundled table | — |
| 192.168.88.115 | 00:40:9d:28:ee:0d | not in the bundled table | — |
| 192.168.89.1 | 00:0a:dc:64:85:c2 | RuggedCom | Sends only ICMP Destination Unreachable |
| 192.168.89.2 | 70:71:bc:3a:0d:e8 | not in the bundled table | DNS to 8.8.8.8 (`ntp1.dlink.com`, `localhost`) |
| 192.168.143.155 | a0:99:9b:1c:d8:65 | Apple OUI (the same MAC is also used by 192.168.88.53/.54/.55, so the tool withholds the attribution) | DHCP option 12 hostname `kali` (Mystery1) |
| 77.245.33.76 | (gateway MAC) | — | `machine-gw1.stage1.mguard.com` in a DNS answer (Mystery1) |

## Q3. Which industrial protocols are used?

**Confirmed** by payload signature:

| Protocol | Confirmed in | Evidence (observed) |
|---|---|---|
| **S7comm** | all three files | TPKT + COTP DT + 0x32. Read Var from 10.10.10.20 to 10.10.10.10 dominates |
| **Modbus/TCP** | Mystery2, Mystery1 | MBAP (protocol id 0, consistent length, valid function code) |
| **DNP3** | Mystery1 | 0x05 0x64 + matching header CRC (192.168.2.166 ↔ 192.168.88.95) |
| **EtherNet/IP (CIP)** | Mystery1 | ENIP ListIdentity (192.168.2.44 → 192.168.88.60) |
| COTP (ISO-on-TCP, without S7) | Mystery2, Mystery1 | Connection requests only, many to non-standard ports (presumably scanner probes) |

**Port only (suspected, port-only)**, payload not confirmed: IEC 60870-5-104 and OPC UA (Mystery1), DNP3 and EtherNet/IP (Mystery2).
All are connections with only SYNs or non-matching content; **it cannot be said that these protocols were used**.
On the IT side DNS, HTTP, TLS, SSH, NBNS and DHCP are confirmed. Telnet, FTP, SMB, SNMP, IPsec NAT-T, OpenVPN and others are port-only.

## Q4. Which devices are OT equipment?

| IP | Inferred role (inference) | Confidence | Main evidence |
|---|---|---|---|
| 10.10.10.10 | **PLC** | high | Answers S7comm requests of 3 clients (Ack_Data). Siemens OUI |
| 10.10.10.20 | **HMI** | medium | Polls 10.10.10.10 with S7 Read Var about every 1.0 s (about 46 hours, 100 % regular). Occasional Write Var |
| 10.10.10.30 | HMI (low) / EWS (low, Mystery3) | low | Isolated Write Var (not periodic). Thousands of TCP connections without data |
| 192.168.88.30 | **PLC** | high | S7comm responses and SZL order number `6ES7 212-1BD30-0XB0`. Siemens OUI |
| 192.168.88.20 / .50 / .100 | **PLC** | high | Modbus responses (Phoenix Contact / Red Lion OUI). Most responses are exceptions, however |
| 192.168.88.60 / .61 / .95 | PLC (Mystery1, high) / Server (Mystery2) | medium to low | Serve HTTP/SSH/TLS in addition to Modbus / DNP3 responses. Best regarded as Moxa / RuggedCom **gateway-type devices** (see Q10) |
| 192.168.88.25 / .51 / .49 / .75 / .115 | Server (devices with OT web management) | medium | Serve HTTP/TLS/SSH. Vendors include Advantech and Hirschmann |
| 192.168.88.1, 192.168.89.1, 192.168.88.2, .80, .130 | Network Device | medium to low | Router (one MAC sources several IPs), OUI of network equipment vendors |

## Q5. Roles of the main hosts and the evidence

- **10.10.10.10 → PLC (high)**
  - Inference evidence: "responds as S7comm server to 10.10.10.20, 10.10.10.30, 192.168.1.10", tens of thousands (up to about 80 thousand) of S7 response PDUs (payload-confirmed), "MAC vendor Siemens AG", "polled by 3 clients".
  - Observed: server side of TCP/102 (receives the SYN). Responses are Ack_Data Read Var / Write Var.
- **10.10.10.20 → HMI (medium)**
  - Evidence: "periodic S7comm polling of 10.10.10.10 every ~1.0s" (100 % of intervals within ±25 % of the median).
    On a single long-lived TCP connection (:49156 → :102) it sends 86,325 Job Read Var requests in Mystery2.
    5 Write Var in Mystery3 (consistent with operator setpoint writes).
  - Alternative: SCADA Server / Historian (read-only periodic collection). HMI was chosen because there is only one target PLC and there are writes.
- **10.10.10.30 → undetermined (HMI low / EWS low)**
  - Observed: only Write Var, or very few Setup/Read and Write Var. Not periodic (median interval 10–40 s, regularity 0–11 %).
  - Observed: opens many TCP connections without payload to 10.10.10.10:102 (Mystery3: 7,193, Mystery2: 30,347, Mystery1: 5,778).
  - Interpretation: a client doing liveness checks (connection monitoring) and occasional writes. Neither HMI nor EWS can be decided (Q10).
- **192.168.1.10 → HMI (low)**: runs Setup Communication → Read Var → Write Var against 10.10.10.10
  6–12 times at intervals of several to more than ten minutes. The requests come from a different subnet (192.168.1.0/24, Ubiquiti OUI).
- **192.168.2.x (.22, .42, .44, .53, .64, .88, .111, .113, .133, .137, .166, .199, ...) → Workstation (medium, scanners)**
  - Evidence: "scan-like behaviour: TCP SYN to N distinct ports on M hosts" (mostly never established).
  - Examples: 192.168.2.137 probes 1,000–65,535 ports on 19 hosts, 192.168.2.199 probes 64,801 ports.
  - Their industrial requests (Modbus FC17/43, ENIP ListIdentity, S7 SZL, COTP CR) are **discovery and probing**, not process control.
- **192.168.88.1 → Network Device (medium)**: MAC 00:07:7c:1a:61:83 is the source of 10–12 IPs (a router).
  It answers as the DNS server of 192.168.88.0/24, and every response is REFUSED.

## Q6. Who communicates with whom?

- See the combined "Industrial requests" table and, in each `MysteryN.md`, "Communications grouped by client → server:port", "Communication matrix" and "Mermaid".
- Summary (observed + inference):
  1. **S7 cell**: 10.10.10.20 → 10.10.10.10:102 (constant polling, most of all packets).
     10.10.10.30 → 10.10.10.10:102 (many short connections and isolated writes). 192.168.1.10 → 10.10.10.10:102 (sporadic reads and writes).
  2. **192.168.2.0/24 → 192.168.88.0/24** (through the Westermo router 192.168.88.1): port scans,
     industrial protocol discovery, HTTP/TLS/SSH/Telnet access. Mystery1 also shows large volumes of Modbus writes.
  3. **192.168.88.61 → 192.168.88.1:53**: constantly sends DNS queries for `time.nist.gov`, all REFUSED.
  4. **192.168.89.2 → 8.8.8.8:53**: DNS (`ntp1.dlink.com`, `localhost`). 192.168.89.1 returns ICMP Destination Unreachable (no external reachability).
  5. **10.100.152.128 ↔ 77.245.33.76 (UDP/4500 ↔ 4500)** (Mystery1): IPsec NAT-T (port-only, 16,397 packets).
     The peer is `machine-gw1.stage1.mguard.com` in DNS (the name of an mGuard remote maintenance gateway).

## Q7. Which hosts initiate industrial requests?

See the combined "Industrial requests" table. Highlights:

- 10.10.10.20 → 10.10.10.10 (S7 Read Var about every second; 163,228 requests over the three files, 5 of them Write Var)
- 10.10.10.30 → 10.10.10.10 (mainly S7 Write Var)
- 192.168.1.10 → 10.10.10.10 (S7 Setup/Read/Write)
- 192.168.2.166 → 192.168.88.60 / .61 / .95 (Modbus, about 16,500 requests each in Mystery1, of which about 7,000 are writes such as FC 15/23/5/6; DNP3 Disable Unsolicited ×9 → .95)
- 192.168.2.44 / .133 / .137 / .42 → 192.168.88.20 / .50 / .60 / .61 / .95 / .100 (Modbus FC17/43 = device identification, ENIP ListIdentity, S7 SZL)
- Evidence for the direction: the TCP SYN sender (`flows[].inferences.client.evidence = "sent TCP SYN"`, matches tshark) and the request/response decision from the payload (S7 ROSCTR, Modbus port and exception bit, DNP3 function code).

## Q8. Which hosts respond?

- 10.10.10.10 (S7 Ack_Data)
- 192.168.88.30 (S7; returns its order number in the SZL response)
- 192.168.88.20 / .50 / .60 / .61 / .95 / .100 (Modbus; many are **exception responses**: Illegal Function / Illegal Data Address / Gateway Path Unavailable / Server Device Failure)
- 192.168.88.95 (DNP3), 192.168.88.60 (ENIP ListIdentity)
- Evidence: `devices[].observed.ics_activity.<proto>.as_responder` and `ics_error_responses` in `inferences.suspicious[]`.

## Q9. Evidence for each conclusion

| Conclusion | Kind | Evidence (source) |
|---|---|---|
| 10.10.10.10 is a PLC | inference (high) | `devices[10.10.10.10].inferences.role.evidence`: S7 response count, Siemens OUI, 3 clients |
| 10.10.10.20 is an HMI | inference (medium) | `ics_activity.S7comm.as_requester[0].polling` = {interval_s: 1.0, regularity: 1.0} |
| S7comm is used | observed | `flows[].derived.protocol_evidence` = "N packet(s) matched: TPKT + COTP DT + S7 protocol id 0x32". Matches the number of s7comm frames in tshark (Mystery3: 47,464) |
| 192.168.2.x are scanners | inference (medium/high) | `port_scan` / `host_sweep` hints (SYNs to 1,000–65,535 ports). Consistent with the tshark conv,tcp count (Mystery1: about 930 thousand conversations) |
| 192.168.2.166 sends many Modbus writes | observed (operations) + inference (suspicious) | `ics_write` hint: FC15 ×3,432, FC23 ×3,432, ... About 16,000 exceptions in the responders' `ics_error_responses` |
| 192.168.88.30 is an S7-1200 family device | observed (string) + inference (model) | `protocol_fields.s7_szl_strings = "6ES7 212-1BD30-0XB0"` |
| 192.168.88.1 is a router | inference (medium) | `mac_shared_by_ips` = 10–12 |

Example tshark commands to re-check: `tshark -r Mystery2.pcap -Y "s7comm.header.rosctr==1" -T fields -e ip.src -e ip.dst | sort | uniq -c`,
`-Y 'mbtcp && _ws.col.info contains "Query"'`, `-q -z conv,tcp`.

## Q10. Which conclusions are uncertain?

- **Role of 10.10.10.30**: HMI or EWS cannot be decided. The purpose of the many connections without data (liveness monitoring, retries after failures, scanning) is also unknown.
- **192.168.88.60 / .61 / .95 (Moxa, RuggedCom)**: judged PLC (high) in Mystery1 because of Modbus responses, but
  Server in Mystery2 because they serve HTTP/SSH/TLS; **the conclusion differs between files**.
  Given the vendors and the "Gateway Path Unavailable" exceptions (.95), they are more likely **protocol gateways / communication devices** than PLCs.
  This is a limit of rule-based role inference.
- **192.168.1.10**: reads and writes S7 from another subnet. It cannot be decided whether this is an HMI, an EWS or unauthorised access.
- **192.168.88.100 / .115 / .15 / .85 / .105**: the OUI is not in the bundled table, so the vendor is unknown. The role rests only on the responses.
- **Port-only protocols** (IEC 104, OPC UA, Telnet, IPsec NAT-T, OpenVPN, ...): payload not confirmed.
  tshark decodes the IPsec NAT-T traffic as ESP, but this tool does not detect ESP and shows it as port-only.
- **MAC a0:99:9b:1c:d8:65 (Apple OUI)**: 192.168.88.53 / .54 / .55 and 192.168.143.155 (hostname `kali`) use the same MAC.
  The tool's rule "a MAC sending for several IPs is a router" made 192.168.88.53 a Network Device, but it is more likely
  a single host using several addresses (virtual NIC etc.), so **this role is probably wrong**.
- **ARP conflicts on 192.168.88.1** (Mystery2: 00:07:7c:1a:61:83 and b0:99:28:d9:1a:24) **and 192.168.88.52** (Mystery1):
  spoofing, hardware replacement and DHCP reassignment cannot be told apart.
- **Path between 10.10.10.0/24 and 192.168.x**: the route (router) by which 192.168.1.10 reaches 10.10.10.10 cannot be seen in the capture.
- Without TCP reassembly some split PDUs (large HTTP/TLS etc.) were not examined (`docs/validation.md`).

## Q11. Suspicious communication

| Confidence | Finding (inference) | Evidence (observed) |
|---|---|---|
| high | **Large-scale port scans and host sweeps from 192.168.2.0/24** (.22, .53, .137, .166, .199 and others) | SYNs to 1,000–65,535 ports on 16–19 hosts. ICMP echo sweeps. A host with the DHCP hostname `kali` is also present (Mystery1) |
| high | **Mass Modbus write function codes from 192.168.2.166 (fuzzing-like)** → 192.168.88.60 / .61 / .95 | About 16,500 requests each (about 7,000 writes: FC15/23/5/6 ...), answered by about 16,300–16,500 exception responses each (Mystery1) |
| high | **192.168.2.166 → 192.168.88.95 DNP3 Disable Unsolicited ×9** | DNP3 FC21 (Mystery1) |
| medium | Identification / enumeration of industrial devices (Modbus FC17/43, ENIP ListIdentity, S7 SZL) by several scanners | `ics_recon` hints |
| medium | S7 Write Var to 10.10.10.10 from 10.10.10.30 and 192.168.1.10, which are not the constantly polling HMI | `ics_write`, `unexpected_requester` (0.1–0.4 % of the total) |
| medium | About 43,000 TCP connections without data from 10.10.10.30 to 10.10.10.10:102 | `empty_ics_connections` |
| medium | COTP probes on non-standard ports (23, 80, 502, 4000/4001, 20000, 44818, ...) | `nonstandard_port` (consistent with service discovery by scanners) |
| medium | Clear-text Telnet access to OT devices (TCP/23 of 192.168.88.95 / .60 / .61 / .51 / .115) from many hosts in 192.168.2.0/24 (Mystery2, Mystery1). Also management access over HTTP/SSH | Telnet is port-only (payload in both directions, tshark decodes it as telnet), HTTP Host headers |
| low | External (public IP) communication: 192.168.89.2 → 8.8.8.8, 192.168.88.52 (Apple) → 192.195.142.13:1194 (OpenVPN port), 10.100.152.128 ↔ 77.245.33.76 (IPsec NAT-T, mGuard) | `public_ip_communication` |
| low | ARP conflicts (192.168.88.1, 192.168.88.52) | `arp_conflict` |

Note: "the operation was observed" is not the same as "it is unauthorised". Judging legitimacy requires comparison with the asset inventory and work records.

## Q12. What could not be identified?

- **IPs with role Unknown**: mostly destinations that never send (scanned addresses, external IPs). See the Role columns of the combined table.
- **Non-IP frames**: Loopback/CTP (EtherType 0x9000) of MAC 00:0e:38:95:1d:8b (Cisco OUI). Presumably a switch keep-alive, not confirmed.
- **Unidentified UDP**: flows with `protocol_status = unidentified`, e.g. 192.168.88.52 → 192.168.88.1:192.
- **Services that remain port-only**: IEC 104, OPC UA, Telnet, FTP, SMB, SNMP, RDP, VNC, MySQL, PostgreSQL, MS SQL and various ICS ports (PCWorx, Fox, FINS, MELSEC, ProConOS, GE SRTP, ...). Mostly only scan SYNs.
- **Content of S7 writes** (which value in which data block): the tool decodes only to the function level.
- **Content of ESP (IPsec)**: encrypted, unknown.
- **Identity of 192.168.89.2**: it queries the NTP name of a D-Link device, but OUI 70:71:bc is not in the bundled table.
- For the full list of limitations see `limitations` in each report.

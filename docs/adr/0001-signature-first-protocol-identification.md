# ADR 0001: Payload signatures confirm protocols; ports are only hints

- Status: accepted (2026-12-01)

## Context
The assignment forbids inferring protocols from file/folder names and warns against port-only conclusions.
ICS traffic is often on registered ports, but the same ports can carry other data (keep-alives, scans,
non-conforming payloads), and ICS protocols can run on non-standard ports.

## Decision
- Every protocol detector validates header constants **and** length fields (e.g. MBAP protocol id 0 and
  length, TPKT/COTP + S7 id 0x32, ENIP command + length, DNP3 header CRC, BVLC length, UA TCP size).
- A flow is `confirmed` only when at least one packet matches a signature. Flows that match nothing but use a
  registered port are labelled `suspected (port-only)` with lower weight in role inference.
- IEC 60870-5-104 (`0x68` + length) is a weak signature, so it additionally requires TCP/2404.
- Request/response direction comes from the payload where the protocol encodes it (S7 ROSCTR, CIP service
  bit 0x80, DNP3 function code / DIR bit, IEC 104 COT, BACnet PDU type) and from ports / the TCP handshake
  otherwise.

## Consequences
- Matches tshark on all development captures; finds Modbus that tshark misses when the TCP handshake makes
  tshark dispatch on the wrong port (see docs/validation.md).
- PDUs split across TCP segments are not reassembled and may stay unconfirmed (documented limitation).

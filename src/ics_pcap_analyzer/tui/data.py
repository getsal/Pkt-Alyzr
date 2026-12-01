"""Turn the report model into table rows and detail text (no Textual widgets here).

Every column and detail section carries its *kind* - observed, derived or inference - so the
interface can never show an inference as if it were a fact.  All strings that come from the
capture are untrusted: they are sanitised and wrapped in ``rich.text.Text`` (no markup parsing).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass, field

from rich.text import Text

from ..render import _fmt_bytes

OBSERVED, DERIVED, INFERENCE = "observed", "derived", "inference"
NOTE = "note"  # messages from the tool itself (warnings, limitations): not capture data
STYLE = {OBSERVED: "green", DERIVED: "cyan", INFERENCE: "italic yellow", NOTE: "dim"}
TAG = {OBSERVED: "O", DERIVED: "D", INFERENCE: "I"}
INFERENCE_MARK = "≈ "

ROW_LIMIT = 500
CELL_WIDTH = 60
MATRIX_COLUMNS = 25
DETAIL_ITEMS = 40
CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}
KIND_SHORT = {OBSERVED: "O", DERIVED: "D", INFERENCE: "I", NOTE: "note"}
STATUS_SHORT = {"confirmed": "ok", "suspected (port-only)": "port?", "unidentified": "?"}
STATUS_LEGEND = "St: ok = payload-confirmed, port? = port only (unconfirmed), ? = unidentified"


def clean(value) -> str:
    """Make a capture-derived value safe to print on a terminal (no control / escape characters)."""
    s = str(value)
    if s.isprintable():
        return s
    return "".join(c if c.isprintable() else " " if c in "\r\n\t" else "�" for c in s)


def ip_key(ip) -> tuple:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return (1, 0, str(ip))
    return (0, a.version, int(a))


@dataclass(frozen=True)
class Column:
    label: str
    kind: str | None = None  # None: row label (matrix)
    numeric: bool = False
    max_width: int = CELL_WIDTH  # longer values are cut in the table (the detail pane has them in full)
    tagged: bool = True  # False: no [O]/[D]/[I] prefix in the header (matrix receiver columns)

    @property
    def title(self) -> str:
        return f"[{TAG[self.kind]}] {self.label}" if self.kind and self.tagged else self.label


@dataclass(frozen=True)
class Cell:
    full: str
    sort: object  # None sorts last

    def short(self, width: int = CELL_WIDTH) -> str:
        return self.full if len(self.full) <= width else self.full[: width - 1] + "…"


def cell(value, sort=None) -> Cell:
    if value is None or value == "":
        return Cell("-", None)
    text = clean(value)
    if sort is None:
        sort = value if isinstance(value, int | float) else text.lower()
    return Cell(text, sort)


def guess(value: str, sort=None) -> Cell:
    """A cell holding an inferred value: always visibly marked."""
    c = cell(value, sort)
    return c if c.full == "-" else Cell(INFERENCE_MARK + c.full, c.sort)


@dataclass
class Row:
    cells: list[Cell]
    detail: Callable[[int], Text]  # argument: column index (used by the matrix)
    search: str = ""
    kind: str | None = None  # set when the whole row has one kind (summary table)

    def __post_init__(self) -> None:
        if not self.search:
            self.search = "\x00".join(c.full for c in self.cells).lower()


@dataclass
class Table:
    key: str
    title: str
    columns: list[Column]
    rows: list[Row]
    note: str = ""
    cell_cursor: bool = False
    empty: str = "No rows."

    def view(self, query: str = "", sort: int | None = None, reverse: bool = False,
             limit: int = ROW_LIMIT) -> tuple[list[Row], int]:
        """Filter (all words must match), sort, then cut to ``limit``. Returns (rows, matches)."""
        terms = query.lower().split()
        rows = [r for r in self.rows if all(t in r.search for t in terms)] if terms else self.rows
        if sort is not None:
            have = [r for r in rows if r.cells[sort].sort is not None]
            have.sort(key=lambda r: r.cells[sort].sort, reverse=reverse)
            rows = have + [r for r in rows if r.cells[sort].sort is None]
        return rows[:limit], len(rows)


# --------------------------------------------------------------------------- detail text
class Detail:
    def __init__(self, title: str) -> None:
        self.text = Text()
        self.text.append(clean(title) + "\n", style="bold")

    def section(self, kind: str, heading: str) -> None:
        label = "INFERENCE (not a fact)" if kind == INFERENCE else kind.upper()
        self.text.append(f"\n{label}", style=f"reverse {STYLE[kind].replace('italic ', '')}")
        self.text.append(f" {heading}\n", style=f"bold {STYLE[kind]}")

    def line(self, kind: str, text: str, indent: int = 0) -> None:
        mark = INFERENCE_MARK if kind == INFERENCE else ""
        self.text.append("  " * indent + mark + clean(text) + "\n", style=STYLE[kind])

    def field(self, kind: str, name: str, value) -> None:
        self.line(kind, f"{name}: {'-' if value is None or value == '' else value}")

    def items(self, kind: str, values: list[str], indent: int = 1) -> None:
        for v in values[:DETAIL_ITEMS]:
            self.line(kind, v, indent)
        if len(values) > DETAIL_ITEMS:
            self.line(kind, f"... {len(values) - DETAIL_ITEMS} more (export for all)", indent)

    def inference(self, what: str, confidence: str, evidence: list[str]) -> None:
        """The only way to print a conclusion: confidence and evidence are mandatory."""
        self.line(INFERENCE, what)
        self.line(INFERENCE, f"confidence: {confidence}", 1)
        self.line(INFERENCE, "evidence:", 1)
        self.items(INFERENCE, evidence or ["(none recorded)"], 2)


def status_cell(status: str) -> Cell:
    return cell(STATUS_SHORT.get(status, status))


def short_protocol(name: str) -> str:
    """``X (suspected)`` is shown as ``X?`` in tables."""
    suffix = " (suspected)"
    return name.removesuffix(suffix) + "?" if name.endswith(suffix) else name


def with_search(row: Row, *extra: str) -> Row:
    """Let the filter also find the long wording of abbreviated cells."""
    row.search = "\x00".join([row.search, *(clean(x).lower() for x in extra)])
    return row


def _endpoint(e: dict) -> str:
    if e["port"] is None:
        return e["ip"]
    return f"[{e['ip']}]:{e['port']}" if ":" in e["ip"] else f"{e['ip']}:{e['port']}"


def _vendor(vendor: dict | None) -> str | None:
    return vendor["name"] if vendor else None


# --------------------------------------------------------------------------- tables
def build_tables(report: dict) -> list[Table]:
    return [summary_table(report), devices_table(report), flows_table(report), protocols_table(report),
            matrix_table(report), suspicious_table(report)]


def summary_table(r: dict) -> Table:
    o, d = r["capture"]["observed"], r["capture"]["derived"]
    rows: list[Row] = []

    def add(kind: str, item: str, value, more: Callable[[Detail], None] | None = None) -> None:
        def detail(_col: int, kind=kind, item=item, value=value) -> Text:
            out = Detail(item)
            out.section(kind, item)
            out.line(kind, str(value))
            if more:
                more(out)
            return out.text

        shown = guess(value) if kind == INFERENCE else cell(value)
        short = cell(KIND_SHORT[kind], {OBSERVED: 0, DERIVED: 1, INFERENCE: 2, NOTE: 3}[kind])
        rows.append(with_search(Row([cell(item), short, shown], detail, kind=kind), kind))

    add(OBSERVED, "File", o["file"])
    add(OBSERVED, "Path", o["path"])
    add(OBSERVED, "Format", o["format"])
    add(OBSERVED, "Start", o["start"])
    add(OBSERVED, "End", o["end"])
    add(OBSERVED, "Duration (s)", o["duration_s"])
    add(OBSERVED, "Packets", o["packets"])
    add(OBSERVED, "Bytes", f"{o['bytes']} ({_fmt_bytes(o['bytes'])})")
    add(OBSERVED, "Undecoded pkts", o["undecoded_packets"])
    add(DERIVED, "Devices (IPs)", d["device_count"])
    add(DERIVED, "L2-only MACs", d["l2_only_device_count"])
    add(DERIVED, "IP endpoints", d["ip_endpoint_count"])
    add(DERIVED, "ICS (confirmed)", ", ".join(d["ics_protocols_confirmed"]) or "none")
    add(DERIVED, "ICS (port?)", ", ".join(d["ics_protocols_suspected"]) or "none")
    fs = r["flow_summary"]
    add(DERIVED, "Flows (all/listed)", f"{fs['flows_total']} / {fs['flows_in_report']}")
    hints = r["inferences"]["suspicious"]
    counts = {c: sum(1 for h in hints if h["confidence"] == c) for c in CONFIDENCE_RANK}

    def hint_evidence(out: Detail) -> None:
        out.section(INFERENCE, "Suspicious-activity hints")
        out.inference(f"{len(hints)} hint(s)", ", ".join(f"{k}: {v}" for k, v in counts.items()),
                      ["rule-based checks over observed traffic; each hint's evidence is on the Suspicious tab"])

    add(INFERENCE, "Suspicious hints",
        f"{len(hints)} (confidence high {counts['high']} / medium {counts['medium']} / low {counts['low']}; "
        "rule-based, see tab 6)", hint_evidence)
    for i, w in enumerate(r["warnings"], 1):
        add(NOTE, f"Warning {i}", w)
    for i, w in enumerate(r["limitations"], 1):
        add(NOTE, f"Limitation {i}", w)
    return Table("summary", "Summary", [Column("Item"), Column("Kind"), Column("Value")], rows,
                 note="Kind and colour: O observed, D derived, I inference, note = message from this tool.")


def device_detail(r: dict, dev: dict) -> Text:
    o, d = dev["observed"], dev["derived"]
    out = Detail(f"Device {dev['ip']}")
    role = dev["inferences"]["role"]
    out.section(INFERENCE, "Role")
    out.inference(role["role"], role["confidence"], role["evidence"])
    for alt in role.get("alternatives", []):
        out.inference(f"alternative: {alt['role']}", alt["confidence"], alt["evidence"])
    out.section(OBSERVED, "Traffic")
    out.field(OBSERVED, "MAC", o["mac"])
    out.field(OBSERVED, "Sent", f"{o['tx_packets']} pkts / {_fmt_bytes(o['tx_bytes'])}")
    out.field(OBSERVED, "Received", f"{o['rx_packets']} pkts / {_fmt_bytes(o['rx_bytes'])}")
    out.field(OBSERVED, "First seen", o["first_seen"])
    out.field(OBSERVED, "Last seen", o["last_seen"])
    out.field(OBSERVED, "Server ports", ", ".join(o["server_ports"][:DETAIL_ITEMS]))
    out.line(OBSERVED, "Protocols:")
    out.items(OBSERVED, [f"{p} ({'/'.join(x)})" for p, x in o["protocols"].items()])
    if o["protocol_fields"]:
        out.line(OBSERVED, "Identity fields:")
        out.items(OBSERVED, [f"{k} = {v['value']} (source: {v['source']})" for k, v in o["protocol_fields"].items()])
    ics = []
    for proto, sides in o["ics_activity"].items():
        for side, entries in sides.items():
            for e in entries:
                n = e.get("requests", e.get("responses"))
                ops = ", ".join(f"{k} x{v}" for k, v in list(e["operations"].items())[:5])
                ics.append(f"{proto} {side.replace('_', ' ')} with {e['peer']}: {n}; {ops}")
    if ics:
        out.line(OBSERVED, "Industrial activity:")
        out.items(OBSERVED, ics)
    out.line(OBSERVED, f"Peers ({len(o['peers'])}):")
    out.items(OBSERVED, [f"{p['ip']} ({p['packets']} pkts)" for p in o["peers"]])
    out.section(DERIVED, "Lookups")
    vendor = d["vendor"]
    out.field(DERIVED, "Vendor", f"{vendor['name']} (OUI {vendor['oui']}; {vendor['source']})" if vendor else None)
    if d["mac_note"]:
        out.line(DERIVED, d["mac_note"])
    for h in d["hostnames"][:DETAIL_ITEMS]:
        out.field(DERIVED, "Hostname", f"{h['name']} (source: {'; '.join(h['sources'])})")
    return out.text


def l2_detail(dev: dict) -> Text:
    out = Detail(f"L2-only device {dev['mac']}")
    role = dev["inferences"]["role"]
    out.section(INFERENCE, "Role")
    out.inference(role["role"], role["confidence"], role["evidence"])
    out.section(OBSERVED, "Traffic (no IP address observed)")
    out.field(OBSERVED, "Sent", f"{dev['packets']} pkts / {_fmt_bytes(dev['bytes'])}")
    out.field(OBSERVED, "Protocols", ", ".join(dev["protocols"]))
    out.field(OBSERVED, "First seen", dev["first_seen"])
    out.field(OBSERVED, "Last seen", dev["last_seen"])
    out.section(DERIVED, "Lookups")
    out.field(DERIVED, "Vendor", _vendor(dev["vendor"]))
    return out.text


def devices_table(r: dict) -> Table:
    cols = [Column("IP", OBSERVED), Column("Role", INFERENCE), Column("MAC", OBSERVED),
            Column("Vendor", DERIVED, max_width=22), Column("Host", DERIVED, max_width=24),
            Column("Proto", OBSERVED, max_width=30), Column("Tx", OBSERVED, True), Column("Rx", OBSERVED, True),
            Column("Evidence", INFERENCE)]

    def role_cells(role: dict) -> tuple[Cell, Cell]:
        return (guess(f"{role['role']} ({role['confidence']})",
                      (role["role"], -CONFIDENCE_RANK.get(role["confidence"], 0))),
                guess("; ".join(role["evidence"])))

    rows = []
    for dev in r["devices"]:
        o, d = dev["observed"], dev["derived"]
        role, evidence = role_cells(dev["inferences"]["role"])
        rows.append(with_search(Row([
            cell(dev["ip"], ip_key(dev["ip"])), role, cell(o["mac"]), cell(_vendor(d["vendor"])),
            cell(", ".join(h["name"] for h in d["hostnames"])),
            cell(", ".join(short_protocol(p) for p in o["protocols"])),
            cell(o["tx_packets"]), cell(o["rx_packets"]), evidence,
        ], lambda _c, dev=dev: device_detail(r, dev)), *o["protocols"]))
    for dev in r["l2_only_devices"]:
        role, evidence = role_cells(dev["inferences"]["role"])
        rows.append(Row([
            cell(None), role, cell(dev["mac"]), cell(_vendor(dev["vendor"])), cell(None),
            cell(", ".join(short_protocol(p) for p in dev["protocols"])), cell(dev["packets"]), cell(None), evidence,
        ], lambda _c, dev=dev: l2_detail(dev)))
    return Table("devices", "Devices", cols, rows, note="Proto: X? = suspected from the port only. Tx / Rx: packets.",
                 empty="No devices.")


def flow_detail(f: dict) -> Text:
    o, d, inf = f["observed"], f["derived"], f["inferences"]
    out = Detail(f["id"])
    out.section(INFERENCE, "Direction")
    if inf["client"]:
        for name in ("client", "server"):
            e = inf[name]
            out.inference(f"{name}: {_endpoint(e)}", e["confidence"], [e["evidence"]])
    else:
        out.line(INFERENCE, "client / server: unknown (insufficient evidence)")
    req = inf["requester"]
    if req:
        # the report gives requester evidence but no separate grade: say so instead of inventing one
        out.inference(f"requester: {_endpoint(req)}", "not graded separately", [req["evidence"]])
        if inf["responder"]:
            out.inference(f"responder: {_endpoint(inf['responder'])}", "not graded separately",
                          ["the other endpoint of the inferred requester"])
    out.section(OBSERVED, "Traffic")
    out.field(OBSERVED, "Transport", o["transport"])
    out.field(OBSERVED, "Endpoint A", _endpoint(o["endpoint_a"]))
    out.field(OBSERVED, "Endpoint B", _endpoint(o["endpoint_b"]))
    out.field(OBSERVED, "Packets / bytes", f"{o['packets']} / {_fmt_bytes(o['bytes'])}")
    out.field(OBSERVED, "A -> B", f"{o['a_to_b']['packets']} pkts / {_fmt_bytes(o['a_to_b']['bytes'])}")
    out.field(OBSERVED, "B -> A", f"{o['b_to_a']['packets']} pkts / {_fmt_bytes(o['b_to_a']['bytes'])}")
    out.field(OBSERVED, "First seen", o["first_seen"])
    out.field(OBSERVED, "Last seen", o["last_seen"])
    out.field(OBSERVED, "Duration (s)", o["duration_s"])
    out.field(OBSERVED, "Payload packets", o["payload_packets"])
    out.field(OBSERVED, "TCP retransmissions skipped", o["tcp_retransmissions_skipped"])
    if o["operations"]:
        # the "request"/"response" label inside an operation may come from the inferred direction
        out.line(OBSERVED, "Operations (request/response labels may rely on inferred direction):")
        out.items(OBSERVED, [f"{k} x{v}" for k, v in o["operations"].items()])
    for proto, fields in o["protocol_fields"].items():
        out.line(OBSERVED, f"{proto} fields:")
        out.items(OBSERVED, [f"{k}: {', '.join(v)}" for k, v in fields.items()])
    out.section(DERIVED, "Protocol identification")
    out.field(DERIVED, "Protocol", d["protocol"])
    out.field(DERIVED, "Status", d["protocol_status"])
    out.field(DERIVED, "Evidence", d["protocol_evidence"])
    return out.text


def flows_table(r: dict) -> Table:
    cols = [Column("A", OBSERVED), Column("B", OBSERVED), Column("L4", OBSERVED),
            Column("Proto", DERIVED), Column("St", DERIVED), Column("Pkts", OBSERVED, True),
            Column("Bytes", OBSERVED, True), Column("Client→Server", INFERENCE),
            Column("Evidence", INFERENCE)]
    rows = []
    for f in r["flows"]:
        o, d, inf = f["observed"], f["derived"], f["inferences"]
        a, b = o["endpoint_a"], o["endpoint_b"]
        c, s = inf["client"], inf["server"]
        if c:
            direction = guess(f"{_endpoint(c)} → {_endpoint(s)} ({s['confidence']})",
                              (ip_key(c["ip"]), ip_key(s["ip"])))
            evidence = guess(s["evidence"])
        else:
            direction, evidence = cell(None), cell(None)
        rows.append(with_search(Row([
            cell(_endpoint(a), (ip_key(a["ip"]), a["port"] or 0)),
            cell(_endpoint(b), (ip_key(b["ip"]), b["port"] or 0)),
            cell(o["transport"]), cell(d["protocol"]), status_cell(d["protocol_status"]), cell(o["packets"]),
            cell(o["bytes"]), direction, evidence,
        ], lambda _c, f=f: flow_detail(f)), d["protocol_status"]))
    fs = r["flow_summary"]
    note = STATUS_LEGEND
    if fs["flows_in_report"] < fs["flows_total"]:
        note += (f"\nReport lists {fs['flows_in_report']} of {fs['flows_total']} flows (largest + payload-confirmed "
                "industrial); filtering searches these. All: analyze --all-flows.")
    return Table("flows", "Flows", cols, rows, note=note, empty="No flows.")


def protocols_table(r: dict) -> Table:
    cols = [Column("Proto", DERIVED), Column("St", DERIVED), Column("ICS", DERIVED),
            Column("Flows", DERIVED, True), Column("Pkts", DERIVED, True),
            Column("Sig", OBSERVED, True), Column("Bytes", DERIVED, True)]

    def detail(p: dict) -> Text:
        out = Detail(p["protocol"])
        out.section(DERIVED, "Totals")
        out.field(DERIVED, "Status", p["status"])
        out.field(DERIVED, "Industrial protocol", "yes" if p["ics"] else "no")
        out.field(DERIVED, "Flows", p["flows"])
        out.field(DERIVED, "Packets", p["packets"])
        out.field(DERIVED, "Bytes", _fmt_bytes(p["bytes"]))
        out.section(OBSERVED, "Payload signatures")
        out.field(OBSERVED, "Packets matching the signature", p["packets_with_signature"])
        names = {p["protocol"], f"{p['protocol']} (suspected)"}
        users = [d["ip"] for d in r["devices"] if names & set(d["observed"]["protocols"])]
        out.section(DERIVED, f"Devices using it ({len(users)})")
        out.items(DERIVED, users)
        return out.text

    rows = [with_search(Row([cell(p["protocol"]), status_cell(p["status"]), cell("yes" if p["ics"] else "no"),
                             cell(p["flows"]), cell(p["packets"]), cell(p["packets_with_signature"]),
                             cell(p["bytes"])], lambda _c, p=p: detail(p)), p["status"])
            for p in r["capture"]["derived"]["protocols"]]
    return Table("protocols", "Protocols", cols, rows,
                 note=STATUS_LEGEND + "\nSig = packets matching the payload signature.", empty="No protocols.")


def matrix_table(r: dict) -> Table:
    """Host x host packet counts: rows send, columns receive. Only the busiest receivers get a column."""
    sent: dict[str, dict[str, dict]] = {}
    received: dict[str, int] = {}
    for c in r["communication_matrix"]["cells"]:
        sent.setdefault(c["src"], {})[c["dst"]] = c
        received[c["dst"]] = received.get(c["dst"], 0) + c["packets"]
    targets = sorted(received, key=lambda h: (-received[h], ip_key(h)))[:MATRIX_COLUMNS]
    cols = [Column("Src↓ Dst→", None), Column("Sent", DERIVED, True), Column("Other", DERIVED, True)]
    cols += [Column(t, DERIVED, True, tagged=False) for t in targets]
    between: dict[frozenset, dict[str, int]] = {}
    for f in r["flows"]:
        pair = frozenset((f["observed"]["endpoint_a"]["ip"], f["observed"]["endpoint_b"]["ip"]))
        protos = between.setdefault(pair, {})
        name = f["derived"]["protocol"]
        if f["derived"]["protocol_status"] != "confirmed":
            name += f" ({f['derived']['protocol_status']})"
        protos[name] = protos.get(name, 0) + f["observed"]["packets"]

    def detail(col: int, src: str) -> Text:
        peers = sent[src]
        if col < 3:
            out = Detail(f"Sender {src}")
            out.section(DERIVED, f"Sends to {len(peers)} host(s)")
            out.items(DERIVED, [f"{d}: {c['packets']} pkts / {_fmt_bytes(c['bytes'])}"
                                for d, c in sorted(peers.items(), key=lambda x: -x[1]["packets"])])
            return out.text
        dst = targets[col - 3]
        out = Detail(f"{src} → {dst}")
        out.section(DERIVED, "Directed traffic")
        for a, b in ((src, dst), (dst, src)):
            c = sent.get(a, {}).get(b)
            out.field(DERIVED, f"{a} → {b}",
                      f"{c['packets']} pkts / {_fmt_bytes(c['bytes'])}" if c else "no packets")
        protos = between.get(frozenset((src, dst)), {})
        out.section(DERIVED, "Protocols between the pair (listed flows)")
        out.items(DERIVED, [f"{p}: {n} pkts" for p, n in sorted(protos.items(), key=lambda x: -x[1])] or ["none listed"])
        return out.text

    rows = []
    for src in sorted(sent, key=lambda h: (-sum(c["packets"] for c in sent[h].values()), ip_key(h))):
        peers = sent[src]
        total = sum(c["packets"] for c in peers.values())
        shown = [peers[t]["packets"] if t in peers else None for t in targets]
        cells = [cell(src, ip_key(src)), cell(total), cell(total - sum(x or 0 for x in shown))]
        cells += [Cell("", None) if x is None else cell(x) for x in shown]
        # filtering matches the sender or any receiver of that sender
        rows.append(Row(cells, lambda col, src=src: detail(col, src),
                        search="\x00".join([src, *peers]).lower()))
    note = (f"Packets [D], row = sender; Other = to receivers without a column. "
            f"Columns: {len(targets)} busiest of {len(received)} receivers. Filter matches sender or receiver.")
    return Table("matrix", "Matrix", cols, rows, note=note, cell_cursor=True, empty="No IP traffic.")


def suspicious_table(r: dict) -> Table:
    cols = [Column("Conf", INFERENCE), Column("Hint", INFERENCE, max_width=50), Column("Evidence", INFERENCE),
            Column("Type", INFERENCE, max_width=30)]

    def detail(h: dict) -> Text:
        out = Detail("Suspicious-activity hint")
        out.section(INFERENCE, h["type"])
        out.inference(h["title"], h["confidence"], h["evidence"])
        if h.get("note"):
            out.line(INFERENCE, f"note: {h['note']}")
        return out.text

    hints = sorted(r["inferences"]["suspicious"], key=lambda h: -CONFIDENCE_RANK.get(h["confidence"], 0))
    rows = [Row([guess(h["confidence"], CONFIDENCE_RANK.get(h["confidence"], 0)), guess(h["title"]),
                 guess("; ".join(h["evidence"])), guess(h["type"])], lambda _c, h=h: detail(h))
            for h in hints]
    return Table("suspicious", "Suspicious", cols, rows,
                 note="Everything on this tab is a rule-based guess, not proof of an attack.",
                 empty="No rule fired. (Absence of hints is not evidence of absence.)")

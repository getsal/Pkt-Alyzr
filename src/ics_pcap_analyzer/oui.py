"""MAC vendor lookup from the bundled OUI subset (data/oui.tsv)."""

from __future__ import annotations

from functools import lru_cache
from importlib import resources

SOURCE = ("bundled OUI subset (IEEE MA-L registry as distributed in Wireshark's manuf "
          "database, tshark 4.6); ICS/IT vendors only")


@lru_cache(maxsize=1)
def _table() -> dict[str, str]:
    out: dict[str, str] = {}
    text = resources.files("ics_pcap_analyzer").joinpath("data/oui.tsv").read_text(encoding="utf-8")
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        pre, _, name = line.partition("\t")
        out[pre.strip().upper()] = name.strip().rstrip(",")
    return out


def lookup(mac: str | None) -> dict | None:
    if not mac or len(mac) < 8:
        return None
    first = int(mac[:2], 16)
    if first & 0x02:
        return {"name": "Locally administered address (no vendor)", "oui": mac[:8].upper(), "source": "IEEE U/L bit"}
    if first & 0x01:
        return None
    name = _table().get(mac[:8].upper())
    if not name:
        return None
    return {"name": name, "oui": mac[:8].upper(), "source": SOURCE}


ICS_VENDOR_KEYWORDS = ("siemens", "rockwell", "allen", "schneider", "moxa", "hirschmann", "phoenix",
                       "wago", "beckhoff", "omron", "mitsubishi", "honeywell", "yokogawa", "emerson",
                       "abb", "b&r", "bernecker", "schweitzer", "red lion", "prosoft", "westermo",
                       "ruggedcom", "ge fanuc", "general electric", "turck", "pilz", "festo", "opto 22",
                       "unitronics", "advantech", "eaton", "johnson controls", "tridium", "yaskawa")
NETWORK_VENDOR_KEYWORDS = ("cisco", "juniper", "aruba", "hirschmann", "moxa", "westermo", "ruggedcom",
                           "netgear", "tp-link", "ubiquiti", "mikrotik", "routerboard", "fortinet",
                           "palo alto", "zyxel", "d-link", "extreme networks", "arista", "belden")
VIRTUAL_VENDOR_KEYWORDS = ("vmware", "xensource", "parallels", "qemu", "virtualbox", "oracle")


def vendor_category(name: str | None) -> set[str]:
    if not name:
        return set()
    n = name.lower()
    cats = set()
    if any(k in n for k in ICS_VENDOR_KEYWORDS):
        cats.add("ics")
    if any(k in n for k in NETWORK_VENDOR_KEYWORDS):
        cats.add("network")
    if any(k in n for k in VIRTUAL_VENDOR_KEYWORDS):
        cats.add("virtual")
    return cats

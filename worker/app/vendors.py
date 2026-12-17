"""MAC address -> vendor (OUI) lookup, and vendor -> "does this maker build CCTV?".

The vendor table is the IEEE registration list that ships with Nmap
(/usr/share/nmap/nmap-mac-prefixes, ~46k assignments), parsed once per worker
process. That is the same data Nmap itself uses to annotate MAC addresses, so
the inventory gets a vendor for effectively every device that answers with a
MAC — instead of the ~47 prefixes a hand-kept table can cover.

``OUI_VENDORS`` below is an *override* table: it is consulted first, so an
operator can correct a name the registry gets wrong or unhelpful without
touching the container image.
"""

import logging
import os
import re

log = logging.getLogger("ipasset.worker")

NMAP_MAC_PREFIXES = os.environ.get("NMAP_MAC_PREFIXES", "/usr/share/nmap/nmap-mac-prefixes")

# Operator overrides, checked before the registry. Extend freely.
OUI_VENDORS = {
    "00:0C:29": "VMware",
    "00:05:69": "VMware",
    "00:15:5D": "Microsoft Hyper-V",
    "00:50:56": "VMware",
    "00:1C:42": "Parallels",
    "08:00:27": "VirtualBox",
    "00:16:3E": "Xen",
    "00:0D:3A": "Microsoft Hyper-V",
    "DC:A6:32": "Raspberry Pi Trading",
    "B8:27:EB": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Trading",
}

_OUI_LINE = re.compile(r"^([0-9A-Fa-f]{6,8})\s+(.+)$")

# Trailing corporate suffixes: they make the Vendor column needlessly wide and
# never help a human identify the device.
_SUFFIX = re.compile(
    r"[\s,.\-]*\b(co|company|corp|corporation|inc|incorporated|ltd|limited|llc|llp|lp|plc|gmbh|"
    r"ag|sa|sas|srl|sro|bv|nv|oy|ab|kk|pty|pte|pvt|sdn|bhd|tbc|holdings?|group)\b[\s,.\-]*$",
    re.IGNORECASE,
)
_PUNCT = re.compile(r"[\s,.\-]+$")


def _tidy(name: str) -> str:
    """'Hangzhou Hikvision Digital Technology Co., Ltd.' -> 'Hangzhou Hikvision Digital Technology'."""
    name = re.sub(r"\s+", " ", name).strip()
    while True:
        shorter = _PUNCT.sub("", _SUFFIX.sub("", name)).strip()
        # Never trim a name away: stop when there is nothing sensible left.
        if shorter == name or len(shorter) < 2:
            return name or _PUNCT.sub("", name)
        name = shorter


def _parse_prefix_file(path: str) -> dict[int, dict[str, str]]:
    """Group assignments by prefix length: {6: {...}, 7: {...}} (hex digits).

    Most lines are 24-bit OUIs; Nmap's file also carries longer blocks (a
    28-bit MA-M, e.g. '0055DA0'), so matching must prefer the longest prefix.
    """
    table: dict[int, dict[str, str]] = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line or line.startswith("#"):
                continue
            m = _OUI_LINE.match(line.strip())
            if not m:
                continue
            prefix, vendor = m.group(1).upper(), _tidy(m.group(2))
            if not vendor:
                continue
            table.setdefault(len(prefix), {})[prefix] = vendor
    return table


class _Oui:
    """Lazily loaded OUI table; a missing file degrades to the override table."""

    def __init__(self) -> None:
        self._by_len: dict[int, dict[str, str]] | None = None
        self.source = "overrides only"

    def _load(self) -> dict[int, dict[str, str]]:
        if self._by_len is None:
            try:
                self._by_len = _parse_prefix_file(NMAP_MAC_PREFIXES)
                self.source = NMAP_MAC_PREFIXES
                log.info("Loaded %d OUI assignments from %s",
                         sum(len(v) for v in self._by_len.values()), NMAP_MAC_PREFIXES)
            except OSError as exc:
                self._by_len = {}
                log.warning("No OUI registry at %s (%s); using the built-in overrides",
                            NMAP_MAC_PREFIXES, exc.strerror)
        return self._by_len

    def lookup(self, hex6: str) -> str | None:
        table = self._load()
        for length in sorted(table, reverse=True):  # 8, 7, then plain 24-bit OUI
            if len(hex6) >= length and hex6[:length] in table[length]:
                return table[length][hex6[:length]]
        return None


_registry = _Oui()


def _hex_digits(mac: str) -> str:
    return re.sub(r"[^0-9A-F]", "", mac.upper())


def vendor_from_mac(mac: str | None) -> str | None:
    """Vendor for a MAC address, or None if the address or prefix is unknown."""
    if not mac:
        return None
    # Overrides are keyed by the 3-octet prefix; the input may use any separator.
    override = OUI_VENDORS.get(oui_of(mac) or "")
    if override:
        return override
    digits = _hex_digits(mac)
    if len(digits) < 6:
        return None
    return _registry.lookup(digits)


def oui_of(mac: str | None) -> str | None:
    """The 'AA:BB:CC' prefix itself, useful for spotting a maker's other devices."""
    if not mac:
        return None
    digits = _hex_digits(mac)
    return ":".join(digits[i : i + 2] for i in range(0, min(6, len(digits)), 2)) if len(digits) >= 6 else None


# Makers whose business is video surveillance. A match here is strong evidence
# that the device behind the address is a camera (or an NVR) rather than a host.
CAMERA_VENDORS_STRONG = [
    "hikvision", "dahua", "imou", "lechange", "amcrest", "zmodo", "uniview", "univiewer",
    "tiandy", "hanwha", "samtech", "techwin", "qvis", "axis communications", "avigilon",
    "mobotix", "iqinlogic", "vbrick", "exacq", "genetec", "milestone systems", "luxell",
    "vivotek", "vision institution", "everfocus", "geovision", "reolink", "foscam",
    "american dynamics", "avtech", "vidikon", "secutek", "sunell", "koamac", "digital raise",
    "bosch security", "robert bosch gmbh sec", "samsung techwin", "smd awerion", "arenar",
    "nuuo", "pixord", "wisen", "smart vision", "trendnet camera", "secautomation",
]

# Makers of cameras *and* of everything else (TVs, phones, NVR software, door
# stations). Corroborating evidence is required before calling such a host a camera.
CAMERA_VENDORS_WEAK = [
    "samsung", "lg electronics", "sony", "panasonic", "toshiba", "honeywell", "canon",
    "jvc", "philips", "grandstream", "tp-link", "d-link", "netgear", "zyxel", "huawei",
    "zte", "logitech", "eufy", "anker", "ring", "bosch", "schneider", "cisco",
    "alhua", "digifocus", "estorm", "provision", "isilon", "videotron",
]


def camera_vendor(vendor: str | None) -> str | None:
    """'strong', 'weak' or None: how much a vendor name implies CCTV gear."""
    if not vendor:
        return None
    name = vendor.lower()
    if any(p in name for p in CAMERA_VENDORS_STRONG):
        return "strong"
    if any(p in name for p in CAMERA_VENDORS_WEAK):
        return "weak"
    return None

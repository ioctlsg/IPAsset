"""What kind of device is behind this address?

The scanner's job is not only "something answered 554" but "there is a camera at
10.0.5.42". A single signal is never enough on a real network:

  * RTSP is also served by NVRs, media servers, TVs and some printers;
  * a Hikvision *MAC* proves the NIC came from Hikvision, not that this box is a
    camera — their iVMS/NVR software runs on ordinary servers;
  * port 8000 is both "Hikvision private protocol" and "some web app".

So evidence is grouped into three kinds and added up per device class:

  family    — points at a surveillance product (brand name in a banner, Nmap's
              webcam device type from a matched probe)
  specific  — distinguishes a camera from an NVR (a page titled "DVR Web"
              against one titled "AXIS M1065 Web Page")
  common    — corroborates either of those (RTSP open, a brand-private
              management port, a surveillance maker's OUI)

The strongest class wins, and the reasons are stored with it: an integrator has
to be able to sanity-check a 40% guess in ten seconds and reject a wrong one.
"""

import re

from .vendors import camera_vendor, vendor_from_mac

# Device classes. Stored as plain text: a new class needs no migration, and the
# API's ?device= filter validates against the classes actually in the database.
CLASS_CAMERA = "ip_camera"
CLASS_NVR = "nvr_dvr"
CLASS_PRINTER = "printer"
CLASS_PHONE = "voip_device"
CLASS_NETWORK = "network_gear"
CLASS_MEDIA = "media_server"
CLASS_HOST = "host"

# What the dashboard counts as "CCTV".
CAMERA_CLASSES = (CLASS_CAMERA, CLASS_NVR)

# Ports that mean something specific to surveillance gear.
RTSP_PORTS = {554, 7554, 8554, 10554}
# Brand-private management ports: meaningless on anything else.
BRAND_PORTS = {37777, 51208, 2020, 8200, 8088, 3903, 8001, 93}
# HTTP alternatives: only corroborate other evidence, never evidence alone.
CAMERA_SUPPORT_PORTS = {80, 443, 8000, 8008, 8080, 8443, 8899}
# Services an embedded camera would not run — this is a computer.
HOSTLIKE_PORTS = {3389, 139, 445, 1433, 3306, 5432, 27017}

W_DEVICETYPE_CAM = 55  # Nmap matched a probe asserting d/webcam/
W_CAMERA_TEXT = 50
W_NVR_TEXT = 50
W_NVR_PREFERENCE = 5  # "DVR" in a banner is the more specific claim
W_BRAND_TEXT = 40
W_OUI_STRONG = 40
W_OUI_WEAK = 12
W_RTSP = 30
W_BRAND_PORT = 30
W_SUPPORT_PORT = 8
W_HOSTNAME = 12
W_CLASS_OTHER = 45
W_HOSTLIKE = 25

MIN_CONFIDENCE = 25
EVIDENCE_MAX = 300

# Surveillance brands: their firmware on an address means surveillance equipment
# without saying whether it is the camera or the recorder.
_BRAND_TEXT = re.compile(
    r"hikvision|hikvision-web|dahua|imou|lechange|amcrest|zmodo|uniview|tiandy|hanwha|qvis"
    r"|\baxis\b|foscam|reolink|vivotek|vision institution|mobotix|avigilon|vidikon|avtech"
    r"|american dynamics|techwin|everfocus|geovision|wisen|secutek|sunell|nuuo|pixord|vbrick"
    r"|samsung ?techwin|are vision|alnica|iqinlogic",
    re.IGNORECASE,
)
# Words that name a camera rather than a recorder.
_CAMERA_TEXT = re.compile(
    r"ip ?camera|network camera|hd camera|dome camera|\bdome\b|\bptz\b|bullet camera|webcam"
    r"|ipcam|ip-cam|video server|netvideo|surveillance camera|security camera|live view"
    r"|onvif|isapi|video streaming",
    re.IGNORECASE,
)
_NVR_TEXT = re.compile(r"\b(nvr|dvr|xvr)\b|network video ?recorder|video ?recorder|dvs-webs|videobox",
                       re.IGNORECASE)
_PRINTER_TEXT = re.compile(r"\b(lpr|jetdirect|ipp|jetadmin)\b|hewlett.?packard.*print|canon.*print", re.IGNORECASE)
_PHONE_TEXT = re.compile(r"\b(sip|snom|polycom|yealink|grandstream|avaya|mitel)\b", re.IGNORECASE)
_NETWORK_TEXT = re.compile(
    r"cisco|juniper|arista|ubiquiti|unifi|ruckus|aruba|fortinet|fortigate|procurve|opengear|raritan"
    r"|zyxel.*switch|huawei.*switch",
    re.IGNORECASE,
)
_MEDIA_TEXT = re.compile(
    r"synology|qnap|readynas|drobo|xbmc|kodi|firetv|nvidia shield|appletv|chromecast|dvdstb"
    r"|mediastream|live555|rtspserver",
    re.IGNORECASE,
)
_HOSTNAME_CAMERA = re.compile(r"(^|[-_.])(cam|cams|ipc|dome|ptz|bullet|nvr|dvr|xvr|videocam)", re.IGNORECASE)


def host_vendor(host: dict) -> str | None:
    """Vendor from our OUI table, falling back to the one Nmap put on the MAC."""
    return vendor_from_mac(host.get("mac")) or host.get("mac_vendor")


def _open_ports(host: dict) -> list[dict]:
    return [p for p in host.get("ports") or [] if (p.get("state") or "").lower() == "open"]


def _text_blob(host: dict) -> str:
    """Everything worth reading: service banners, model strings, NSE script output."""
    bits: list[str] = []
    for p in _open_ports(host):
        for key in ("service", "product", "version", "extrainfo"):
            if p.get(key):
                bits.append(str(p[key]))
        for out in (p.get("scripts") or {}).values():
            bits.append(str(out))
    for out in (host.get("scripts") or {}).values():
        bits.append(str(out))
    return " | ".join(bits)


def _devicetypes(host: dict) -> list[str]:
    return [(p.get("devicetype") or "").lower() for p in _open_ports(host)]


def _short(items: list[int] | set[int]) -> str:
    return ", ".join(str(x) for x in sorted(items))


def _evidence(host: dict) -> tuple[dict[str, list[tuple[int, str]]], list[tuple[int, str]]]:
    """Scores per device class, plus penalties that apply to camera verdicts."""
    scores: dict[str, list[tuple[int, str]]] = {}

    def add(cls: str, weight: int, why: str) -> None:
        scores.setdefault(cls, []).append((weight, why))

    blob = _text_blob(host)
    types = _devicetypes(host)
    ports = _open_ports(host)
    open_ports = {p["port"] for p in ports}

    # --- surveillance family (could be the camera or the recorder) ---
    if "webcam" in types:
        add(CLASS_CAMERA, W_DEVICETYPE_CAM, "Nmap matched a webcam service fingerprint")
    elif "media device" in types:
        add(CLASS_CAMERA, W_DEVICETYPE_CAM // 2, "Nmap device type: media device")
    brand = _BRAND_TEXT.search(blob)
    if brand:
        add(CLASS_CAMERA, W_BRAND_TEXT, f'surveillance brand in banner: "{brand.group(0).strip()}"')
        add(CLASS_NVR, W_BRAND_TEXT, f'surveillance brand in banner: "{brand.group(0).strip()}"')

    # --- camera vs recorder ---
    cam = _CAMERA_TEXT.search(blob)
    if cam:
        add(CLASS_CAMERA, W_CAMERA_TEXT, f'banner names a camera: "{cam.group(0).strip()}"')
    rec = _NVR_TEXT.search(blob)
    if rec:
        add(CLASS_NVR, W_NVR_TEXT + W_NVR_PREFERENCE, f'banner names a recorder: "{rec.group(0).strip()}"')
    hn = host.get("hostname") or ""
    if _HOSTNAME_CAMERA.search(hn):
        add(CLASS_CAMERA if not rec else CLASS_NVR, W_HOSTNAME, f"hostname {hn} follows camera naming")

    # --- corroboration, shared by both video classes ---
    # Adding it to both classes is deliberate: an NVR and a camera are told apart
    # by the specific evidence above, not by how many video signals are present.
    # With no specific evidence the two tie, and the tie falls to ip_camera,
    # which is both the likelier device and the one being looked for.
    vendor = host_vendor(host)
    strength = camera_vendor(vendor)
    if strength == "strong":
        why = f"MAC vendor {vendor} (surveillance equipment maker)"
        add(CLASS_CAMERA, W_OUI_STRONG, why)
        add(CLASS_NVR, W_OUI_STRONG, why)
    elif strength == "weak":
        why = f"MAC vendor {vendor} (makes cameras among other devices)"
        add(CLASS_CAMERA, W_OUI_WEAK, why)
        add(CLASS_NVR, W_OUI_WEAK, why)

    rtsp_ports = open_ports & RTSP_PORTS
    if rtsp_ports or any((p.get("service") or "").lower() == "rtsp" for p in ports):
        why = f"RTSP on {_short(rtsp_ports)}" if rtsp_ports else "service rtsp detected"
        add(CLASS_CAMERA, W_RTSP, why)
        add(CLASS_NVR, W_RTSP, why)

    brand_ports = open_ports & BRAND_PORTS
    if brand_ports:
        why = f"camera management port {_short(brand_ports)}"
        add(CLASS_CAMERA, W_BRAND_PORT, why)
        add(CLASS_NVR, W_BRAND_PORT, why)
    else:
        support = open_ports & CAMERA_SUPPORT_PORTS
        if support and scores:
            why = f"port {_short(support)} (camera management port)"
            add(CLASS_CAMERA, W_SUPPORT_PORT, why)
            add(CLASS_NVR, W_SUPPORT_PORT, why)

    # --- competing classes ---
    hostlike = open_ports & HOSTLIKE_PORTS
    penalties: list[tuple[int, str]] = []
    if hostlike:
        why = f"ports {_short(hostlike)} are desktop/server services, not embedded firmware"
        add(CLASS_HOST, W_HOSTLIKE, why)
        # Recorded twice on purpose. RTSP and a surveillance banner also describe
        # a server running VMS software, so desktop services have to *discount* a
        # camera verdict, not merely compete with a weaker one.
        penalties.append((W_HOSTLIKE, why))
    if "printer" in types or _PRINTER_TEXT.search(blob):
        add(CLASS_PRINTER, W_CLASS_OTHER, "print service / Nmap printer device type")
    if any(t in types for t in ("phone", "voip phone")) or _PHONE_TEXT.search(blob):
        add(CLASS_PHONE, W_CLASS_OTHER, "VoIP phone service / Nmap phone device type")
    if any(t in types for t in ("router", "switch", "firewall", "wap", "bridge", "broadband")) or _NETWORK_TEXT.search(blob):
        add(CLASS_NETWORK, W_CLASS_OTHER, "routing, switching or firewall service")
    if any("storage" in t for t in types) or _MEDIA_TEXT.search(blob):
        add(CLASS_MEDIA, W_CLASS_OTHER, "media server / NAS service")

    return scores, penalties


def classify(host: dict, min_confidence: int = MIN_CONFIDENCE) -> dict | None:
    """Return {device_class, device_confidence, device_evidence}, or None.

    None means "this sweep saw nothing to classify from" — usually the host
    answered a ping but the version pass produced no port data. That is not the
    same as a weak answer, and must not overwrite an earlier verdict.
    """
    scores, penalties = _evidence(host)
    if not scores:
        return None

    ranked = sorted(scores.items(), key=lambda kv: sum(w for w, _ in kv[1]), reverse=True)
    (cls, reasons), total = ranked[0], sum(w for w, _ in ranked[0][1])

    # RTSP and a Hikvision banner also describe a server running VMS software, so
    # desktop services discount a camera verdict instead of being ignored.
    penalty_note = None
    if cls in CAMERA_CLASSES and penalties:
        penalty = sum(w for w, _ in penalties)
        total -= penalty
        if total < min_confidence:
            # Falling back to nvr_dvr would say CCTV either way, so the only
            # honest fallback is a non-camera class or nothing at all.
            fallback = next(((c, r) for c, r in ranked if c not in CAMERA_CLASSES), None)
            if fallback is None:
                return None
            cls, reasons = fallback
            total = sum(w for w, _ in reasons)
            if total < min_confidence:
                return None
        else:
            penalty_note = f"less {penalty}: {penalties[0][1]}"

    listed = sorted(reasons, key=lambda r: r[0], reverse=True)
    parts = [why for _, why in listed]
    if penalty_note:
        parts.append(penalty_note)
    return {
        "device_class": cls,
        # Capped below 100: this is inference from network behaviour, never an
        # inventory tag. A 97% camera is still a claim someone can overrule.
        "device_confidence": min(97, total),
        "device_evidence": "; ".join(parts)[:EVIDENCE_MAX],
    }


def banner_ports(host: dict) -> set[int]:
    """Open ports on which reading a banner is worth the time.

    The camera pass re-visits these so Nmap's scripts (page title, Server header,
    RTSP methods) run on them. Restricted to web/RTSP ports on purpose: probing
    every open port again would spend the /24's time budget on ports that cannot
    say anything about cameras, and a slow host would hit --host-timeout and
    return nothing at all.
    """
    out: set[int] = set()
    for p in _open_ports(host):
        svc = (p.get("service") or "").lower()
        if (p["port"] in RTSP_PORTS or p["port"] in CAMERA_SUPPORT_PORTS
                or svc in ("http", "https", "http-proxy", "https-alt", "rtsp", "upnp")
                or p.get("devicetype")):
            out.add(p["port"])
    return out


def is_camera_candidate(host: dict) -> bool:
    """Is this host worth the extra camera-port and banner probe pass?

    A gate, not a classifier: without it a /24 of laptops and printers would be
    probed with surveillance ports and HTTP requests. One hint is enough.
    """
    if camera_vendor(host_vendor(host)):
        return True
    ports = _open_ports(host)
    if {p["port"] for p in ports} & (RTSP_PORTS | BRAND_PORTS):
        return True
    if any((p.get("service") or "").lower() == "rtsp" for p in ports):
        return True
    if any((p.get("devicetype") or "").lower() in ("webcam", "media device") for p in ports):
        return True
    return bool(_CAMERA_TEXT.search(_text_blob(host)) or _BRAND_TEXT.search(_text_blob(host))
                or _HOSTNAME_CAMERA.search(host.get("hostname") or ""))

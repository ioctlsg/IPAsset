"""Thin Nmap wrapper: run scans, return parsed hosts.

Three phases per /24:
  1. Host discovery (ping sweep, `-sn`). If raw sockets are unavailable
     (e.g. Docker Desktop for Windows), falls back to a TCP-connect
     discovery scan.
  2. Version detection (`-sV`) against the live hosts found in phase 1.
  3. Optional camera pass (`probe_camera_ports`) against camera candidates
     only: brand-private ports plus Nmap's banner scripts.
"""

import logging
import os
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET

log = logging.getLogger("ipasset.worker")


class NmapError(RuntimeError):
    pass


_RAW_SOCKET_HINTS = (
    "only root may perform",
    "raw sockets",
    "permission denied",
    "couldn't find device",
    "PcapErrno",
)


def _run(args: list[str], timeout: int) -> ET.Element:
    fd, xml_path = tempfile.mkstemp(suffix=".xml", prefix="ipasset-")
    os.close(fd)
    try:
        proc = subprocess.run(
            ["nmap", "-oX", xml_path, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        try:
            root = ET.parse(xml_path).getroot()
        except (ET.ParseError, FileNotFoundError):
            root = None
        stderr = (proc.stderr or "").lower()
        if root is None:
            raise NmapError(f"nmap {' '.join(args)} produced no output: {proc.stderr[:500]}")
        if any(h in stderr for h in _RAW_SOCKET_HINTS):
            raise NmapError(f"RAW_SOCKETS: {proc.stderr[:500]}")
        if proc.returncode != 0 and root.find("runstats") is None:
            raise NmapError(f"nmap failed ({proc.returncode}): {proc.stderr[:500]}")
        return root
    finally:
        try:
            os.remove(xml_path)
        except OSError:
            pass


def _hosts_from_root(root: ET.Element, os_min_accuracy: int = 0) -> list[dict]:
    """Flatten nmap XML into host dicts."""
    hosts: list[dict] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        ip = mac = mac_vendor = hostname = os_guess = None
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr")
            elif addr.get("addrtype") == "mac":
                mac = addr.get("addr")
                mac_vendor = addr.get("vendor")
        hn = host.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name")
        # Only keep OS guesses nmap is reasonably confident about
        best_acc = -1
        for osm in host.findall("os/osmatch"):
            try:
                acc = int(osm.get("accuracy", "0"))
            except ValueError:
                acc = 0
            if acc > best_acc:
                best_acc, os_guess = acc, osm.get("name")
        if best_acc >= 0 and os_guess is not None:
            if best_acc >= os_min_accuracy:
                os_guess = f"{os_guess} ({best_acc}%)" if best_acc < 100 else os_guess
            else:
                os_guess = None
        ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            svc = port.find("service")
            scripts = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}
            entry = {
                "port": int(port.get("portid")),
                "protocol": port.get("protocol", "tcp"),
                "state": state.get("state") if state is not None else None,
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                # devicetype is Nmap's own conclusion from a matched probe (d/webcam/,
                # d/printer/, ...): the single strongest piece of evidence we get.
                "devicetype": svc.get("devicetype") if svc is not None else None,
                "extrainfo": svc.get("extrainfo") if svc is not None else None,
            }
            if scripts:
                entry["scripts"] = scripts
            ports.append(entry)
        host_scripts = {s.get("id"): (s.get("output") or "").strip() for s in host.findall("hostscript/script")}
        if ip:
            hosts.append(
                {
                    "ip": ip,
                    "mac": mac,
                    "mac_vendor": mac_vendor,
                    "hostname": hostname,
                    "os_guess": os_guess,
                    "ports": ports,
                    "scripts": host_scripts,
                }
            )
    return hosts


def discover(subnet: str, timing: str, timeout: int) -> tuple[list[dict], bool]:
    """Phase 1: find live hosts in a /24.

    Returns (hosts, reliable). reliable=False means the ICMP/ARP ping sweep
    was unavailable and a coarse TCP-connect fallback was used, so absence of
    a host does not prove it is gone.
    """
    try:
        root = _run(["-sn", "-T" + timing, subnet], timeout)
        return _hosts_from_root(root), True
    except NmapError as e:
        if not str(e).startswith("RAW_SOCKETS"):
            raise
        # Docker Desktop / unprivileged fallback: TCP connect to common ports
        root = _run(
            ["-Pn", "-sT", "-T" + timing, "--top-ports", "10", subnet],
            timeout,
        )
        return [h for h in _hosts_from_root(root) if any(p["state"] == "open" for p in h["ports"])], False


_PORT_TOKEN = re.compile(r"^(?:[A-Za-z]{1,2}:)?\d{1,5}(?:-\d{1,5})?$")


def clean_port_spec(spec: str | None) -> str | None:
    """Validate an operator-supplied port list down to nmap-safe tokens.

    SCAN_PORTS / CAMERA_PORTS come from the environment; anything that is not a
    port or range (or a T:/U:/S:/P: prefix) is dropped so a bad value cannot turn
    into extra nmap arguments.
    """
    if not spec:
        return None
    kept = [tok.strip() for tok in spec.split(",") if _PORT_TOKEN.match(tok.strip())]
    return ",".join(kept) or None


def version_detect(
    ips: list[str],
    timing: str,
    ports_spec: str,
    batch_size: int,
    timeout: int,
    os_detect: bool = False,
    raw_ok: bool = True,
    os_min_accuracy: int = 0,
) -> list[dict]:
    """Phase 2: service/version detection against live hosts, in batches.

    os_detect=True adds `-O` (TCP/IP-stack fingerprinting) to the same pass.
    Nmap refuses `-O` on connect scans, so OS detection only engages when
    raw_ok=True — i.e. the ping sweep proved raw sockets work, and we let
    Nmap use its default SYN scan instead of forcing -sT.
    """
    results: list[dict] = []
    if ports_spec.startswith("top-") and ports_spec[4:].isdigit():
        port_args = ["--top-ports", ports_spec[4:]]
    else:
        cleaned = clean_port_spec(ports_spec)
        port_args = ["-p", cleaned] if cleaned else ["--top-ports", "100"]
        if cleaned is None:
            log.warning("Ignoring unusable SCAN_PORTS %r; falling back to top-100", ports_spec)
    scan_args = [] if raw_ok else ["-sT"]
    os_args = ["-O"] if os_detect and raw_ok else []
    for i in range(0, len(ips), batch_size):
        batch = ips[i : i + batch_size]
        root = _run(["-Pn", "-sV", "-T" + timing, *port_args, *scan_args, *os_args, *batch], timeout)
        results.extend(_hosts_from_root(root, os_min_accuracy))
    return results


_SCRIPT_TOKEN = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


def clean_script_spec(spec: str | None) -> str | None:
    """Keep only plain NSE script names.

    Nmap's --script also accepts file paths and URLs, which would let an
    environment variable point nmap at arbitrary Lua; names only, here.
    """
    if not spec:
        return None
    kept = [tok.strip() for tok in spec.split(",") if _SCRIPT_TOKEN.match(tok.strip())]
    return ",".join(kept) or None


def probe_camera_ports(
    ips: list[str],
    timing: str,
    ports_spec: str,
    scripts: str | None,
    batch_size: int,
    timeout: int,
    host_timeout: int = 45,
    raw_ok: bool = True,
) -> list[dict]:
    """Phase 3: brand-private camera ports and page titles, for candidates only.

    Hikvision and Dahua expose their own management ports (37777, 51208, 2020,
    ...) which are nowhere near Nmap's top-100, and Nmap's own scripts read the
    HTTP title / Server header / RTSP methods — that banner text is what tells a
    camera apart from any other device answering 554. The scripts are Nmap's, so
    the worker does not grow an HTTP or RTSP client of its own.

    This pass is deliberately forgivable. A camera whose web server hangs must
    not fail the /24: a batch that errors or runs past its timeout is skipped
    (and, if scripts were requested, retried without them), because "no banner"
    only means one less piece of evidence.
    """
    results: list[dict] = []
    cleaned = clean_port_spec(ports_spec)
    if not ips or not cleaned:
        return results
    base = ["-Pn", "-sV", "--version-light", "-T" + timing, "-p", cleaned]
    if host_timeout > 0:
        base += ["--host-timeout", f"{host_timeout}s"]
    if not raw_ok:
        base.append("-sT")
    script_names = clean_script_spec(scripts)
    if scripts and not script_names:
        log.warning("Ignoring unusable CAMERA_SCRIPTS %r; probing ports only", scripts)
    script_args = ["--script", script_names] if script_names else []

    for i in range(0, len(ips), batch_size):
        batch = ips[i : i + batch_size]
        try:
            root = _run([*base, *script_args, *batch], timeout)
        except NmapError as exc:
            if not script_args:
                log.warning("Camera port pass skipped for %d host(s): %s", len(batch), exc)
                continue
            log.warning("Camera pass with banner scripts failed (%s); retrying without scripts", exc)
            try:
                root = _run([*base, *batch], timeout)
            except NmapError as exc2:
                log.warning("Camera port pass skipped for %d host(s): %s", len(batch), exc2)
                continue
        results.extend(_hosts_from_root(root))
    return results

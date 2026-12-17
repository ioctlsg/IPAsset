"""Celery tasks: scan exactly one /24 per task, then chain the next one.

The queue is consumed with concurrency=1 and prefetch=1, and each task only
enqueues its successor after finishing, so the scanner never handles more
than one /24 at a time even for a /16 job (256 chained tasks).
"""

import logging

from .celery_app import app
from .config import settings
from .db import execute, get_conn, query
from .device_class import CAMERA_CLASSES, banner_ports, classify, is_camera_candidate
from .nmap_runner import discover, probe_camera_ports, version_detect
from .vendors import vendor_from_mac

log = logging.getLogger("ipasset.worker")

TASK_NAME = "app.tasks.scan_subnet"

# An asset's classification is only replaced by a better look at the same device.
# A sweep that reached no ports has no verdict, and must not erase the camera
# identified last week; a *changed* MAC means the device itself was swapped, so
# whatever it says wins. classify() always sets all three columns together.
_MAC_SWAPPED = "(EXCLUDED.mac IS NOT NULL AND ip_assets.mac IS DISTINCT FROM EXCLUDED.mac)"
_FRESH_VERDICT = (
    "(EXCLUDED.device_class IS NOT NULL AND (COALESCE(EXCLUDED.device_confidence, 0) >="
    f" COALESCE(ip_assets.device_confidence, 0) OR {_MAC_SWAPPED}))"
)
DEVICE_COLUMNS = ("device_class", "device_confidence", "device_evidence")


def _adopt(col: str) -> str:
    return (
        f"{col} = CASE"
        f" WHEN {_MAC_SWAPPED} THEN EXCLUDED.{col}"
        f" WHEN {_FRESH_VERDICT} THEN EXCLUDED.{col}"
        f" ELSE ip_assets.{col} END"
    )


def _merge_ports(host: dict, extra: dict) -> None:
    """Fold one scan pass into what is already known about a host.

    Later passes add evidence; they never blank a field they did not observe. A
    port seen open by any pass stays open, because "the second scan did not
    probe it" and "the port closed" look identical in nmap output and only one of
    them is worth losing an asset's service for.
    """
    by_key = {(p["port"], p["protocol"]): p for p in host["ports"]}
    for p in extra.get("ports", []):
        cur = by_key.get((p["port"], p["protocol"]))
        if cur is None:
            host["ports"].append(p)
            by_key[(p["port"], p["protocol"])] = p
            continue
        for key in ("state", "service", "product", "version", "devicetype", "extrainfo"):
            if p.get(key) and not cur.get(key):
                cur[key] = p[key]
        if (p.get("state") or "").lower() == "open":
            cur["state"] = "open"
        cur.setdefault("scripts", {}).update(p.get("scripts") or {})
    host["scripts"] = {**(host.get("scripts") or {}), **(extra.get("scripts") or {})}
    for key in ("mac", "mac_vendor", "hostname", "os_guess"):
        if extra.get(key) and not host.get(key):
            host[key] = extra[key]


def _upsert_assets(job_id: int, hosts: list[dict]) -> int:
    conn = get_conn()
    seen = 0
    try:
        with conn.cursor() as cur:
            for h in hosts:
                device = h.get("device") or {}
                cur.execute(
                    """
                    INSERT INTO ip_assets (ip, mac, vendor, hostname, os_guess, alive, last_seen,
                                           last_job_id, device_class, device_confidence, device_evidence)
                    VALUES (%s::inet, %s, %s, %s, %s, TRUE, now(), %s, %s, %s, %s)
                    ON CONFLICT (ip) DO UPDATE SET
                        last_seen = now(),
                        alive = TRUE,
                        mac = COALESCE(EXCLUDED.mac, ip_assets.mac),
                        -- The vendor comes from the MAC prefix, so it is a lookup
                        -- rather than a guess: a corrected MAC deserves a
                        -- corrected vendor instead of the first answer forever.
                        vendor = COALESCE(EXCLUDED.vendor, ip_assets.vendor),
                        hostname = COALESCE(EXCLUDED.hostname, ip_assets.hostname),
                        os_guess = COALESCE(EXCLUDED.os_guess, ip_assets.os_guess),
                        last_job_id = EXCLUDED.last_job_id,
                        """
                    + ", ".join(_adopt(col) for col in DEVICE_COLUMNS)
                    + """
                    RETURNING id
                    """,
                    (h["ip"], h.get("mac"), h.get("vendor"), h.get("hostname"),
                     h.get("os_guess"), job_id, device.get("device_class"),
                     device.get("device_confidence"), device.get("device_evidence")),
                )
                asset_id = cur.fetchone()[0]
                for p in h.get("ports", []):
                    if p["state"] != "open":
                        continue
                    cur.execute(
                        """
                        INSERT INTO asset_ports (asset_id, port, protocol, state, service, product, version)
                        VALUES (%s, %s, %s, 'open', %s, %s, %s)
                        ON CONFLICT (asset_id, port, protocol) DO UPDATE SET
                            state = 'open',
                            service = COALESCE(EXCLUDED.service, asset_ports.service),
                            product = COALESCE(EXCLUDED.product, asset_ports.product),
                            version = COALESCE(EXCLUDED.version, asset_ports.version),
                            updated_at = now()
                        """,
                        (asset_id, p["port"], p["protocol"], p.get("service"), p.get("product"), p.get("version")),
                    )
                seen += 1
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return seen


def _suppressed_ips() -> set[str]:
    """Addresses to keep out of the inventory, loaded once per /24 sweep."""
    try:
        return {r["ip"] for r in query("SELECT host(ip) AS ip FROM suppressed_ips")}
    except Exception:
        # An existing database only gains this table when the API next starts.
        # Scanning must not stop over it, so degrade to "nothing is suppressed".
        log.warning("Could not load suppressed_ips; ignoring the suppression list")
        return set()


def _note_suppressed(hidden: list[dict]) -> None:
    """Record that ignored addresses are still answering.

    Suppression is silently permanent, so an entry that keeps being detected is
    probably no longer a phantom but a real device that inherited the address.
    The Suppressed panel surfaces that instead of hiding it forever.
    """
    if not hidden:
        return
    try:
        for h in hidden:
            execute(
                "UPDATE suppressed_ips SET last_detected_at = now(),"
                " detected_count = detected_count + 1 WHERE ip = %s::inet",
                (h["ip"],),
            )
    except Exception:
        log.warning("Could not record %d suppressed detections; is suppressed_ips missing?", len(hidden))


def _mark_unseen_dead(subnet: str, seen_ips: list[str]) -> None:
    """After a reliable sweep, assets in this /24 we did not see are not alive."""
    execute(
        "UPDATE ip_assets SET alive = FALSE WHERE ip <<= %s::cidr AND NOT (ip = ANY(%s::inet[]))",
        (subnet, seen_ips),
    )


def _refresh_job_counters(job_id: int) -> None:
    execute(
        """
        UPDATE scan_jobs SET
            completed_subnets = (SELECT count(*) FROM subnet_tasks WHERE job_id = %s AND status = 'done'),
            failed_subnets = (SELECT count(*) FROM subnet_tasks WHERE job_id = %s AND status = 'failed')
        WHERE id = %s
        """,
        (job_id, job_id, job_id),
    )


def _continue_or_finalize(job_id: int) -> None:
    job = query("SELECT status FROM scan_jobs WHERE id = %s", (job_id,), one=True)
    if job is None or job["status"] == "cancelled":
        log.info("Job %s cancelled, stopping chain", job_id)
        return
    nxt = query(
        "SELECT id FROM subnet_tasks WHERE job_id = %s AND status = 'pending' ORDER BY id LIMIT 1",
        (job_id,),
        one=True,
    )
    if nxt:
        app.send_task(TASK_NAME, args=[nxt["id"]])
        return
    still_running = query(
        "SELECT count(*) AS n FROM subnet_tasks WHERE job_id = %s AND status = 'running'",
        (job_id,),
        one=True,
    )["n"]
    if still_running == 0:
        all_failed = query(
            "SELECT (completed_subnets = 0 AND failed_subnets > 0) AS allbad FROM scan_jobs WHERE id = %s",
            (job_id,),
            one=True,
        )["allbad"]
        status = "failed" if all_failed else "completed"
        execute("UPDATE scan_jobs SET status = %s, finished_at = now() WHERE id = %s", (status, job_id))
        log.info("Job %s finished with status %s", job_id, status)


@app.task(name=TASK_NAME, bind=True, max_retries=1)
def scan_subnet(self, subnet_task_id: int) -> None:
    task = query("SELECT * FROM subnet_tasks WHERE id = %s", (subnet_task_id,), one=True)
    if task is None:
        log.warning("Subnet task %s vanished", subnet_task_id)
        return
    job = query("SELECT id, status FROM scan_jobs WHERE id = %s", (task["job_id"],), one=True)
    if job is None or job["status"] != "running" or task["status"] == "skipped":
        log.info("Subnet task %s no longer runnable (job=%s)", subnet_task_id, job and job["status"])
        return

    subnet = str(task["subnet"])
    execute("UPDATE subnet_tasks SET status = 'running', started_at = now() WHERE id = %s", (subnet_task_id,))
    log.info("Scanning %s (job %s, task %s)", subnet, job["id"], subnet_task_id)

    try:
        hosts, reliable = discover(subnet, settings.SCAN_TIMING, settings.PING_TIMEOUT_SECONDS)
        by_ip = {h["ip"]: h for h in hosts}

        # Apply the ignore list before the version pass, so a known phantom costs
        # neither -sV/-O time nor an inventory row.
        suppressed = _suppressed_ips()
        hidden = [h for ip, h in by_ip.items() if ip in suppressed]
        for h in hidden:
            del by_ip[h["ip"]]

        live_ips = sorted(by_ip)
        if live_ips:
            for h in version_detect(
                live_ips,
                settings.SCAN_TIMING,
                settings.SCAN_PORTS,
                settings.VERSION_BATCH_SIZE,
                settings.VERSION_TIMEOUT_SECONDS,
                os_detect=settings.SCAN_OS,
                raw_ok=reliable,
                os_min_accuracy=settings.OS_MIN_ACCURACY,
            ):
                _merge_ports(by_ip.setdefault(h["ip"], {"ip": h["ip"], "ports": []}), h)

        # Camera pass: brand-private ports and page titles, camera candidates only,
        # so a /24 of laptops never sees an HTTP request from us.
        candidates = [ip for ip, h in by_ip.items() if is_camera_candidate(h)]
        if candidates and settings.CAMERA_PROBE:
            # The configured brand ports, plus each candidate's open web/RTSP
            # ports — that is where a page title or RTSP banner can be read.
            parts = [p.strip() for p in (settings.CAMERA_PORTS or "").split(",") if p.strip()]
            parts += [str(p) for p in sorted({p for ip in candidates for p in banner_ports(by_ip[ip])})]
            spec = ",".join(dict.fromkeys(parts))
            log.info("%s: probing %d camera candidate(s) on ports %s", subnet, len(candidates), spec)
            for h in probe_camera_ports(
                candidates,
                settings.SCAN_TIMING,
                spec,
                settings.CAMERA_SCRIPTS,
                settings.VERSION_BATCH_SIZE,
                settings.CAMERA_TIMEOUT_SECONDS,
                host_timeout=settings.CAMERA_HOST_TIMEOUT_SECONDS,
                raw_ok=reliable,
            ):
                _merge_ports(by_ip.setdefault(h["ip"], {"ip": h["ip"], "ports": []}), h)

        final_hosts = list(by_ip.values())
        for h in final_hosts:
            # Vendor is an OUI lookup on the MAC; nmap's own annotation is the
            # fallback so a prefix missing from our table is not lost.
            h["vendor"] = vendor_from_mac(h.get("mac")) or h.get("mac_vendor")
            h["device"] = classify(h, settings.DEVICE_MIN_CONFIDENCE)
        cameras = sum(
            1 for h in final_hosts if (h["device"] or {}).get("device_class") in CAMERA_CLASSES
        )

        _upsert_assets(job["id"], final_hosts)
        _note_suppressed(hidden)
        if reliable:
            # Hidden hosts still counted as seen: they answered, they are just
            # not shown, so a suppressed row should not flip to down.
            seen = [h["ip"] for h in final_hosts] + [h["ip"] for h in hidden]
            _mark_unseen_dead(subnet, seen)

        counters = {"live_hosts": len(final_hosts), "suppressed": len(hidden), "cameras": cameras}
        try:
            execute(
                "UPDATE subnet_tasks SET status = 'done', "
                + ", ".join(f"{col} = %s" for col in counters)
                + ", finished_at = now() WHERE id = %s",
                (*counters.values(), subnet_task_id),
            )
        except Exception:
            # The api adds these columns on startup; a worker upgraded ahead of it
            # must still record the sweep instead of failing the /24.
            log.warning("subnet_tasks counter columns unavailable; recording live_hosts only")
            execute(
                "UPDATE subnet_tasks SET status = 'done', live_hosts = %s, finished_at = now() WHERE id = %s",
                (len(final_hosts), subnet_task_id),
            )
        log.info(
            "Scanned %s: %d live hosts, %d classified as CCTV (%d hidden by suppression list)",
            subnet, len(final_hosts), cameras, len(hidden),
        )
    except Exception as exc:
        log.exception("Scan of %s failed", subnet)
        try:
            execute(
                "UPDATE subnet_tasks SET status = 'failed', error = %s, finished_at = now() WHERE id = %s",
                (str(exc)[:2000], subnet_task_id),
            )
        except Exception:
            log.exception("Could not mark task %s failed", subnet_task_id)

    _refresh_job_counters(job["id"])
    _continue_or_finalize(job["id"])

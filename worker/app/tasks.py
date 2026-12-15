"""Celery tasks: scan exactly one /24 per task, then chain the next one.

The queue is consumed with concurrency=1 and prefetch=1, and each task only
enqueues its successor after finishing, so the scanner never handles more
than one /24 at a time even for a /16 job (256 chained tasks).
"""

import logging

from .celery_app import app
from .config import settings
from .db import execute, get_conn, query
from .nmap_runner import discover, version_detect
from .vendors import vendor_from_mac

log = logging.getLogger("ipasset.worker")

TASK_NAME = "app.tasks.scan_subnet"


def _upsert_assets(job_id: int, hosts: list[dict]) -> int:
    conn = get_conn()
    seen = 0
    try:
        with conn.cursor() as cur:
            for h in hosts:
                cur.execute(
                    """
                    INSERT INTO ip_assets (ip, mac, vendor, hostname, os_guess, alive, last_seen, last_job_id)
                    VALUES (%s::inet, %s, %s, %s, %s, TRUE, now(), %s)
                    ON CONFLICT (ip) DO UPDATE SET
                        last_seen = now(),
                        alive = TRUE,
                        mac = COALESCE(EXCLUDED.mac, ip_assets.mac),
                        vendor = COALESCE(EXCLUDED.vendor, ip_assets.vendor),
                        hostname = COALESCE(EXCLUDED.hostname, ip_assets.hostname),
                        os_guess = COALESCE(EXCLUDED.os_guess, ip_assets.os_guess),
                        last_job_id = EXCLUDED.last_job_id
                    RETURNING id
                    """,
                    (h["ip"], h.get("mac"), vendor_from_mac(h.get("mac")), h.get("hostname"),
                     h.get("os_guess"), job_id),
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
                merged = by_ip.setdefault(h["ip"], {**h, "ports": []})
                merged["ports"] = h["ports"]  # version-detect results win
                for key in ("mac", "hostname", "os_guess"):
                    if h.get(key) and not merged.get(key):
                        merged[key] = h[key]

        final_hosts = list(by_ip.values())
        _upsert_assets(job["id"], final_hosts)
        if reliable:
            _mark_unseen_dead(subnet, [h["ip"] for h in final_hosts])

        execute(
            "UPDATE subnet_tasks SET status = 'done', live_hosts = %s, finished_at = now() WHERE id = %s",
            (len(final_hosts), subnet_task_id),
        )
        log.info("Scanned %s: %d live hosts", subnet, len(final_hosts))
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

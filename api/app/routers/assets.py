import csv
import datetime
import io
import ipaddress

import psycopg2.extras
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel

from ..db import execute, query, transaction
from ..deps import current_user

router = APIRouter(prefix="/assets", tags=["assets"])

# Bulk deletes stay bounded; pruning a large stale inventory is a separate,
# previewed operation so one mistyped request cannot empty the table.
MAX_BULK_DELETE = 500
MAX_REMOVAL_PREVIEW = 200

# The two classes the dashboard treats as CCTV, and the confidence at which a
# classification is reported as confirmed rather than "possible".
CAMERA_CLASSES = ("ip_camera", "nvr_dvr")
CAMERA_CONFIRMED = 60

# Class names are code constants, so this is written inline rather than bound:
# it has to be usable inside ORDER BY, where parameters cannot appear.
_CAMERAS_FILTER = "a.device_class = ANY(ARRAY[" + ", ".join(f"'{c}'" for c in CAMERA_CLASSES) + "]::text[])"

# Filter keywords the ?device= parameter understands besides a class name.
DEVICE_FILTERS = ("camera", "possible", "unknown")

# Classes the scanner can write — keep in step with CLASS_* in
# worker/app/device_class.py. They are accepted whether or not the database has
# seen one yet, so the dashboard's filter never 422s on an empty category.
DEVICE_CLASSES = (
    "ip_camera", "nvr_dvr", "printer", "voip_device", "network_gear", "media_server", "host",
)

# Whitelisted ORDER BY columns -> no injection surface
SORTABLE = {
    "ip": "a.ip",
    "last_seen": "a.last_seen",
    "first_seen": "a.first_seen",
    "hostname": "lower(a.hostname)",
    "vendor": "lower(a.vendor)",
    "os": "lower(a.os_guess)",
    "device": "a.device_confidence",
}

SELECT_ASSETS = """
SELECT a.id, host(a.ip) AS ip, a.mac, a.vendor, a.hostname, a.os_guess,
       a.alive, a.first_seen, a.last_seen,
       a.device_class, a.device_confidence, a.device_evidence,
       COALESCE(
           string_agg(
               CASE WHEN p.service IS NULL THEN p.port || '/' || p.protocol
                    ELSE p.port || '/' || p.protocol || ' ' || p.service END,
               ', ' ORDER BY p.port, p.protocol),
           '') AS services
FROM ip_assets a
LEFT JOIN asset_ports p ON p.asset_id = a.id
"""

# Same shape as SELECT_ASSETS plus last_job_id, so a removal can be read,
# snapshotted into deleted_assets and echoed back to the caller from one query.
SELECT_FOR_REMOVAL = """
SELECT a.id, host(a.ip) AS ip, a.mac, a.vendor, a.hostname, a.os_guess, a.alive,
       a.first_seen, a.last_seen, a.last_job_id,
       a.device_class, a.device_confidence, a.device_evidence,
       COALESCE(
           string_agg(
               CASE WHEN p.service IS NULL THEN p.port || '/' || p.protocol
                    ELSE p.port || '/' || p.protocol || ' ' || p.service END,
               ', ' ORDER BY p.port, p.protocol),
           '') AS services
FROM ip_assets a
LEFT JOIN asset_ports p ON p.asset_id = a.id
WHERE a.id = ANY(%s::bigint[])
GROUP BY a.id
ORDER BY a.ip::inet
"""


SELECT_DELETED = """
SELECT d.id, host(d.ip) AS ip, d.mac, d.vendor, d.hostname, d.os_guess, d.services,
       d.device_class, d.device_confidence, d.device_evidence,
       d.first_seen, d.last_seen, d.deleted_at, d.reason, u.username AS deleted_by
FROM deleted_assets d
LEFT JOIN users u ON u.id = d.deleted_by
"""


def _where_deleted(q: str | None) -> tuple[str, list]:
    if not q:
        return "", []
    return (
        "WHERE host(d.ip) ILIKE '%%' || %s || '%%' OR d.mac ILIKE '%%' || %s || '%%'"
        " OR d.hostname ILIKE '%%' || %s || '%%' OR d.vendor ILIKE '%%' || %s || '%%'"
        " OR COALESCE(d.device_class, '') ILIKE '%%' || %s || '%%'",
        [q, q, q, q, q],
    )


class BulkDeleteRequest(BaseModel):
    ids: list[int]


class PruneRequest(BaseModel):
    older_than_days: int = 30
    # Pruning only touches assets a reliable sweep already flagged down unless
    # the caller opts in explicitly; alive devices must be removed on purpose.
    include_alive: bool = False


class SuppressRequest(BaseModel):
    ip: str
    reason: str | None = None


class ReasonRequest(BaseModel):
    reason: str | None = None


def _snapshot_removals(cur, rows: list[dict], reason: str, user_id: int) -> None:
    for r in rows:
        cur.execute(
            """
            INSERT INTO deleted_assets
                (ip, mac, vendor, hostname, os_guess, services,
                 device_class, device_confidence, device_evidence,
                 first_seen, last_seen, last_job_id, deleted_by, reason)
            VALUES (%s::inet, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                r["ip"], r["mac"], r["vendor"], r["hostname"], r["os_guess"], r["services"],
                r.get("device_class"), r.get("device_confidence"), r.get("device_evidence"),
                r["first_seen"], r["last_seen"], r["last_job_id"], user_id, reason,
            ),
        )


def _suppress_cur(cur, ip: str, reason: str | None, user_id: int) -> None:
    """Add an address to the ignore list, restarting its detection counters: a
    fresh suppression should not inherit detections counted against the old one."""
    cur.execute(
        """
        INSERT INTO suppressed_ips (ip, reason, source, created_by, last_detected_at, detected_count)
        VALUES (%s::inet, %s, 'manual', %s, NULL, 0)
        ON CONFLICT (ip) DO UPDATE SET
            reason = EXCLUDED.reason,
            source = EXCLUDED.source,
            created_by = EXCLUDED.created_by,
            last_detected_at = NULL,
            detected_count = 0
        """,
        (ip, reason, user_id),
    )


def remove_assets(ids: list[int], reason: str, user_id: int) -> dict:
    """Snapshot then delete, atomically. Returns the rows that were removed.

    asset_ports rows follow via ON DELETE CASCADE, so no separate cleanup.
    """
    ids = sorted(set(int(i) for i in ids))
    if not ids:
        return {"deleted": 0, "items": []}
    with transaction() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(SELECT_FOR_REMOVAL, (ids,))
            rows = [dict(r) for r in cur.fetchall()]
            if not rows:
                return {"deleted": 0, "items": []}
            _snapshot_removals(cur, rows, reason, user_id)
            cur.execute(
                "DELETE FROM ip_assets WHERE id = ANY(%s::bigint[]) RETURNING id",
                ([r["id"] for r in rows],),
            )
            deleted = len(cur.fetchall())
    return {"deleted": deleted, "items": rows}


def _check_ipv4(value: str) -> str:
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        raise HTTPException(status_code=422, detail=f"'{value}' is not a valid IP address")
    if addr.version != 4:
        raise HTTPException(status_code=422, detail="Only IPv4 addresses are supported")
    return str(addr)


def _scan_in_flight() -> int:
    return query(
        "SELECT count(*) AS n FROM scan_jobs WHERE status IN ('running', 'pending')", one=True
    )["n"]


def _prune_where(req: PruneRequest) -> tuple[str, list]:
    clauses = ["last_seen < now() - make_interval(days => %s)"]
    params: list = [req.older_than_days]
    if not req.include_alive:
        clauses.append("NOT alive")
    return "WHERE " + " AND ".join(clauses), params


def _check_device(value: str | None) -> str | None:
    """Accept a device keyword or a class the scanner has actually recorded.

    Validating against the stored classes instead of a hard-coded list means the
    worker can gain device classes without the API needing to know about them.
    """
    if not value:
        return None
    val = value.strip().lower()
    if val in DEVICE_FILTERS or val in DEVICE_CLASSES:
        return val
    # Classes a newer worker can write that this api does not know about yet are
    # still filterable, because they are in the data.
    known = {
        r["device_class"]
        for r in query("SELECT DISTINCT device_class FROM ip_assets WHERE device_class IS NOT NULL")
    }
    if val in known:
        return val
    raise HTTPException(
        status_code=422,
        detail=f"Unknown device '{value}'. Known: {', '.join(DEVICE_FILTERS + DEVICE_CLASSES + tuple(sorted(known)))}",
    )


def _where(q: str | None, alive: bool | None, device: str | None = None):
    clauses, params = [], []
    if q:
        clauses.append(
            "(a.ip::text ILIKE '%%' || %s || '%%' OR a.hostname ILIKE '%%' || %s || '%%'"
            " OR a.mac ILIKE '%%' || %s || '%%' OR a.vendor ILIKE '%%' || %s || '%%')"
        )
        params.extend([q, q, q, q])
    if alive is not None:
        clauses.append("a.alive = %s")
        params.append(alive)
    if device == "camera":
        clauses.append(f"({_CAMERAS_FILTER} AND a.device_confidence >= %s)")
        params.append(CAMERA_CONFIRMED)
    elif device == "possible":
        # The ones worth walking over to look at: the scanner thinks camera, but
        # only one signal said so.
        clauses.append(f"({_CAMERAS_FILTER} AND a.device_confidence < %s)")
        params.append(CAMERA_CONFIRMED)
    elif device == "unknown":
        clauses.append("a.device_class IS NULL")
    elif device:
        clauses.append("a.device_class = %s")
        params.append(device)
    return ("WHERE " + " AND ".join(clauses)) if clauses else "", params


def _order(sort: str | None, dirn: str | None, default: str = "last_seen") -> str:
    col = SORTABLE.get(sort or default, SORTABLE[default])
    return f"{col} {'ASC' if (dirn or 'desc').lower() == 'asc' else 'DESC'} NULLS LAST"


def _check_subnet(subnet: str | None) -> str | None:
    if not subnet:
        return None
    try:
        net = ipaddress.ip_network(subnet.strip(), strict=False)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"'{subnet}' is not a valid CIDR")
    if net.version != 4:
        raise HTTPException(status_code=422, detail="Only IPv4 subnets are supported")
    return str(net)


@router.get("/subnets")
def list_subnets(
    user: dict = Depends(current_user),
    q: str | None = Query(default=None),
    alive: bool | None = None,
    device: str | None = Query(default=None, description="camera | possible | unknown | <class>"),
    sort: str = Query(default="ip"),
    dir: str = Query(default="asc"),
    limit: int = Query(default=50, le=500),
    offset: int = Query(default=0, ge=0),
):
    """Landing view: one row per /24 with asset counts."""
    where, params = _where(q, alive, _check_device(device))
    octets = " || '.' || ".join(f"split_part(host(a.ip), '.', {i})" for i in (1, 2, 3))
    subnet_expr = f"concat({octets}, '.0/24')"
    # distinct /24 count for pagination
    total_n = query(
        f"SELECT count(*) AS n FROM (SELECT 1 FROM ip_assets a {where} GROUP BY {subnet_expr}) s",
        params,
        one=True,
    )["n"]
    dirsql = "ASC" if (dir or "asc").lower() == "asc" else "DESC"
    sortsql = {"subnet": "min(a.ip)", "total": "count(*)", "alive": 'count(*) FILTER (WHERE a.alive)',
               "cameras": f"count(*) FILTER (WHERE {_CAMERAS_FILTER})", "last_seen": "max(a.last_seen)"}
    order = f"{sortsql.get(sort, 'min(a.ip)')} {dirsql}"
    rows = query(
        f"""
        SELECT {subnet_expr} AS subnet,
               count(*) AS total,
               count(*) FILTER (WHERE a.alive) AS alive,
               count(*) FILTER (WHERE {_CAMERAS_FILTER}) AS cameras,
               min(a.first_seen) AS first_seen,
               max(a.last_seen) AS last_seen
        FROM ip_assets a
        {where}
        GROUP BY {subnet_expr}
        ORDER BY {order}
        LIMIT %s OFFSET %s
        """,
        params + [limit, offset],
    )
    return {"total": total_n, "items": rows}


@router.get("")
def list_assets(
    user: dict = Depends(current_user),
    q: str | None = Query(default=None, description="Search IP / hostname / MAC / vendor"),
    alive: bool | None = None,
    subnet: str | None = Query(default=None, description="Restrict to a CIDR, e.g. 10.0.5.0/24"),
    device: str | None = Query(default=None, description="camera | possible | unknown | <class>"),
    sort: str = Query(default="last_seen"),
    dir: str = Query(default="desc"),
    limit: int = Query(default=50, le=500),
    offset: int = Query(default=0, ge=0),
):
    where, params = _where(q, alive, _check_device(device))
    net = _check_subnet(subnet)
    if net:
        where = (where + " AND " if where else "WHERE ") + "a.ip <<= %s::cidr"
        params.append(net)
    total = query(f"SELECT count(*) AS n FROM ip_assets a {where}", params, one=True)["n"]
    rows = query(
        f"{SELECT_ASSETS} {where} GROUP BY a.id ORDER BY {_order(sort, dir)}, a.id LIMIT %s OFFSET %s",
        params + [limit, offset],
    )
    return {"total": total, "items": rows}


@router.get("/export")
def export_assets(
    user: dict = Depends(current_user),
    q: str | None = None,
    alive: bool | None = None,
    subnet: str | None = None,
    device: str | None = None,
):
    """Download the inventory as CSV. Honours the same filters as the list view."""
    where, params = _where(q, alive, _check_device(device))
    net = _check_subnet(subnet)
    if net:
        where = (where + " AND " if where else "WHERE ") + "a.ip <<= %s::cidr"
        params.append(net)
    rows = query(f"{SELECT_ASSETS} {where} GROUP BY a.id ORDER BY a.ip::inet", params)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["ip", "mac", "vendor", "hostname", "device", "device_confidence", "device_evidence",
         "os", "alive", "services", "first_seen", "last_seen"]
    )
    for a in rows:
        writer.writerow(
            [
                a["ip"],
                a["mac"] or "",
                a["vendor"] or "",
                a["hostname"] or "",
                a["device_class"] or "",
                a["device_confidence"] if a["device_confidence"] is not None else "",
                a["device_evidence"] or "",
                a["os_guess"] or "",
                "yes" if a["alive"] else "no",
                a["services"] or "",
                a["first_seen"].isoformat() if a["first_seen"] else "",
                a["last_seen"].isoformat() if a["last_seen"] else "",
            ]
        )
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M")
    # utf-8-sig BOM so Excel opens the file with correct encoding
    return Response(
        content=buf.getvalue().encode("utf-8-sig"),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="ipasset-assets-{stamp}.csv"'},
    )


@router.post("/bulk-delete")
def bulk_delete(body: BulkDeleteRequest, user: dict = Depends(current_user)):
    """Remove selected assets. Returns exactly what was removed."""
    if not body.ids:
        raise HTTPException(status_code=422, detail="No assets selected")
    if len(body.ids) > MAX_BULK_DELETE:
        raise HTTPException(
            status_code=422,
            detail=f"Select at most {MAX_BULK_DELETE} assets, or prune by age instead",
        )
    return remove_assets(body.ids, "bulk", user["id"])


@router.post("/prune-preview")
def prune_preview(body: PruneRequest, user: dict = Depends(current_user)):
    """Show what a prune would remove before anything is deleted."""
    if body.older_than_days < 1 or body.older_than_days > 3650:
        raise HTTPException(status_code=422, detail="older_than_days must be between 1 and 3650")
    where, params = _prune_where(body)
    count = query(f"SELECT count(*) AS n FROM ip_assets a {where}", params, one=True)["n"]
    # Saying how many of them are cameras belongs in the preview: pruning a
    # decommissioned floor should not quietly drop the CCTV census with it.
    cameras = query(f"SELECT count(*) AS n FROM ip_assets a {where} AND ({_CAMERAS_FILTER})", params, one=True)["n"]
    items = query(
        f"""SELECT a.id, host(a.ip) AS ip, a.mac, a.hostname, a.os_guess, a.alive,
                   a.device_class, a.device_confidence, a.last_seen
            FROM ip_assets a {where} ORDER BY a.ip::inet LIMIT %s""",
        params + [MAX_REMOVAL_PREVIEW],
    )
    return {
        "count": count,
        "cameras": cameras,
        "older_than_days": body.older_than_days,
        "include_alive": body.include_alive,
        "items": items,
    }


@router.post("/prune")
def prune(body: PruneRequest, user: dict = Depends(current_user)):
    """Bulk-remove stale assets, typically devices that have been taken away."""
    if body.older_than_days < 1 or body.older_than_days > 3650:
        raise HTTPException(status_code=422, detail="older_than_days must be between 1 and 3650")
    if _scan_in_flight():
        raise HTTPException(
            status_code=409,
            detail="A scan is running; pruning mid-scan races with the worker re-inserting rows",
        )
    where, params = _prune_where(body)
    ids = [r["id"] for r in query(f"SELECT a.id FROM ip_assets a {where}", params)]
    cameras = query(f"SELECT count(*) AS n FROM ip_assets a {where} AND ({_CAMERAS_FILTER})", params, one=True)["n"]
    result = remove_assets(ids, "prune", user["id"])
    # The count is always exact; the list stays bounded so a large prune does not
    # drag tens of thousands of rows through the response.
    return {
        "deleted": result["deleted"],
        "cameras": cameras,
        "items": result["items"][:MAX_REMOVAL_PREVIEW],
        "items_truncated": result["deleted"] > MAX_REMOVAL_PREVIEW,
        "older_than_days": body.older_than_days,
        "include_alive": body.include_alive,
    }


@router.get("/suppressions")
def list_suppressions(user: dict = Depends(current_user)):
    """The ignore list, with detections the scanner hid because of it."""
    return {
        "items": query(
            """
            SELECT host(s.ip) AS ip, s.reason, s.source, s.created_at,
                   s.last_detected_at, s.detected_count, u.username AS created_by
            FROM suppressed_ips s
            LEFT JOIN users u ON u.id = s.created_by
            ORDER BY s.created_at DESC
            """
        )
    }


@router.post("/suppress-ip")
def suppress_ip(body: SuppressRequest, user: dict = Depends(current_user)):
    """Ignore an address that has no asset row yet (e.g. a phantom host)."""
    ip = _check_ipv4(body.ip)
    with transaction() as conn:
        with conn.cursor() as cur:
            _suppress_cur(cur, ip, body.reason, user["id"])
    return {"suppressed": ip}


@router.delete("/suppressions/{ip}")
def remove_suppression(ip: str, user: dict = Depends(current_user)):
    """Stop ignoring an address. The device reappears on the next scan of its /24."""
    addr = _check_ipv4(ip)
    gone = execute(
        "DELETE FROM suppressed_ips WHERE ip = %s::inet RETURNING host(ip)",
        (addr,),
        returning="host",
    )
    if gone is None:
        raise HTTPException(status_code=404, detail=f"'{addr}' is not suppressed")
    return {"unsuppressed": gone}


@router.get("/deleted")
def list_deleted(
    user: dict = Depends(current_user),
    q: str | None = None,
    limit: int = Query(default=50, le=500),
    offset: int = Query(default=0, ge=0),
):
    """Removal history: what came out of the inventory, when, and why."""
    where, params = _where_deleted(q)
    total = query(f"SELECT count(*) AS n FROM deleted_assets d {where}", params, one=True)["n"]
    rows = query(f"{SELECT_DELETED} {where} ORDER BY d.deleted_at DESC LIMIT %s OFFSET %s",
                 params + [limit, offset])
    return {"total": total, "items": rows}


@router.get("/deleted/export")
def export_deleted(user: dict = Depends(current_user), q: str | None = None):
    where, params = _where_deleted(q)
    rows = query(f"{SELECT_DELETED} {where} ORDER BY d.deleted_at DESC", params)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["ip", "mac", "vendor", "hostname", "device", "device_confidence", "os", "services",
         "first_seen", "last_seen", "removed_at", "removed_by", "reason"]
    )
    for d in rows:
        writer.writerow(
            [
                d["ip"], d["mac"] or "", d["vendor"] or "", d["hostname"] or "",
                d["device_class"] or "",
                d["device_confidence"] if d["device_confidence"] is not None else "",
                d["os_guess"] or "", d["services"] or "",
                d["first_seen"].isoformat() if d["first_seen"] else "",
                d["last_seen"].isoformat() if d["last_seen"] else "",
                d["deleted_at"].isoformat() if d["deleted_at"] else "",
                d["deleted_by"] or "", d["reason"],
            ]
        )
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M")
    return Response(
        content=buf.getvalue().encode("utf-8-sig"),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="ipasset-removed-{stamp}.csv"'},
    )


@router.get("/{asset_id}")
def get_asset(asset_id: int, user: dict = Depends(current_user)):
    asset = query(
        "SELECT id, host(ip) AS ip, mac, vendor, hostname, os_guess, alive, first_seen, last_seen,"
        " last_job_id, device_class, device_confidence, device_evidence"
        " FROM ip_assets WHERE id = %s",
        (asset_id,),
        one=True,
    )
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    asset["ports"] = query(
        "SELECT port, protocol, state, service, product, version, updated_at"
        " FROM asset_ports WHERE asset_id = %s ORDER BY port, protocol",
        (asset_id,),
    )
    return asset


@router.delete("/{asset_id}")
def delete_asset(asset_id: int, user: dict = Depends(current_user)):
    """Remove one asset from the inventory.

    A device that is still answering will come back on the next sweep of its
    /24 — that is the scan doing its job. Use /suppress to keep an address out.
    """
    result = remove_assets([asset_id], "manual", user["id"])
    if not result["deleted"]:
        raise HTTPException(status_code=404, detail="Asset not found")
    return result


@router.post("/{asset_id}/suppress")
def suppress_asset(asset_id: int, body: ReasonRequest, user: dict = Depends(current_user)):
    """Remove an asset and ignore its address, so it stays removed."""
    with transaction() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(SELECT_FOR_REMOVAL, ([asset_id],))
            rows = [dict(r) for r in cur.fetchall()]
            if not rows:
                raise HTTPException(status_code=404, detail="Asset not found")
            _snapshot_removals(cur, rows, "suppress", user["id"])
            cur.execute("DELETE FROM ip_assets WHERE id = %s", (asset_id,))
            _suppress_cur(cur, rows[0]["ip"], body.reason, user["id"])
    return {"deleted": 1, "suppressed": rows[0]["ip"], "items": rows}

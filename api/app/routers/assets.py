import csv
import datetime
import io

from fastapi import APIRouter, Depends, HTTPException, Query, Response

from ..db import query
from ..deps import current_user

router = APIRouter(prefix="/assets", tags=["assets"])

SELECT_ASSETS = """
SELECT a.id, host(a.ip) AS ip, a.mac, a.vendor, a.hostname, a.os_guess,
       a.alive, a.first_seen, a.last_seen,
       COALESCE(
           string_agg(
               CASE WHEN p.service IS NULL THEN p.port || '/' || p.protocol
                    ELSE p.port || '/' || p.protocol || ' ' || p.service END,
               ', ' ORDER BY p.port, p.protocol),
           '') AS services
FROM ip_assets a
LEFT JOIN asset_ports p ON p.asset_id = a.id
"""


def _where(q: str | None, alive: bool | None):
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
    return ("WHERE " + " AND ".join(clauses)) if clauses else "", params


@router.get("")
def list_assets(
    user: dict = Depends(current_user),
    q: str | None = Query(default=None, description="Search IP / hostname / MAC / vendor"),
    alive: bool | None = None,
    limit: int = Query(default=50, le=500),
    offset: int = Query(default=0, ge=0),
):
    where, params = _where(q, alive)
    total = query(f"SELECT count(*) AS n FROM ip_assets a {where}", params, one=True)["n"]
    rows = query(
        f"{SELECT_ASSETS} {where} GROUP BY a.id ORDER BY a.last_seen DESC LIMIT %s OFFSET %s",
        params + [limit, offset],
    )
    return {"total": total, "items": rows}


@router.get("/export")
def export_assets(
    user: dict = Depends(current_user),
    q: str | None = None,
    alive: bool | None = None,
):
    """Download the inventory as CSV. Honours the same filters as the list view."""
    where, params = _where(q, alive)
    rows = query(f"{SELECT_ASSETS} {where} GROUP BY a.id ORDER BY a.ip::inet", params)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ip", "mac", "vendor", "hostname", "os", "alive", "services", "first_seen", "last_seen"])
    for a in rows:
        writer.writerow(
            [
                a["ip"],
                a["mac"] or "",
                a["vendor"] or "",
                a["hostname"] or "",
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


@router.get("/{asset_id}")
def get_asset(asset_id: int, user: dict = Depends(current_user)):
    asset = query(
        "SELECT id, host(ip) AS ip, mac, vendor, hostname, os_guess, alive, first_seen, last_seen, last_job_id"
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

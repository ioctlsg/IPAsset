from fastapi import APIRouter, Depends, HTTPException, Query

from ..db import query
from ..deps import current_user

router = APIRouter(prefix="/assets", tags=["assets"])

SELECT_ASSETS = """
SELECT a.id, a.ip::text AS ip, a.mac, a.vendor, a.hostname, a.os_guess,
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


@router.get("/{asset_id}")
def get_asset(asset_id: int, user: dict = Depends(current_user)):
    asset = query(
        "SELECT id, ip::text AS ip, mac, vendor, hostname, os_guess, alive, first_seen, last_seen, last_job_id"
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

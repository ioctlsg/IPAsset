from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI

from . import db
from .config import settings
from .deps import current_user
from .routers import assets, auth, scans
from .security import hash_password


def seed_admin() -> None:
    exists = db.query("SELECT id FROM users WHERE username = %s", (settings.ADMIN_USERNAME,), one=True)
    if not exists:
        db.execute(
            "INSERT INTO users (username, password_hash) VALUES (%s, %s) ON CONFLICT (username) DO NOTHING",
            (settings.ADMIN_USERNAME, hash_password(settings.ADMIN_PASSWORD)),
        )
        print(f"Seeded admin user '{settings.ADMIN_USERNAME}' from environment")


# db/init/ only runs against a fresh data volume, so a database created before
# this feature would never gain the removal tables. Re-applied on every boot;
# keep in step with db/init/02-delete.sql — both statements are idempotent.
REMOVAL_DDL = """
CREATE TABLE IF NOT EXISTS suppressed_ips (
    ip               INET PRIMARY KEY,
    reason           TEXT,
    source           TEXT NOT NULL DEFAULT 'manual'
                     CHECK (source IN ('manual', 'phantom', 'retired')),
    created_by       BIGINT REFERENCES users(id),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_detected_at TIMESTAMPTZ,
    detected_count   INT NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS deleted_assets (
    id          BIGSERIAL PRIMARY KEY,
    ip          INET NOT NULL,
    mac         TEXT,
    vendor      TEXT,
    hostname    TEXT,
    os_guess    TEXT,
    services    TEXT,
    first_seen  TIMESTAMPTZ,
    last_seen   TIMESTAMPTZ,
    last_job_id BIGINT,
    deleted_by  BIGINT REFERENCES users(id),
    deleted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    reason      TEXT NOT NULL DEFAULT 'manual'
                CHECK (reason IN ('manual', 'bulk', 'prune', 'suppress'))
);
CREATE INDEX IF NOT EXISTS deleted_assets_ip_idx ON deleted_assets (ip);
CREATE INDEX IF NOT EXISTS deleted_assets_deleted_at_idx ON deleted_assets (deleted_at DESC);
ALTER TABLE subnet_tasks ADD COLUMN IF NOT EXISTS suppressed INT NOT NULL DEFAULT 0;
"""

# Same story as REMOVAL_DDL: db/init/ is skipped on an existing volume, so the
# classification columns are re-applied on boot. Keep in step with
# db/init/03-device.sql.
DEVICE_DDL = """
ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS device_class      TEXT;
ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS device_confidence SMALLINT;
ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS device_evidence   TEXT;
CREATE INDEX IF NOT EXISTS ip_assets_device_class_idx ON ip_assets (device_class);
ALTER TABLE subnet_tasks ADD COLUMN IF NOT EXISTS cameras INT NOT NULL DEFAULT 0;
ALTER TABLE deleted_assets ADD COLUMN IF NOT EXISTS device_class      TEXT;
ALTER TABLE deleted_assets ADD COLUMN IF NOT EXISTS device_confidence SMALLINT;
ALTER TABLE deleted_assets ADD COLUMN IF NOT EXISTS device_evidence   TEXT;
"""


def ensure_removal_schema() -> None:
    db.execute(REMOVAL_DDL)


def ensure_device_schema() -> None:
    db.execute(DEVICE_DDL)


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_pool()
    ensure_removal_schema()
    ensure_device_schema()
    seed_admin()
    yield


app = FastAPI(title="IPAsset API", version="1.0.0", lifespan=lifespan)

app.include_router(auth.router, prefix="/api")
app.include_router(scans.router, prefix="/api", dependencies=[Depends(current_user)])
app.include_router(assets.router, prefix="/api", dependencies=[Depends(current_user)])


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/stats", dependencies=[Depends(current_user)])
def stats():
    cams = db.query(
        "SELECT"
        " count(*) FILTER (WHERE device_class = ANY(%s) AND device_confidence >= %s) AS cameras,"
        " count(*) FILTER (WHERE device_class = ANY(%s) AND device_confidence < %s) AS possible"
        " FROM ip_assets",
        (list(assets.CAMERA_CLASSES), assets.CAMERA_CONFIRMED,
         list(assets.CAMERA_CLASSES), assets.CAMERA_CONFIRMED),
        one=True,
    )
    return {
        "total_assets": db.query("SELECT count(*) AS n FROM ip_assets", one=True)["n"],
        "alive_assets": db.query("SELECT count(*) AS n FROM ip_assets WHERE alive", one=True)["n"],
        # Separated because "6 cameras, 3 unconfirmed" is actionable and "9" is not.
        "camera_assets": cams["cameras"],
        "possible_cameras": cams["possible"],
        "jobs_running": db.query("SELECT count(*) AS n FROM scan_jobs WHERE status = 'running'", one=True)["n"],
        "jobs_completed": db.query("SELECT count(*) AS n FROM scan_jobs WHERE status = 'completed'", one=True)["n"],
        "last_scan_at": db.query("SELECT max(finished_at) AS t FROM scan_jobs", one=True)["t"],
        "suppressed_assets": db.query("SELECT count(*) AS n FROM suppressed_ips", one=True)["n"],
        "removed_assets": db.query("SELECT count(*) AS n FROM deleted_assets", one=True)["n"],
    }

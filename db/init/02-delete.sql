-- Removal controls for the asset inventory.
--
--   suppressed_ips   addresses the scanner must keep out of the inventory
--                    (phantom hosts, retired reservations). Without this a
--                    deleted row simply reappears on the next sweep of its /24.
--   deleted_assets   one row per removal, so "was this ever here?" stays
--                    answerable after the live row is gone.
--
-- Idempotent: the API re-applies the same DDL on startup (see api/app/main.py),
-- because db/init/ only runs against a fresh data volume. To apply by hand:
--   docker compose exec -T db psql -U ipasset -d ipasset < db/init/02-delete.sql

CREATE TABLE IF NOT EXISTS suppressed_ips (
    ip               INET PRIMARY KEY,
    reason           TEXT,
    source           TEXT NOT NULL DEFAULT 'manual'
                     CHECK (source IN ('manual', 'phantom', 'retired')),
    created_by       BIGINT REFERENCES users(id),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Bumped by the worker whenever a suppressed address answers a sweep: a
    -- suppressed IP that keeps being detected is probably no longer a phantom.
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

-- Per-/24 count of hosts that answered but were hidden by the ignore list.
ALTER TABLE subnet_tasks ADD COLUMN IF NOT EXISTS suppressed INT NOT NULL DEFAULT 0;

-- Device classification: not just "something is at this address" but "a CCTV
-- camera is at this address". Applied on every API startup too (see
-- ensure_device_schema in api/app/main.py), because db/init/ only runs against
-- a fresh data volume. Keep the two in step; both are idempotent.
--
-- No CHECK constraint on device_class on purpose: adding a class should be a
-- code change, not a migration. The values the worker writes today are
--   ip_camera | nvr_dvr | printer | voip_device | network_gear | media_server | host
-- and the API's ?device= filter validates against the classes actually stored.

ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS device_class      TEXT;
ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS device_confidence SMALLINT;
ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS device_evidence   TEXT;

-- Cameras are the column operators filter on, and most rows have no class at all.
CREATE INDEX IF NOT EXISTS ip_assets_device_class_idx ON ip_assets (device_class);

-- Per-/24 camera census, shown next to the live-host count.
ALTER TABLE subnet_tasks ADD COLUMN IF NOT EXISTS cameras INT NOT NULL DEFAULT 0;

-- Removal history keeps the verdict too: "was there a camera at 10.0.5.42?" has
-- to stay answerable after the row, its ports and its evidence are gone.
ALTER TABLE deleted_assets ADD COLUMN IF NOT EXISTS device_class      TEXT;
ALTER TABLE deleted_assets ADD COLUMN IF NOT EXISTS device_confidence SMALLINT;
ALTER TABLE deleted_assets ADD COLUMN IF NOT EXISTS device_evidence   TEXT;

-- IPAsset schema (applied automatically on first PostgreSQL boot)

CREATE TABLE IF NOT EXISTS users (
    id            BIGSERIAL PRIMARY KEY,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One scan request, e.g. "10.0.0.0/16", expanded into per-/24 tasks.
CREATE TABLE IF NOT EXISTS scan_jobs (
    id                BIGSERIAL PRIMARY KEY,
    target_cidr       CIDR NOT NULL,
    status            TEXT NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending','running','completed','failed','cancelled')),
    total_subnets     INT NOT NULL DEFAULT 0,
    completed_subnets INT NOT NULL DEFAULT 0,
    failed_subnets    INT NOT NULL DEFAULT 0,
    created_by        BIGINT REFERENCES users(id),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at        TIMESTAMPTZ,
    finished_at       TIMESTAMPTZ
);

-- One unit of work: the scanner always handles exactly one /24 per task.
CREATE TABLE IF NOT EXISTS subnet_tasks (
    id         BIGSERIAL PRIMARY KEY,
    job_id     BIGINT NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    subnet     CIDR NOT NULL,
    status     TEXT NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending','running','done','failed','skipped')),
    live_hosts INT,
    error      TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    UNIQUE (job_id, subnet)
);
CREATE INDEX IF NOT EXISTS subnet_tasks_job_status_idx ON subnet_tasks (job_id, status);

-- The inventory: what is on the network.
CREATE TABLE IF NOT EXISTS ip_assets (
    id          BIGSERIAL PRIMARY KEY,
    ip          INET NOT NULL UNIQUE,
    mac         TEXT,
    vendor      TEXT,
    hostname    TEXT,
    os_guess    TEXT,
    alive       BOOLEAN NOT NULL DEFAULT TRUE,
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_job_id BIGINT
);
CREATE INDEX IF NOT EXISTS ip_assets_last_seen_idx ON ip_assets (last_seen DESC);

-- Open ports / services per asset.
CREATE TABLE IF NOT EXISTS asset_ports (
    id         BIGSERIAL PRIMARY KEY,
    asset_id   BIGINT NOT NULL REFERENCES ip_assets(id) ON DELETE CASCADE,
    port       INT NOT NULL,
    protocol   TEXT NOT NULL DEFAULT 'tcp',
    state      TEXT,
    service    TEXT,
    product    TEXT,
    version    TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (asset_id, port, protocol)
);
CREATE INDEX IF NOT EXISTS asset_ports_asset_idx ON asset_ports (asset_id);

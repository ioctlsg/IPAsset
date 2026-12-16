# IPAsset

Network asset discovery: an **Nmap-based scanner** that sweeps your subnets and builds a
searchable inventory of **everything on the network**, packaged as a **3-tier containerized
application**.

## What it does

- You submit a target CIDR — **up to a /16**.
- The target is expanded into **/24 units** and the scanner processes **exactly one /24 at a time**
  (a /16 = 256 sequential rounds — resumable, cancellable, and polite to the network).
- Each round: **ping sweep** to find live hosts, then **version + OS detection** (`-sV -O`) against
  those hosts. Results are upserted into the IP asset inventory.
- The web dashboard shows the inventory (IP, MAC, vendor, hostname, services, OS, first/last
  seen, alive state), live scan progress per /24, and **CSV export** of the filtered inventory.
- Entries can be **deleted**, **ignored** (so a phantom host stays out of the inventory
  permanently) or **pruned** in bulk, and every removal is kept as exportable history.

## Architecture

```
┌──────────────────────── Tier 1: Presentation ────────────────────────┐
│  web (nginx)  — dashboard on http://localhost:8080, proxies /api     │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ REST (JWT)
┌──────────────────────── Tier 2: Application ─────────────────────────┐
│  api (FastAPI)          worker (Celery + Nmap, concurrency 1)        │
│  · auth / scans /        · scan_subnet(task) — one /24 per task      │
│    assets / stats   ──►  · phase 1: nmap -sn (ping sweep)            │
│  enqueues first /24      · phase 2: nmap -sV -O on live hosts        │
│                          · chains next /24 after each finish         │
└──────────────┬──────────────────┬────────────────────────────────────┘
               │                  │ redis (job queue)
┌──────────────▼──────────────────▼── Tier 3: Data ────────────────────┐
│  db (PostgreSQL)  — ip_assets · asset_ports · scan_jobs ·            │
│                     subnet_tasks · users                             │
└──────────────────────────────────────────────────────────────────────┘
```

**Why one /24 at a time?** Nmap against a /16 (65k addresses) is one long, fragile run. Chaining
256 /24 tasks gives bounded runtimes, per-subnet progress, automatic resume after failures
(`task_acks_late` + queue redelivery), and a natural cancel point between subnets.

## Quick start

```bash
git clone https://github.com/ioctlsg/IPAsset.git
cd IPAsset
cp .env.example .env        # then edit: DB password, SECRET_KEY, admin credentials
docker compose up -d --build
```

Open **http://localhost:8080** and sign in with `ADMIN_USERNAME` / `ADMIN_PASSWORD` from `.env`.

1. **Scans** tab → enter a target (e.g. `192.168.1.0/24` or `10.0.0.0/16`) → *Start scan*.
2. Watch per-/24 progress chips turn green.
3. **Assets** tab → the inventory. The default landing groups assets **by /24 subnet**
   (alive/total counts per subnet) so thousands of hosts stay navigable; click any subnet
   to drill into its hosts, use the search box to filter everywhere, click column headers
   to sort (IP sorts numerically, not alphabetically), or switch to the flat *All assets*
   view. **Export CSV** always exports exactly what the current filters show.
4. Tick rows to **Delete selected**, use a row's **Ignore** for an address you want gone for
   good, **Prune stale…** to clear out decommissioned devices, and check **Ignored** /
   **Removed** to see what the scanner is hiding and what has been taken out. See
   [Removing assets from the inventory](#removing-assets-from-the-inventory).

## Scan tuning (`.env`)

| Variable | Default | Meaning |
|---|---|---|
| `SCAN_TIMING` | `3` | Nmap timing template `-T<0-5>` (keep ≤ 3 on production networks) |
| `SCAN_PORTS` | `top-100` | Ports for the version pass: `top-100`, `top-1000`, or `22,80,443,3389` |
| `PING_TIMEOUT_SECONDS` | `600` | Wall-clock cap for the ping sweep of one /24 |
| `VERSION_TIMEOUT_SECONDS` | `1200` | Wall-clock cap for one version-detect batch |
| `VERSION_BATCH_SIZE` | `25` | Live hosts per `nmap -sV` invocation |
| `SCAN_OS` | `true` | Also run OS fingerprinting (`-O`) in the version pass. Requires raw sockets, so it is skipped automatically on the TCP-connect fallback (e.g. Docker Desktop for Windows) |
| `OS_MIN_ACCURACY` | `70` | Drop Nmap OS guesses reported below this confidence; matches are stored with their accuracy, e.g. `Linux 5.3 (89%)` |

## API

All endpoints under `/api`; authenticated with `Authorization: Bearer <token>`
(except `/api/auth/login`). Interactive docs at `http://localhost:8080/api/...` via FastAPI's
`/docs` on the api service.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/auth/login` | Get JWT |
| POST | `/api/scans` | `{"target": "10.0.0.0/16"}` — expand & queue /24 tasks |
| GET | `/api/scans` · `/api/scans/{id}` | Job list / detail incl. every subnet task |
| POST | `/api/scans/{id}/cancel` | Cancel; pending /24s are skipped |
| GET | `/api/assets?q=&alive=&subnet=&sort=&dir=&limit=&offset=` | Inventory search. `sort`: `ip` (numeric), `last_seen`, `first_seen`, `hostname`, `vendor`, `os`; `dir`: `asc`/`desc` |
| GET | `/api/assets/subnets?q=&alive=&sort=&dir=` | Inventory grouped by /24 (subnet, alive/total counts, last seen) — the dashboard's landing view |
| GET | `/api/assets/export?q=&alive=&subnet=` | Download inventory as CSV (honours filters) |
| GET | `/api/assets/{id}` | Asset with full port/service list |
| DELETE | `/api/assets/{id}` | Remove one asset. Returns the removed rows |
| POST | `/api/assets/bulk-delete` | `{"ids": [1,2,3]}` — up to 500 at a time |
| POST | `/api/assets/prune-preview` | `{"older_than_days": 30, "include_alive": false}` — count + sample, deletes nothing |
| POST | `/api/assets/prune` | Same body; 409 while a scan is running |
| POST | `/api/assets/{id}/suppress` | Remove the asset **and** ignore its address |
| POST | `/api/assets/suppress-ip` | `{"ip": "10.0.0.99", "reason": "…"}` — ignore an address with no asset row |
| GET | `/api/assets/suppressions` | The ignore list, incl. how often each address is still detected |
| DELETE | `/api/assets/suppressions/{ip}` | Stop ignoring an address |
| GET | `/api/assets/deleted?q=&limit=&offset=` | Removal history |
| GET | `/api/assets/deleted/export` | Removal history as CSV |
| GET | `/api/stats` | Dashboard counters |

## Removing assets from the inventory

Three different problems, three different actions — using the wrong one is how
inventories end up wrong:

| Action | Effect | When |
|---|---|---|
| **Delete** | Removes the row now. Its ports go with it (cascade), the removal is written to `deleted_assets`, and **the next scan of that /24 brings it back if the address still answers** | A data-entry mistake, or a device you have confirmed is gone |
| **Ignore** | Removes the row *and* adds the address to `suppressed_ips`; the scanner then skips it before the version pass, so it stays out permanently | Phantom hosts — a firewall or load balancer answering for an address with nothing behind it |
| **Prune stale…** | Bulk-removes everything not seen for N days (alive assets only if you tick it), after a preview and an acknowledgement | Regular hygiene after a refresh or decommission |

Everything removed is kept in `deleted_assets` with who removed it, when and why
(`manual` / `bulk` / `prune` / `suppress`), and is exportable from **Removed** —
so "was there ever a device at 10.0.5.42?" stays answerable.

Ignore is permanent and silent by design, so the worker records every time a
suppressed address still answers: the **Ignored** panel shows a `7× since
ignored` badge, and an address that keeps being detected is probably a real
device that inherited the address rather than a phantom. Un-ignoring does not
restore history; the device simply reappears on the next scan of its /24.

**Schema on existing databases:** `db/init/` only runs against a fresh data
volume, so `02-delete.sql` is skipped on an install that predates this feature.
The API re-applies the same idempotent DDL at startup (`ensure_removal_schema`
in `api/app/main.py`), so restarting `api` once after upgrading is enough. A
worker that starts before that still finishes its sweeps and logs that the
suppression tables are missing.

## Notes & limitations

- **Docker Desktop for Windows:** raw-socket features (ICMP/ARP ping sweep, SYN probes) are
  limited inside containers. The scanner detects this and **automatically falls back to TCP
  connect discovery** (`-sT` against top-10 ports). Discovery is then coarse — assets are not
  marked *down* from a fallback sweep. For real /16 discovery, deploy on a Linux host on the
  network you scan (`cap_add: NET_RAW/NET_ADMIN` are already set).
- Assets are **upserted by IP**; `first_seen` / `last_seen` track presence over time, and assets
  not seen in a completed (reliable) sweep of their /24 are flagged not-alive rather than deleted.
- Single-admin auth (bcrypt + JWT). No multi-user/RBAC yet.
- Raw Nmap XML archives and scheduled/recurring scans are on the roadmap.
- **Inventory accuracy is not the same feature as inventory removal.** Deleting a phantom host
  hides it; only [ignoring](#removing-assets-from-the-inventory) its address stops the scanner
  reporting it again. Accuracy itself depends on where the worker runs: it must be a real
  member of the layer-2 segment it scans (a Linux host with `network_mode: host`), because a
  container behind NAT can only ever see routed probes, which middleboxes answer on behalf of
  addresses that have nothing behind them.

## Development

```bash
docker compose up -d db redis
pip install -r api/requirements.txt -r worker/requirements.txt
uvicorn app.main:app --app-dir api --reload          # API on :8000
celery -A app.celery_app worker -c 1 --app-dir worker # scanner (needs nmap locally)
```

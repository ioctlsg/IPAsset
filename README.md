# IPAsset

Network asset discovery: an **Nmap-based scanner** that sweeps your subnets and builds a
searchable inventory of **everything on the network**, packaged as a **3-tier containerized
application**.

## What it does

- You submit a target CIDR — **up to a /16**.
- The target is expanded into **/24 units** and the scanner processes **exactly one /24 at a time**
  (a /16 = 256 sequential rounds — resumable, cancellable, and polite to the network).
- Each round: **ping sweep** to find live hosts, then **version + OS detection** (`-sV -O`) against
  those hosts. Hosts that look like surveillance gear get one more targeted pass (see
  [CCTV detection](#is-it-a-camera)). Results are upserted into the IP asset inventory.
- Each asset is **classified** — camera, NVR/DVR, printer, VoIP phone, network gear, media/NAS,
  computer — with a confidence and the evidence that produced it. The **vendor comes from the MAC
  address** against the IEEE registry that ships with Nmap (~40,000 assignments, no internet needed).
- The web dashboard shows the inventory (IP, MAC, vendor, device, hostname, services, OS, first/last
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
│                          · phase 3: camera ports + banners, camera   │
│                            candidates only (forgivable pass)         │
│                          · chains next /24 after each finish         │
└──────────────┬──────────────────┬────────────────────────────────────┘
               │                  │ redis (job queue)
┌──────────────▼──────────────────▼── Tier 3: Data ────────────────────┐
│  db (PostgreSQL)  — ip_assets · asset_ports · scan_jobs ·            │
│                     subnet_tasks · users · suppressed_ips ·          │
│                     deleted_assets                                   │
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
3. **Assets** tab → the inventory. The default landing groups assets **by /24 subnet** (alive/total
   and **camera** counts per subnet) so thousands of hosts stay navigable; click any subnet to drill
   into its hosts, use the search box to filter everywhere, use the **device filter** to see only
   cameras, only uncertain ones, or everything the scanner could not classify, click column headers
   to sort (IP sorts numerically, not alphabetically), or switch to the flat *All assets* view.
   A device badge shows its confidence — hover it for the reasons. **Export CSV** always exports
   exactly what the current filters show, device columns included.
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
| `CAMERA_PROBE` | `true` | Run phase 3 (extra camera ports + banner scripts) against hosts that already look like cameras. `false` sends nothing beyond the normal version pass |
| `CAMERA_PORTS` | `554,37777,51208,2020,8200,8088,8001,7554,8554,10554` | Brand-private ports for phase 3. Each candidate's own open web/RTSP ports are added automatically — that is where banners are read |
| `CAMERA_SCRIPTS` | `http-title,http-server-header,rtsp-methods` | Nmap NSE scripts for phase 3. Names only; paths and globbing are refused |
| `CAMERA_TIMEOUT_SECONDS` | `600` | Wall-clock cap for one camera-probe batch |
| `CAMERA_HOST_TIMEOUT_SECONDS` | `180` | Per-host cap *inside* that batch (`--host-timeout`). A host that exceeds it simply contributes no camera evidence |
| `DEVICE_MIN_CONFIDENCE` | `25` | Below this an asset is left unclassified instead of labelled with a guess. The dashboard's **Cameras** card counts CCTV devices at ≥ 60; **Possible cameras** counts the rest |

## Is it a camera?

The third pass exists because "something answers on 554" is not the same statement as
"there is a camera at 10.0.5.42", and IP cameras are exactly the devices that inventories
are audited for.

**Vendor first, from the MAC.** Nmap reports the NIC's IEEE registration for every host it
sees at layer 2. The worker looks that prefix up in `nmap-mac-prefixes` (shipped with Nmap,
~40,000 assignments, longest-prefix so 28-bit MA-M blocks match too) and stores it as `vendor`.
`OUI_VENDORS` in `worker/app/vendors.py` is an *override* table consulted first, for prefixes
worth annotating by hand; it is deliberately not where vendor data comes from — the registry is.
A later sweep can therefore **correct** a vendor, unlike hostname/OS which stay sticky once seen.

**Then a weighted verdict** (`worker/app/device_class.py`). Each signal is worth something and
the class with the strongest total wins; every reason is stored in `device_evidence` so a guess
can be checked in seconds:

| Signal | Weight | Notes |
|---|---|---|
| Nmap matched a `d/webcam/` service fingerprint | 55 | from its own 240-assertion camera probe set |
| Banner names a camera (`IP Camera`, `Dome`, `PTZ`, `Live View`, `ONVIF`…) | 50 | page title, `Server:` header, RTSP banner |
| Banner names a recorder (`DVR`, `NVR`, `XVR`) | 55 | the more specific claim, so it beats the camera wording |
| Surveillance brand in a banner (Hikvision, Dahua, AXIS, Uniview…) | 40 | says *surveillance gear*, not which one — counts for camera **and** NVR |
| MAC vendor is a surveillance maker | 40 | Hikvision/Dahua/AXIS…; general electronics brands count 12 instead |
| RTSP open (554/7554/8554/10554) | 30 | |
| Brand-private port open (37777, 51208, 2020, 8200…) | 30 | |
| Web port open (80/443/8000/8080…) | 8 | corroborates only; never a verdict alone |
| Hostname follows camera naming (`cam-04`, `DOME1`…) | 12 | |
| Printer / phone / network / media service or Nmap device type | 45 | competes for the same address |
| RDP/SMB/database ports open | −25 | a Windows box answering 554 is a VMS server, not a camera |

Confidence is the sum, capped at 97 — network inference is never an inventory tag. The evidence
string is what the dashboard badge shows on hover:

```
surveillance brand in banner: "Hikvision"; RTSP on 554; camera management port 37777
```

Below `DEVICE_MIN_CONFIDENCE` nothing is written, and a sweep that reached **no** port data (a
fallback sweep, a timed-out host) sends no verdict at all rather than erasing the previous one.

**Verdicts are adopted, not overwritten.** Same MAC and a weaker look keeps the older, better
supported verdict. A **different MAC** means the device was replaced, so the old verdict is
discarded — including clearing the class entirely when the new device gives no evidence, rather
than leaving a camera badge on a laptop that inherited the address.

**Phase 3 is targeted and forgivable.** It runs only against hosts that already gave one camera
hint, so a /24 of laptops never receives an HTTP request from us. Its port list is the configured
brand ports plus each candidate's own open web/RTSP ports (where titles actually exist), and a
batch that fails or times out is retried once without scripts, then skipped: a missing page title
costs evidence, never the sweep.

**Known limits.** Camera versus NVR is only claimed when a banner says so: a video device from a
surveillance brand with no recorder wording is reported as a camera, since that is the likelier
device and the one being looked for. RTSP on a media server or a TV is real evidence for a wrong
answer, which is why RTSP alone only reaches ~30%. And behind a router or a VM host the MAC is
the gateway's or the hypervisor's, so nothing about the device itself can be known from it.

## API

All endpoints under `/api`; authenticated with `Authorization: Bearer <token>`
(except `/api/auth/login`). Interactive docs at `http://localhost:8080/api/...` via FastAPI's
`/docs` on the api service.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/auth/login` | Get JWT |
| POST | `/api/scans` | `{"target": "10.0.0.0/16"}` — expand & queue /24 tasks |
| GET | `/api/scans` · `/api/scans/{id}` | Job list / detail incl. every subnet task, its live/ignored/**camera** counts |
| POST | `/api/scans/{id}/cancel` | Cancel; pending /24s are skipped |
| GET | `/api/assets?q=&alive=&device=&subnet=&sort=&dir=&limit=&offset=` | Inventory search. `sort`: `ip` (numeric), `last_seen`, `first_seen`, `hostname`, `vendor`, `os`, `device` (confidence); `dir`: `asc`/`desc` |
| GET | `/api/assets/subnets?q=&alive=&device=&sort=&dir=` | Inventory grouped by /24 (subnet, alive/total, **cameras** — CCTV at any confidence, unlike the stats cards, last seen) |
| GET | `/api/assets/export?q=&alive=&device=&subnet=` | Download inventory as CSV (honours filters, incl. device + evidence columns) |
| GET | `/api/assets/{id}` | Asset with full port/service list |
| DELETE | `/api/assets/{id}` | Remove one asset. Returns the removed rows |
| POST | `/api/assets/bulk-delete` | `{"ids": [1,2,3]}` — up to 500 at a time |
| POST | `/api/assets/prune-preview` | `{"older_than_days": 30, "include_alive": false}` — count + how many are CCTV + sample, deletes nothing |
| POST | `/api/assets/prune` | Same body; returns the CCTV count too; 409 while a scan is running |
| POST | `/api/assets/{id}/suppress` | Remove the asset **and** ignore its address |
| POST | `/api/assets/suppress-ip` | `{"ip": "10.0.0.99", "reason": "…"}` — ignore an address with no asset row |
| GET | `/api/assets/suppressions` | The ignore list, incl. how often each address is still detected |
| DELETE | `/api/assets/suppressions/{ip}` | Stop ignoring an address |
| GET | `/api/assets/deleted?q=&limit=&offset=` | Removal history |
| GET | `/api/assets/deleted/export` | Removal history as CSV |
| GET | `/api/stats` | Dashboard counters, incl. `camera_assets` (confident) and `possible_cameras` |

`?device=` accepts `camera` (camera **or** NVR, confidence ≥ 60), `possible` (the same classes
below that bar), `unknown` (never classified), or an exact class: `ip_camera`, `nvr_dvr`,
`printer`, `voip_device`, `network_gear`, `media_server`, `host`. An unrecognised value is a
`422` listing the valid ones, so a typo never silently returns an empty inventory.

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
volume, so `02-delete.sql` and `03-device.sql` are skipped on an install that
predates those features. The API re-applies the same idempotent DDL at startup
(`ensure_removal_schema` and `ensure_device_schema` in `api/app/main.py`), so
restarting `api` once after upgrading is enough — the device columns, the
per-subnet `cameras` counter and the ignore tables all appear without a dump and
restore. A worker that starts before that still finishes its sweeps and logs that
the schema is missing.

## Notes & limitations

- **Docker Desktop for Windows:** raw-socket features (ICMP/ARP ping sweep, SYN probes) are
  limited inside containers. The scanner detects this and **automatically falls back to TCP
  connect discovery** (`-sT` against top-10 ports). Discovery is then coarse — assets are not
  marked *down* from a fallback sweep. For real /16 discovery, deploy on a Linux host on the
  network you scan (`cap_add: NET_RAW/NET_ADMIN` are already set).
- Assets are **upserted by IP**; `first_seen` / `last_seen` track presence over time, and assets
  not seen in a completed (reliable) sweep of their /24 are flagged not-alive rather than deleted.
- `mac` / `hostname` / `os_guess` are kept once seen (later sweeps often learn less), but `vendor`
  and the device verdict are **recomputed** every sweep — they are lookups over what this sweep
  saw, and a sweep that learned something new about a device should be allowed to correct it. A
  sweep that reached no ports sends no verdict and erases nothing.
- **Device classification is inference.** Camera and NVR/DVR are only told apart when a banner
  actually says `DVR`/`NVR`/`XVR`; a video device from a surveillance brand with no such wording
  is reported as a camera, because that is the likelier device and the one inventories are counted
  for. RTSP on a TV or media server is genuine evidence for a wrong answer, which is why RTSP alone
  only reaches 30% and why desktop services subtract from a camera verdict. Read the badge's
  tooltip before acting on a low-confidence row.
- The extra camera pass costs **one more Nmap invocation per /24 that has camera candidates**, and
  only on the ports candidates already have open plus the brand list. `CAMERA_PROBE=false` removes
  it entirely; classification still works from phase 2 evidence, just without private ports or
  page titles.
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

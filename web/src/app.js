/* IPAsset dashboard — vanilla JS, talks to /api via same-origin nginx proxy. */

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

let token = localStorage.getItem("ipasset_token") || null;
let me = localStorage.getItem("ipasset_user") || "";
let page = 0;
const PAGE_SIZE = 25;
let pollTimer = null;

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (token) headers.Authorization = "Bearer " + token;
  const res = await fetch("/api" + path, { ...opts, headers });
  if (res.status === 401 && !path.startsWith("/auth/")) {
    logout();
    throw new Error("Session expired");
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.detail || res.statusText);
  return body;
}

function logout() {
  token = null;
  localStorage.removeItem("ipasset_token");
  stopPolling();
  show("login");
}

function show(view) {
  for (const id of ["login", "view-assets", "view-scans"]) $("#" + id).classList.add("hidden");
  $("#topbar").classList.toggle("hidden", !token);
  $("#login").classList.toggle("hidden", !!token);
  if (!token) return;
  $("#view-" + view).classList.remove("hidden");
  $$(".tab").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  if (view === "assets") refreshAssetView();
  if (view === "scans") refreshScans();
}

function stopPolling() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = null;
}

/* ---------- auth ---------- */
$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("#login-error").textContent = "";
  try {
    const r = await api("/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: $("#username").value, password: $("#password").value }),
    });
    token = r.access_token;
    me = r.username;
    localStorage.setItem("ipasset_token", token);
    localStorage.setItem("ipasset_user", me);
    $("#whoami").textContent = me;
    show("assets");
  } catch (err) {
    $("#login-error").textContent = err.message;
  }
});
$("#logout").addEventListener("click", logout);
$$(".tab").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));

/* ---------- assets (subnet-grouped landing + flat list) ---------- */
let mode = localStorage.getItem("ipasset_mode") || "subnets"; // 'subnets' | 'list'
let subnetFilter = null;
let sort = "last_seen", dir = "desc";
let snetPage = 0, snetSort = "ip", snetDir = "asc";
// id -> ip. Kept outside the render so a selection spanning several pages of
// the same subnet survives refreshes; cleared whenever the view changes.
let selected = new Map();

function fmtTime(s) {
  return s ? new Date(s).toLocaleString() : "";
}
/** Network-controlled text (nmap banners, reverse-DNS names, OUI strings) must
 *  never reach innerHTML unescaped — a hostile PTR record is stored XSS. */
function esc(v) {
  return String(v == null ? "" : v).replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );
}
function badge(ok, textYes, textNo) {
  return `<span class="badge ${ok ? "ok" : "off"}">${ok ? textYes : textNo}</span>`;
}

/* Device classification, as decided by the scanner (worker/app/device_class.py).
   Keep these two in step with CAMERA_CLASSES / CAMERA_CONFIRMED in
   api/app/routers/assets.py. */
const DEVICE_LABELS = {
  ip_camera: "Camera",
  nvr_dvr: "NVR/DVR",
  printer: "Printer",
  voip_device: "Phone",
  network_gear: "Network",
  media_server: "Media",
  host: "Computer",
};
const CAMERA_CONFIRMED = 60;
const CAMERA_CLASS_SET = ["ip_camera", "nvr_dvr"];

function deviceBadge(a) {
  if (!a.device_class) return '<span class="muted">—</span>';
  const label = DEVICE_LABELS[a.device_class] || a.device_class;
  const conf = a.device_confidence == null ? 0 : a.device_confidence;
  const video = CAMERA_CLASS_SET.includes(a.device_class);
  // A one-signal "camera" must not look as certain as a three-signal one: a
  // wrong 40% is a walk-over-and-look item, not an entry in the camera register.
  const kind = video ? (conf >= CAMERA_CONFIRMED ? "cam" : "cam maybe") : "dev";
  const why = a.device_evidence || "No evidence recorded";
  return `<span class="badge ${kind}" title="${esc(why)}">${esc(label)} ${conf}%</span>`;
}

function cameraNote(count) {
  if (!count) return "";
  return ` <span class="warn">including ${count} CCTV device${count === 1 ? "" : "s"}</span>`;
}

function filters() {
  const q = encodeURIComponent($("#asset-search").value.trim());
  const alive = $("#asset-alive").value;
  const device = $("#asset-device").value;
  let s = "";
  if (q) s += "&q=" + q;
  if (alive) s += "&alive=" + alive;
  if (device) s += "&device=" + device;
  return s;
}
function setArrows(tableSel, active) {
  document.querySelectorAll(tableSel + " th .arr").forEach((el) => (el.textContent = ""));
  const th = document.querySelector(`${tableSel} th[data-sort="${active.key}"], ${tableSel} th[data-snet="${active.key}"]`);
  if (th) th.querySelector(".arr").textContent = active.dir === "asc" ? "▲" : "▼";
}

function setModeButtons() {
  $("#mode-subnets").classList.toggle("active", mode === "subnets" && !subnetFilter);
  $("#mode-list").classList.toggle("active", mode === "list" || !!subnetFilter);
}

function refreshAssetView() {
  stopPolling();
  const grouped = mode === "subnets" && !subnetFilter;
  $("#subnets-wrap").classList.toggle("hidden", !grouped);
  $("#assets-wrap").classList.toggle("hidden", grouped);
  const crumb = $("#subnet-crumb");
  if (subnetFilter) {
    crumb.classList.remove("hidden");
    crumb.innerHTML = `Assets in <b class="mono">${subnetFilter}</b> <button class="ghost" id="crumb-back">← all subnets</button>`;
    $("#crumb-back").onclick = () => {
      subnetFilter = null;
      mode = "subnets";
      clearSelection();
      setModeButtons();
      refreshAssetView();
    };
  } else {
    crumb.classList.add("hidden");
  }
  api("/stats").then(renderStats).catch(() => {});
  if (grouped) refreshSubnets();
  else refreshAssets();
}

async function refreshSubnets() {
  try {
    const data = await api(
      `/assets/subnets?limit=${PAGE_SIZE}&offset=${snetPage * PAGE_SIZE}&sort=${snetSort}&dir=${snetDir}${filters()}`
    );
    const tbody = $("#subnets-table tbody");
    tbody.innerHTML = data.items
      .map(
        (s) => `<tr class="clickable" data-subnet="${esc(s.subnet)}">
        <td class="mono strong">${esc(s.subnet)}</td>
        <td>${s.alive} / ${s.total}</td>
        <td>${s.cameras ? `<span class="badge cam" title="${esc(s.cameras)} CCTV device(s) in this /24">${s.cameras}</span>` : '<span class="muted">—</span>'}</td>
        <td>${s.total}</td>
        <td class="small">${fmtTime(s.last_seen)}</td>
        <td><button class="ghost">View →</button></td>
      </tr>`
      )
      .join("");
    tbody.querySelectorAll("tr").forEach((tr) =>
      tr.addEventListener("click", () => {
        subnetFilter = tr.dataset.subnet;
        page = 0;
        clearSelection();
        setModeButtons();
        refreshAssetView();
      })
    );
    const pages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));
    $("#snet-info").textContent = `${data.total} subnets — page ${snetPage + 1} / ${pages}`;
    setArrows("#subnets-table", { key: snetSort, dir: snetDir });
  } catch (err) {
    console.error(err);
  }
}

async function refreshAssets() {
  try {
    const sub = subnetFilter ? "&subnet=" + encodeURIComponent(subnetFilter) : "";
    const data = await api(
      `/assets?limit=${PAGE_SIZE}&offset=${page * PAGE_SIZE}&sort=${sort}&dir=${dir}${sub}${filters()}`
    );
    // Removing the last rows on a page leaves you on an empty one; step back.
    if (!data.items.length && data.total && page > 0) {
      page--;
      return refreshAssets();
    }
    const tbody = $("#assets-table tbody");
    tbody.innerHTML = data.items
      .map(
        (a) => `<tr data-id="${a.id}" data-ip="${esc(a.ip)}" data-device="${esc(a.device_class || "")}">
        <td class="chk"><input type="checkbox" class="row-sel" aria-label="Select ${esc(a.ip)}"></td>
        <td class="mono">${esc(a.ip)}</td>
        <td class="mono">${esc(a.mac)}</td>
        <td>${esc(a.vendor)}</td>
        <td>${deviceBadge(a)}</td>
        <td>${esc(a.hostname)}</td>
        <td class="mono small">${esc(a.services)}</td>
        <td>${esc(a.os_guess)}</td>
        <td>${badge(a.alive, "up", "down")}</td>
        <td class="small">${fmtTime(a.last_seen)}</td>
        <td class="rowact">
          <button class="ghost" data-act="ignore" title="Remove, and keep this address out of future scans">Ignore</button>
          <button class="danger" data-act="delete">Delete</button>
        </td>
      </tr>`
      )
      .join("");
    syncSelection();
    const pages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));
    $("#page-info").textContent = `${data.total} assets — page ${page + 1} / ${pages}`;
    setArrows("#assets-table", { key: sort, dir });
  } catch (err) {
    console.error(err);
  }
}

function renderStats(s) {
  $("#stats").innerHTML = [
    ["Assets known", s.total_assets],
    ["Alive", s.alive_assets],
    ["Cameras", s.camera_assets],
    ["Possible cameras", s.possible_cameras],
    ["Ignored", s.suppressed_assets],
    ["Removed", s.removed_assets],
    ["Scans running", s.jobs_running],
    ["Scans completed", s.jobs_completed],
    ["Last scan", fmtTime(s.last_scan_at) || "—"],
  ]
    .map(([k, v]) => `<div class="stat card"><div class="stat-k">${k}</div><div class="stat-v">${v}</div></div>`)
    .join("");
}

$("#mode-subnets").addEventListener("click", () => {
  mode = "subnets";
  subnetFilter = null;
  snetPage = 0;
  clearSelection();
  localStorage.setItem("ipasset_mode", mode);
  setModeButtons();
  refreshAssetView();
});
$("#mode-list").addEventListener("click", () => {
  mode = "list";
  subnetFilter = null;
  page = 0;
  clearSelection();
  localStorage.setItem("ipasset_mode", mode);
  setModeButtons();
  refreshAssetView();
});

document.querySelectorAll("#assets-table th[data-sort]").forEach((th) =>
  th.addEventListener("click", () => {
    const key = th.dataset.sort;
    if (sort === key) dir = dir === "asc" ? "desc" : "asc";
    else {
      sort = key;
      dir = key === "ip" ? "asc" : "desc";
    }
    refreshAssets();
  })
);
document.querySelectorAll("#subnets-table th[data-snet]").forEach((th) =>
  th.addEventListener("click", () => {
    const key = th.dataset.snet;
    if (snetSort === key) snetDir = snetDir === "asc" ? "desc" : "asc";
    else {
      snetSort = key;
      snetDir = "asc";
    }
    refreshSubnets();
  })
);

$("#asset-refresh").addEventListener("click", refreshAssetView);
$("#asset-search").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    page = snetPage = 0;
    clearSelection();
    refreshAssetView();
  }
});
$("#asset-alive").addEventListener("change", () => {
  page = snetPage = 0;
  clearSelection();
  refreshAssetView();
});
$("#asset-device").addEventListener("change", () => {
  page = snetPage = 0;
  clearSelection();
  refreshAssetView();
});
$("#page-prev").addEventListener("click", () => {
  if (page > 0) {
    page--;
    refreshAssets();
  }
});
$("#page-next").addEventListener("click", () => {
  page++;
  refreshAssets();
});
$("#snet-prev").addEventListener("click", () => {
  if (snetPage > 0) {
    snetPage--;
    refreshSubnets();
  }
});
$("#snet-next").addEventListener("click", () => {
  snetPage++;
  refreshSubnets();
});
async function downloadCsv(path, fallbackName) {
  // Authenticated download: fetch the CSV as a blob, then hand it to the browser.
  const res = await fetch("/api" + path, { headers: { Authorization: "Bearer " + token } });
  if (!res.ok) throw new Error("Export failed (" + res.status + ")");
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download =
    res.headers.get("Content-Disposition")?.match(/filename="([^"]+)"/)?.[1] || fallbackName;
  a.click();
  URL.revokeObjectURL(a.href);
}

$("#asset-export").addEventListener("click", async () => {
  let params = filters();
  if (subnetFilter) params += "&subnet=" + encodeURIComponent(subnetFilter);
  try {
    await downloadCsv(
      "/assets/export" + (params ? "?" + params.replace(/^&/, "") : ""),
      "ipasset-assets.csv"
    );
  } catch (err) {
    showResult(err.message);
  }
});

/* ---------- removals: delete, ignore, prune, history ---------- */

function showResult(summary, items = []) {
  const el = $("#action-result");
  const ips = items.slice(0, 12).map((i) => i.ip).join(", ");
  const extra = items.length > 12 ? ` and ${items.length - 12} more` : "";
  el.innerHTML = `<b>${esc(summary)}</b>${ips ? ` — <span class="mono">${esc(ips)}</span>${esc(extra)}` : ""}`;
  el.classList.remove("hidden");
}

function clearSelection() {
  selected.clear();
  syncSelection();
}

function syncSelection() {
  const boxes = document.querySelectorAll("#assets-table .row-sel");
  boxes.forEach((box) => {
    box.checked = selected.has(Number(box.closest("tr").dataset.id));
  });
  const btn = $("#asset-delete");
  btn.disabled = selected.size === 0;
  btn.textContent = selected.size ? `Delete selected (${selected.size})` : "Delete selected";
  const all = $("#sel-all");
  if (all) {
    const onPage = [...boxes];
    all.checked = onPage.length > 0 && onPage.every((b) => b.checked);
  }
}

let modalOnOk = null;

function openModal({ title, body, okLabel = null, onOk = null }) {
  $("#modal-title").textContent = title;
  $("#modal-body").innerHTML = body;
  $("#modal-error").textContent = "";
  modalOnOk = onOk;
  const ok = $("#modal-ok");
  ok.textContent = okLabel;
  ok.classList.toggle("hidden", !onOk);
  ok.disabled = false;
  $("#modal").classList.remove("hidden");
}

function closeModal() {
  $("#modal").classList.add("hidden");
  $("#modal-body").innerHTML = "";
  modalOnOk = null;
}

async function confirmModal() {
  if (!modalOnOk) return closeModal(); // a display-only modal has no action to run
  const ok = $("#modal-ok");
  ok.disabled = true; // a removal must not fire twice on a double click
  try {
    await modalOnOk();
    closeModal();
  } catch (err) {
    $("#modal-error").textContent = err.message;
    ok.disabled = false;
  }
}

function afterRemoval(result, summary) {
  clearSelection();
  showResult(summary, result.items || []);
  refreshAssetView();
}

function confirmDeleteRows(rows) {
  const list = rows.slice(0, 10).map((r) => r.ip).join(", ");
  const more = rows.length > 10 ? ` and ${rows.length - 10} more` : "";
  const cams = rows.filter((r) => CAMERA_CLASS_SET.includes(r.device)).length;
  openModal({
    title: `Remove ${rows.length} asset${rows.length === 1 ? "" : "s"}?`,
    body: `<p class="mono">${esc(list)}${esc(more)}</p>
      ${cams ? `<p class="warn"><b>${cams}</b> of these ${cams === 1 ? "is" : "are"} classified as CCTV.
      Removing one takes it out of the camera count too.</p>` : ""}
      <p class="muted">Devices still on the network come back on the next scan of their /24.
      Use <b>Ignore</b> for a phantom that keeps returning. Every removal is kept in Removed history.</p>`,
    okLabel: "Remove",
    onOk: async () => {
      const r =
        rows.length === 1
          ? await api(`/assets/${rows[0].id}`, { method: "DELETE" })
          : await api("/assets/bulk-delete", {
              method: "POST",
              body: JSON.stringify({ ids: rows.map((x) => x.id) }),
            });
      afterRemoval(r, `Removed ${r.deleted} asset${r.deleted === 1 ? "" : "s"}`);
    },
  });
}

function confirmIgnore(id, ip) {
  openModal({
    title: `Ignore ${ip}?`,
    body: `<p>Removes the asset <b>and</b> adds the address to the ignore list, so scans stop
      re-adding it — this is what keeps a phantom host out of the inventory permanently.</p>
      <input id="ignore-reason" placeholder="Reason, e.g. firewall answers for this range" maxlength="200">`,
    okLabel: "Ignore address",
    onOk: async () => {
      const reason = $("#ignore-reason").value.trim() || null;
      const r = await api(`/assets/${id}/suppress`, {
        method: "POST",
        body: JSON.stringify({ reason }),
      });
      afterRemoval(r, `Removed and now ignoring ${r.suppressed}`);
    },
  });
}

/* Row and header checkboxes are delegated: the tbody is re-rendered on every
   refresh, so per-row listeners would have to be re-bound each time. */
$("#assets-table").addEventListener("change", (e) => {
  const box = e.target.closest(".row-sel");
  if (!box) return;
  const tr = box.closest("tr");
  const id = Number(tr.dataset.id);
  if (box.checked) selected.set(id, { ip: tr.dataset.ip, device: tr.dataset.device });
  else selected.delete(id);
  syncSelection();
});
$("#sel-all").addEventListener("change", (e) => {
  document.querySelectorAll("#assets-table .row-sel").forEach((box) => {
    const tr = box.closest("tr");
    const id = Number(tr.dataset.id);
    if (e.target.checked) selected.set(id, { ip: tr.dataset.ip, device: tr.dataset.device });
    else selected.delete(id);
  });
  syncSelection();
});
$("#assets-table").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-act]");
  if (!btn) return;
  const tr = btn.closest("tr");
  const id = Number(tr.dataset.id);
  if (btn.dataset.act === "ignore") confirmIgnore(id, tr.dataset.ip);
  else confirmDeleteRows([{ id, ip: tr.dataset.ip, device: tr.dataset.device }]);
});
$("#asset-delete").addEventListener("click", () => {
  const rows = [...selected].map(([id, v]) => ({ id, ip: v.ip, device: v.device }));
  if (rows.length) confirmDeleteRows(rows);
});

/* ---------- prune ---------- */
function openPrune() {
  openModal({
    title: "Prune stale assets",
    body: `<p class="muted">Removes assets that have not been seen for a while — taken-away
      cameras, retired machines. Every removal is kept in Removed history.</p>
      <div class="toolbar">
        <input id="prune-days" type="number" min="1" max="3650" value="30" style="max-width:120px">
        <label class="muted"><input type="checkbox" id="prune-alive"> include assets still marked alive</label>
        <button id="prune-preview" class="ghost">Preview</button>
      </div>
      <p class="muted">Set how many days, then Preview to see exactly what would go.</p>`,
  });
  $("#prune-preview").addEventListener("click", async () => {
    try {
      const r = await api("/assets/prune-preview", { method: "POST", body: JSON.stringify(pruneBody()) });
      if (!r.count) {
        openModal({
          title: "Nothing to prune",
          body: `<p class="muted">No asset matches "not seen for ${r.older_than_days} day${
            r.older_than_days === 1 ? "" : "s"
          }${r.include_alive ? "" : " and marked down"}".</p>`,
        });
        return;
      }
      confirmPrune(r);
    } catch (err) {
      $("#modal-error").textContent = err.message;
    }
  });
}

function confirmPrune(r) {
  openModal({
    title: `Prune ${r.count} stale asset${r.count === 1 ? "" : "s"}?`,
    body: `${pruneSummary(r)}
      <label class="ack"><input type="checkbox" id="prune-ack"> I understand: these rows leave the
      inventory. Anything still answering on the network will return on the next scan of its /24.</label>`,
    okLabel: "Prune",
    onOk: async () => {
      // Re-read after the click: ticking it must be what unlocks the button, and a
      // re-preview rebuilds this body with the box cleared.
      if (!$("#prune-ack").checked) throw new Error("Tick the acknowledgement to prune");
      const res = await api("/assets/prune", {
        method: "POST",
        body: JSON.stringify({ older_than_days: r.older_than_days, include_alive: r.include_alive }),
      });
      const cams = res.cameras ? `, ${res.cameras} CCTV device${res.cameras === 1 ? "" : "s"}` : "";
      afterRemoval(res, `Pruned ${res.deleted} stale asset${res.deleted === 1 ? "" : "s"}${cams}`);
    },
  });
}

function pruneBody() {
  return {
    older_than_days: Math.max(1, Number($("#prune-days").value) || 30),
    include_alive: $("#prune-alive").checked,
  };
}

function pruneSummary(r) {
  const shown = r.items.map((i) => i.ip).join(", ");
  const more = r.count > r.items.length ? ` … (${r.count} total)` : "";
  return `<p><b>${r.count}</b> asset${r.count === 1 ? "" : "s"} not seen in ${r.older_than_days} day${
    r.older_than_days === 1 ? "" : "s"
  }${r.include_alive ? " (including alive)" : ""}.${cameraNote(r.cameras)}</p>
    <p class="mono small">${esc(shown)}${esc(more)}</p>`;
}

/* ---------- ignore list + removal history ---------- */
async function openIgnored() {
  try {
    const d = await api("/assets/suppressions");
    const rows = d.items
      .map(
        (s) => `<tr>
        <td class="mono">${esc(s.ip)}</td>
        <td>${esc(s.reason)}</td>
        <td>${s.detected_count ? `<span class="badge run">${s.detected_count}× since ignored</span>` : "—"}</td>
        <td class="small">${fmtTime(s.last_detected_at)}</td>
        <td><button class="danger" data-unignore="${esc(s.ip)}">Un-ignore</button></td>
      </tr>`
      )
      .join("");
    openModal({
      title: `Ignored addresses (${d.items.length})`,
      body: `<p class="muted">Suppressed addresses are skipped by the scanner and never enter the
        inventory. An address still being detected many times is probably a real device that took
        over the address — review it rather than leaving it ignored.</p>
        <table><thead><tr><th>IP</th><th>Reason</th><th>Detected</th><th>Last seen</th><th></th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" class="muted">Nothing is being ignored.</td></tr>'}</tbody></table>`,
    });
  } catch (err) {
    showResult(err.message);
  }
}

/* Bound once: #modal-body persists across opens, so a listener attached inside
   openIgnored() would stack up and fire the un-ignore call several times. */
$("#modal-body").addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-unignore]");
  if (!btn) return;
  try {
    await api(`/assets/suppressions/${encodeURIComponent(btn.dataset.unignore)}`, { method: "DELETE" });
    showResult(`Stopped ignoring ${btn.dataset.unignore} — it returns on the next scan of its /24`);
    openIgnored();
  } catch (err) {
    $("#modal-error").textContent = err.message;
  }
});

async function openRemoved() {
  try {
    const d = await api("/assets/deleted?limit=200");
    const rows = d.items
      .map(
        (h) => `<tr>
        <td class="mono">${esc(h.ip)}</td>
        <td class="mono small">${esc(h.mac)}</td>
        <td>${deviceBadge(h)}</td>
        <td>${esc(h.hostname)}</td>
        <td>${esc(h.reason)}</td>
        <td class="small">${fmtTime(h.deleted_at)}</td>
        <td class="small">${esc(h.deleted_by)}</td>
      </tr>`
      )
      .join("");
    openModal({
      title: `Removed assets (${d.total})`,
      body: `<p class="muted">History of everything taken out of the inventory, so a removal stays
        auditable and the CSV proves what was where.</p>
        <p><button id="removed-export" class="ghost">Export removed CSV</button></p>
        <table><thead><tr><th>IP</th><th>MAC</th><th>Device</th><th>Hostname</th><th>Reason</th><th>Removed</th><th>By</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="7" class="muted">Nothing has been removed yet.</td></tr>'}</tbody></table>`,
    });
    $("#removed-export").addEventListener("click", () => downloadCsv("/assets/deleted/export", "ipasset-removed.csv"));
  } catch (err) {
    showResult(err.message);
  }
}

$("#asset-prune").addEventListener("click", openPrune);
$("#asset-suppressed").addEventListener("click", openIgnored);
$("#asset-removed").addEventListener("click", openRemoved);
$("#modal-ok").addEventListener("click", confirmModal);
$("#modal-cancel").addEventListener("click", closeModal);

/* ---------- scans ---------- */
async function refreshScans() {
  try {
    const data = await api("/scans?limit=50");
    const tbody = $("#scans-table tbody");
    tbody.innerHTML = data.items
      .map((j) => {
        const pct = j.total_subnets ? Math.round(((j.completed_subnets + j.failed_subnets) / j.total_subnets) * 100) : 0;
        const running = j.status === "running" || j.status === "pending";
        return `<tr>
        <td>${j.id}</td>
        <td class="mono">${j.target_cidr}</td>
        <td>${statusBadge(j.status)}</td>
        <td><div class="bar"><div class="fill" style="width:${pct}%"></div></div>
            <span class="small">${j.completed_subnets}/${j.total_subnets} subnets</span></td>
        <td>${j.failed_subnets || ""}</td>
        <td class="small">${fmtTime(j.started_at)}</td>
        <td>
          <button class="ghost" onclick="showSubnets(${j.id})">Details</button>
          ${running ? `<button class="danger" onclick="cancelScan(${j.id})">Cancel</button>` : ""}
        </td>
      </tr>`;
      })
      .join("");
    const anyRunning = data.items.some((j) => j.status === "running" || j.status === "pending");
    stopPolling();
    if (anyRunning && $("#view-scans").classList.contains("hidden") === false) {
      pollTimer = setTimeout(refreshScans, 4000);
    }
  } catch (err) {
    console.error(err);
  }
}

function statusBadge(s) {
  const cls = { completed: "ok", running: "run", pending: "run", failed: "off", cancelled: "off" }[s] || "";
  return `<span class="badge ${cls}">${s}</span>`;
}

$("#scan-start").addEventListener("click", async () => {
  $("#scan-error").textContent = "";
  try {
    await api("/scans", { method: "POST", body: JSON.stringify({ target: $("#scan-target").value.trim() }) });
    $("#scan-target").value = "";
    refreshScans();
  } catch (err) {
    $("#scan-error").textContent = err.message;
  }
});

window.cancelScan = async (id) => {
  if (!confirm(`Cancel scan #${id}?`)) return;
  await api(`/scans/${id}/cancel`, { method: "POST" });
  refreshScans();
};

window.showSubnets = async (id) => {
  const job = await api(`/scans/${id}`);
  // How many CCTV devices the sweep found is the reason most people ran it, so it
  // goes in the heading and on each subnet's own chip rather than only in the API.
  const cams = job.cameras ? ` · ${job.cameras} camera${job.cameras === 1 ? "" : "s"}` : "";
  $("#detail-title").textContent = `— job #${id} (${job.target_cidr})${cams}`;
  $("#subnet-list").innerHTML = job.subnets
    .map(
      (t) => `<span class="chip ${esc(t.status)}" title="${esc(t.error)}">${esc(t.subnet)}${
        t.live_hosts != null ? " · " + t.live_hosts + " up" : ""
      }${t.suppressed ? " · " + t.suppressed + " ignored" : ""}${
        t.cameras ? " · " + t.cameras + " camera" + (t.cameras === 1 ? "" : "s") : ""}</span>`
    )
    .join("");
  $("#scan-detail").classList.remove("hidden");
};

/* ---------- boot ---------- */
if (token) {
  $("#whoami").textContent = me;
  show("assets");
} else {
  show("login");
}

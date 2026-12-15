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
  if (view === "assets") refreshAssets();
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

/* ---------- assets ---------- */
function fmtTime(s) {
  return s ? new Date(s).toLocaleString() : "";
}
function badge(ok, textYes, textNo) {
  return `<span class="badge ${ok ? "ok" : "off"}">${ok ? textYes : textNo}</span>`;
}

async function refreshAssets() {
  stopPolling();
  const q = encodeURIComponent($("#asset-search").value.trim());
  const alive = $("#asset-alive").value;
  const params = `?limit=${PAGE_SIZE}&offset=${page * PAGE_SIZE}${q ? "&q=" + q : ""}${alive ? "&alive=" + alive : ""}`;
  try {
    const [data, stats] = await Promise.all([api("/assets" + params), api("/stats")]);
    renderStats(stats);
    const tbody = $("#assets-table tbody");
    tbody.innerHTML = data.items
      .map(
        (a) => `<tr>
        <td class="mono">${a.ip}</td>
        <td class="mono">${a.mac || ""}</td>
        <td>${a.vendor || ""}</td>
        <td>${a.hostname || ""}</td>
        <td class="mono small">${a.services || ""}</td>
        <td>${a.os_guess || ""}</td>
        <td>${badge(a.alive, "up", "down")}</td>
        <td class="small">${fmtTime(a.last_seen)}</td>
      </tr>`
      )
      .join("");
    const pages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));
    $("#page-info").textContent = `${data.total} assets — page ${page + 1} / ${pages}`;
  } catch (err) {
    console.error(err);
  }
}

function renderStats(s) {
  $("#stats").innerHTML = [
    ["Assets known", s.total_assets],
    ["Alive", s.alive_assets],
    ["Scans running", s.jobs_running],
    ["Scans completed", s.jobs_completed],
    ["Last scan", fmtTime(s.last_scan_at) || "—"],
  ]
    .map(([k, v]) => `<div class="stat card"><div class="stat-k">${k}</div><div class="stat-v">${v}</div></div>`)
    .join("");
}

$("#asset-refresh").addEventListener("click", refreshAssets);
$("#asset-export").addEventListener("click", async () => {
  // Authenticated download: fetch the CSV as a blob, then hand it to the browser.
  const q = encodeURIComponent($("#asset-search").value.trim());
  const alive = $("#asset-alive").value;
  const params = `${q ? "?q=" + q : ""}${alive ? (q ? "&" : "?") + "alive=" + alive : ""}`;
  try {
    const res = await fetch("/api/assets/export" + params, {
      headers: { Authorization: "Bearer " + token },
    });
    if (!res.ok) throw new Error("Export failed (" + res.status + ")");
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download =
      res.headers.get("Content-Disposition")?.match(/filename="([^"]+)"/)?.[1] || "ipasset-assets.csv";
    a.click();
    URL.revokeObjectURL(a.href);
  } catch (err) {
    console.error(err);
  }
});
$("#asset-search").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    page = 0;
    refreshAssets();
  }
});
$("#asset-alive").addEventListener("change", () => {
  page = 0;
  refreshAssets();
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
  $("#detail-title").textContent = `— job #${id} (${job.target_cidr})`;
  $("#subnet-list").innerHTML = job.subnets
    .map((t) => `<span class="chip ${t.status}" title="${t.error || ""}">${t.subnet}${t.live_hosts != null ? " · " + t.live_hosts : ""}</span>`)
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

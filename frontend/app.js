const API_BASE = window.location.origin;

let currentRecords = [];
let trendChartInstance = null;
let channelChartInstance = null;
let currentUser = null;

function getToken() {
  return localStorage.getItem("token") || sessionStorage.getItem("token");
}

function authHeaders(extra = {}) {
  return {
    Authorization: `Bearer ${getToken()}`,
    ...extra,
  };
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatMoney(num) {
  return `$${Number(num || 0).toLocaleString("en-US", { maximumFractionDigits: 0 })}`;
}

function handleUnauthorized() {
  localStorage.removeItem("token");
  localStorage.removeItem("role");
  localStorage.removeItem("plan");
  sessionStorage.removeItem("token");
  window.location.href = "/login.html";
}

// Redirect to landing page if not authenticated
if (!getToken()) {
  window.location.href = "/landing.html";
}

// 1. Load data from FastAPI + Neon Cloud DB Backend
async function loadDashboard() {
  if (!getToken()) {
    window.location.href = "/landing.html";
    return;
  }

  const region = document.getElementById("regionFilter")?.value || "ALL";
  const statusEl = document.getElementById("apiStatus");

  try {
    const res = await fetch(`${API_BASE}/api/analytics?region=${encodeURIComponent(region)}`, {
      headers: authHeaders(),
    });

    if (res.status === 401) {
      handleUnauthorized();
      return;
    }

    if (!res.ok) throw new Error("Analytics request failed");

    const data = await res.json();
    currentRecords = data.records || [];
    currentUser = data.user || {};

    // Sync Role & Plan badges from live backend response
    if (currentUser.role) localStorage.setItem("role", currentUser.role);
    if (currentUser.plan) localStorage.setItem("plan", currentUser.plan);

    const adminLink = document.getElementById("adminLink");
    if (adminLink) {
      adminLink.classList.toggle("hidden", currentUser.role !== "admin");
    }

    const planBtn = document.getElementById("planBtn");
    if (planBtn) {
      if (currentUser.plan && currentUser.plan !== "Free") {
        planBtn.innerText = `💎 ${currentUser.plan} Plan`;
      } else {
        planBtn.innerText = "⭐ Upgrade to Pro";
      }
    }

    if (statusEl) {
      statusEl.innerText = "● FastAPI + Neon Cloud DB Live (Secured)";
      statusEl.className =
        "px-3 py-1 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-400/35 font-semibold";
    }

    renderUI(data.kpis, currentRecords);
  } catch (err) {
    console.error("Dashboard error:", err);
    if (statusEl) {
      statusEl.innerText = "● Backend Offline (Check Render)";
      statusEl.className =
        "px-3 py-1 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/30 font-semibold";
    }
  }
}

// 2. Multi-Format File & Folder Upload Modal (Pro+ for Files, Enterprise for Folder)
function openUploadModal() {
  const status = document.getElementById("uploadStatusMsg");
  if (status) status.textContent = "";
  document.getElementById("uploadModal")?.classList.remove("hidden");
}

function closeUploadModal() {
  document.getElementById("uploadModal")?.classList.add("hidden");
}

function triggerFileUpload() {
  const plan = currentUser?.plan || localStorage.getItem("plan") || "Free";
  const role = currentUser?.role || localStorage.getItem("role") || "user";
  if (plan === "Free" && role !== "admin") {
    closeUploadModal();
    openPlanModal("🔒 Upgrade to Pro or Enterprise to upload CSV, TSV, JSON, or Excel files.");
    return;
  }
  document.getElementById("multiFileInput")?.click();
}

function triggerFolderUpload() {
  const plan = currentUser?.plan || localStorage.getItem("plan") || "Free";
  const role = currentUser?.role || localStorage.getItem("role") || "user";
  if (plan !== "Enterprise" && role !== "admin") {
    closeUploadModal();
    openPlanModal("🔒 Upgrade to Enterprise Plan to unlock full Folder Bulk Uploads.");
    return;
  }
  document.getElementById("folderInput")?.click();
}

async function handleMultiUpload(fileList, isFolder) {
  if (!fileList || !fileList.length) return;
  const status = document.getElementById("uploadStatusMsg");
  const allowed = [".csv", ".tsv", ".json", ".xlsx"];
  const validFiles = Array.from(fileList).filter((f) =>
    allowed.some((ext) => f.name.toLowerCase().endsWith(ext))
  );

  if (!validFiles.length) {
    if (status) status.textContent = "No supported files (.csv, .tsv, .json, .xlsx) found.";
    return;
  }

  if (status) status.textContent = `Uploading ${validFiles.length} file(s) atomically...`;

  const formData = new FormData();
  validFiles.forEach((f) => formData.append("files", f));

  try {
    const endpoint = isFolder ? "/api/upload-folder" : "/api/upload-files";
    const res = await fetch(`${API_BASE}${endpoint}`, {
      method: "POST",
      headers: authHeaders(),
      body: formData,
    });

    if (res.status === 401) {
      handleUnauthorized();
      return;
    }

    const data = await res.json().catch(() => ({}));
    if (res.status === 403) {
      closeUploadModal();
      openPlanModal(`🔒 ${data.detail || "Upgrade your plan to unlock this upload method."}`);
      return;
    }
    if (!res.ok) {
      if (status) status.textContent = `❌ ${data.detail || "Upload failed. Check your file columns."}`;
      return;
    }

    if (status) {
      status.textContent = `✅ Imported ${data.rows_added} rows from ${data.files_processed} file(s)!`;
    }
    await loadDashboard();
    setTimeout(() => closeUploadModal(), 1400);
  } catch {
    if (status) status.textContent = "❌ Could not reach backend server for upload.";
  } finally {
    const mf = document.getElementById("multiFileInput");
    const fi = document.getElementById("folderInput");
    if (mf) mf.value = "";
    if (fi) fi.value = "";
  }
}

// Legacy single CSV fallback listener (kept for compatibility)
document.getElementById("csvInput")?.addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  await handleMultiUpload([file], false);
  e.target.value = "";
});

// 3. Sync Live External REST API via DummyJSON (Pro / Enterprise / Admin only)
async function syncExternalAPI() {
  const plan = currentUser?.plan || localStorage.getItem("plan") || "Free";
  const role = currentUser?.role || localStorage.getItem("role") || "user";
  if (plan === "Free" && role !== "admin") {
    openPlanModal("🔒 Upgrade to Pro or Enterprise to unlock Live API Sync!");
    return;
  }

  try {
    const res = await fetch("https://dummyjson.com/products?limit=3");
    const json = await res.json();
    const months = ["Jul", "Aug", "Sep"];

    for (let i = 0; i < json.products.length; i++) {
      const p = json.products[i];
      const rev = Math.round(p.price * p.stock * 10);
      const saveRes = await fetch(`${API_BASE}/api/ingest`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          month: months[i],
          region: "Global",
          channel: "API Partner",
          revenue: rev,
          profit: Math.round(rev * 0.35),
          orders: p.stock * 3,
          source: "External API",
        }),
      });

      if (saveRes.status === 401) {
        handleUnauthorized();
        return;
      }
      if (saveRes.status === 403) {
        openPlanModal("🔒 Upgrade to Pro or Enterprise to unlock Live API Sync!");
        return;
      }
    }
    await loadDashboard();
  } catch {
    alert("Could not sync live external API right now.");
  }
}

// 4. Subscription Plan Modal (Free / Pro / Enterprise)
function openPlanModal(notice = "") {
  const badge = document.getElementById("currentPlanBadge");
  const msg = document.getElementById("planModalMsg");
  if (badge) badge.textContent = currentUser?.plan || localStorage.getItem("plan") || "Free";
  if (msg) msg.textContent = notice;
  document.getElementById("planModal")?.classList.remove("hidden");
}

function closePlanModal() {
  document.getElementById("planModal")?.classList.add("hidden");
}

function upgradeToPro() {
  openPlanModal();
}

async function switchUserPlan(targetPlan) {
  const msg = document.getElementById("planModalMsg");
  const activePlan = currentUser?.plan || localStorage.getItem("plan") || "Free";

  if (activePlan === targetPlan) {
    if (msg) msg.textContent = `You are already on the ${targetPlan} Plan.`;
    return;
  }

  if (msg) msg.textContent = `Switching to ${targetPlan} Plan...`;

  try {
    const res = await fetch(`${API_BASE}/api/subscribe`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ plan: targetPlan }),
    });
    const data = await res.json();
    if (!res.ok) {
      if (msg) msg.textContent = `❌ ${data.detail || "Could not update plan."}`;
      return;
    }
    localStorage.setItem("token", data.token);
    localStorage.setItem("plan", data.plan);
    if (currentUser) currentUser.plan = data.plan;

    const badge = document.getElementById("currentPlanBadge");
    if (badge) badge.textContent = data.plan;
    if (msg) msg.textContent = `🎉 Switched to ${data.plan} Plan!`;

    await loadDashboard();
  } catch {
    if (msg) msg.textContent = "❌ Could not reach backend to update plan.";
  }
}

// 5. Logout (Redirects cleanly to Landing Page)
function logout() {
  localStorage.removeItem("token");
  localStorage.removeItem("role");
  localStorage.removeItem("plan");
  sessionStorage.removeItem("token");
  window.location.href = "/landing.html";
}

// 6. Render KPIs, Insights, Upgraded Charts & Table
function renderUI(kpis, records) {
  document.getElementById("kpi-revenue").innerText = formatMoney(kpis.total_revenue);
  document.getElementById("kpi-profit").innerText = formatMoney(kpis.total_profit);
  document.getElementById("kpi-margin").innerText = `Profit Margin: ${kpis.profit_margin}%`;
  document.getElementById("kpi-orders").innerText = Number(kpis.total_orders || 0).toLocaleString("en-US");
  document.getElementById("kpi-aov").innerText = `Avg Order Value: ${formatMoney(kpis.avg_order_value)}`;

  const channelMap = {};
  records.forEach((r) => {
    channelMap[r.channel] = (channelMap[r.channel] || 0) + Number(r.revenue || 0);
  });
  const topChannel = Object.entries(channelMap).sort((a, b) => b[1] - a[1])[0] || ["N/A", 0];
  document.getElementById("kpi-top").innerText = topChannel[0];

  const insightsEl = document.getElementById("insightsList");
  if (!records.length) {
    insightsEl.innerHTML =
      "<li>No records saved yet. Click <b>＋ Add Record</b> below to store your first permanent record.</li>";
  } else {
    const peak = records.reduce((max, r) => (r.revenue > max.revenue ? r : max), records[0]);
    const topShare = kpis.total_revenue ? ((topChannel[1] / kpis.total_revenue) * 100).toFixed(1) : "0.0";
    const insights = [
      `Peak revenue recorded in <b>${escapeHtml(peak.month)}</b> at <b>${formatMoney(peak.revenue)}</b> (Source: ${escapeHtml(peak.source)}).`,
      `<b>${escapeHtml(topChannel[0])}</b> is the #1 channel, driving <b>${topShare}%</b> of total sales.`,
      kpis.profit_margin >= 30
        ? `Strong net margin of <b>${kpis.profit_margin}%</b> indicates healthy scaling potential.`
        : `Net margin is <b>${kpis.profit_margin}%</b>—review channel acquisition costs.`,
    ];
    insightsEl.innerHTML = insights.map((i) => `<li>${i}</li>`).join("");
  }

  renderTrendChart(records);
  renderChannelChart(channelMap);
  renderTable(records);
}

function renderTrendChart(records) {
  const canvas = document.getElementById("trendChart");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");

  if (trendChartInstance) trendChartInstance.destroy();

  const revGradient = ctx.createLinearGradient(0, 0, 0, 300);
  revGradient.addColorStop(0, "rgba(34, 211, 238, 0.42)");
  revGradient.addColorStop(0.65, "rgba(34, 211, 238, 0.08)");
  revGradient.addColorStop(1, "rgba(34, 211, 238, 0.0)");

  const profGradient = ctx.createLinearGradient(0, 0, 0, 300);
  profGradient.addColorStop(0, "rgba(129, 140, 248, 0.42)");
  profGradient.addColorStop(0.65, "rgba(129, 140, 248, 0.08)");
  profGradient.addColorStop(1, "rgba(129, 140, 248, 0.0)");

  trendChartInstance = new Chart(ctx, {
    type: "line",
    data: {
      labels: records.map((r) => r.month),
      datasets: [
        {
          label: "Revenue ($)",
          data: records.map((r) => Number(r.revenue || 0)),
          borderColor: "#22d3ee",
          backgroundColor: revGradient,
          borderWidth: 3,
          fill: true,
          tension: 0.42,
          pointRadius: 4,
          pointHoverRadius: 7,
          pointHitRadius: 20,
          pointBackgroundColor: "#0f172a",
          pointBorderColor: "#22d3ee",
          pointBorderWidth: 2.5,
          pointHoverBackgroundColor: "#22d3ee",
          pointHoverBorderColor: "#ffffff",
        },
        {
          label: "Profit ($)",
          data: records.map((r) => Number(r.profit || 0)),
          borderColor: "#818cf8",
          backgroundColor: profGradient,
          borderWidth: 3,
          fill: true,
          tension: 0.42,
          pointRadius: 4,
          pointHoverRadius: 7,
          pointHitRadius: 20,
          pointBackgroundColor: "#0f172a",
          pointBorderColor: "#818cf8",
          pointBorderWidth: 2.5,
          pointHoverBackgroundColor: "#818cf8",
          pointHoverBorderColor: "#ffffff",
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      interaction: { mode: "index", intersect: false },
      plugins: {
        legend: {
          position: "top",
          align: "end",
          labels: {
            color: "#cbd5e1",
            usePointStyle: true,
            pointStyle: "circle",
            boxWidth: 8,
            padding: 18,
            font: { size: 12, weight: "600" },
          },
        },
        tooltip: {
          backgroundColor: "rgba(15, 23, 42, 0.95)",
          titleColor: "#f8fafc",
          bodyColor: "#cbd5e1",
          borderColor: "rgba(56, 189, 248, 0.35)",
          borderWidth: 1,
          padding: 12,
          cornerRadius: 10,
          callbacks: {
            label: (ctxItem) => ` ${ctxItem.dataset.label}: ${formatMoney(ctxItem.parsed.y)}`,
          },
        },
      },
      scales: {
        x: {
          grid: { color: "rgba(148, 163, 184, 0.08)", drawBorder: false },
          ticks: { color: "#94a3b8", font: { size: 12, weight: "500" } },
        },
        y: {
          beginAtZero: true,
          grid: { color: "rgba(148, 163, 184, 0.12)", borderDash: [4, 4], drawBorder: false },
          ticks: {
            color: "#94a3b8",
            font: { size: 11 },
            callback: (val) => `$${Number(val).toLocaleString("en-US")}`,
          },
        },
      },
    },
  });
}

function renderChannelChart(channelMap) {
  const canvas = document.getElementById("channelChart");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");

  if (channelChartInstance) channelChartInstance.destroy();

  const labels = Object.keys(channelMap);
  const values = Object.values(channelMap);
  const totalSum = values.reduce((a, b) => a + b, 0);
  const palette = ["#22d3ee", "#818cf8", "#34d399", "#fbbf24", "#f472b6", "#a78bfa"];

  channelChartInstance = new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: labels.length ? labels : ["No Data"],
      datasets: [
        {
          data: values.length ? values : [1],
          backgroundColor: labels.length ? palette.slice(0, labels.length) : ["#1e293b"],
          borderColor: "#061229",
          borderWidth: 4,
          borderRadius: 8,
          hoverOffset: 10,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "66%",
      plugins: {
        legend: {
          position: "bottom",
          labels: {
            color: "#cbd5e1",
            usePointStyle: true,
            pointStyle: "circle",
            padding: 16,
            font: { size: 12, weight: "500" },
          },
        },
        tooltip: {
          backgroundColor: "rgba(15, 23, 42, 0.95)",
          titleColor: "#f8fafc",
          bodyColor: "#cbd5e1",
          borderColor: "rgba(56, 189, 248, 0.35)",
          borderWidth: 1,
          padding: 12,
          cornerRadius: 10,
          callbacks: {
            label: (ctxItem) => {
              if (!labels.length) return " No records yet";
              const val = ctxItem.parsed;
              const pct = totalSum ? ((val / totalSum) * 100).toFixed(1) : "0.0";
              return ` ${ctxItem.label}: ${formatMoney(val)} (${pct}%)`;
            },
          },
        },
      },
    },
  });
}

function renderTable(records) {
  const countEl = document.getElementById("recordCount");
  if (countEl) {
    countEl.innerText = `${records.length} record${records.length === 1 ? "" : "s"}`;
  }

  const tbody = document.getElementById("dataTable");
  if (!tbody) return;

  if (!records.length) {
    tbody.innerHTML = `
      <tr>
        <td colspan="8" class="py-8 text-center text-slate-400">
          No records found. Click <b>＋ Add Record</b> to create your first entry.
        </td>
      </tr>
    `;
    return;
  }

  tbody.innerHTML = records
    .map(
      (r) => `
      <tr class="hover:bg-slate-800/50 transition-colors">
        <td class="py-3 px-2 font-semibold text-white">${escapeHtml(r.month)}</td>
        <td class="py-3 px-2 text-slate-300">${escapeHtml(r.region)}</td>
        <td class="py-3 px-2 text-slate-200">${escapeHtml(r.channel)}</td>
        <td class="py-3 px-2 font-medium text-cyan-300">${formatMoney(r.revenue)}</td>
        <td class="py-3 px-2 font-medium text-emerald-300">${formatMoney(r.profit)}</td>
        <td class="py-3 px-2 text-slate-300">${Number(r.orders || 0).toLocaleString("en-US")}</td>
        <td class="py-3 px-2">
          <span class="text-xs px-2.5 py-0.5 rounded-full bg-slate-800/90 border border-slate-700 text-cyan-300">
            ${escapeHtml(r.source || "Cloud DB")}
          </span>
        </td>
        <td class="py-3 px-2 text-right whitespace-nowrap">
          <button
            type="button"
            onclick="openEditModal(${r.id})"
            class="px-2.5 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/30 border border-cyan-400/30 text-cyan-300 text-xs font-semibold mr-1.5 transition-colors"
          >
            Edit
          </button>
          <button
            type="button"
            onclick="deleteRecord(${r.id})"
            class="px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/30 border border-rose-400/30 text-rose-300 text-xs font-semibold transition-colors"
          >
            Delete
          </button>
        </td>
      </tr>
    `
    )
    .join("");
}

// 7. Permanent Private User CRUD (Add / Edit / Delete)
function openAddModal() {
  document.getElementById("modalTitle").textContent = "Add New Record";
  document.getElementById("saveRecordBtn").textContent = "Save Record";
  document.getElementById("editRecordId").value = "";
  document.getElementById("recordForm").reset();
  document.getElementById("recordFormMsg").textContent = "";
  document.getElementById("recordModal").classList.remove("hidden");
}

function openEditModal(recordId) {
  const rec = currentRecords.find((r) => r.id === recordId);
  if (!rec) return;

  document.getElementById("modalTitle").textContent = `Edit Record (${rec.month})`;
  document.getElementById("saveRecordBtn").textContent = "Update Record";
  document.getElementById("editRecordId").value = rec.id;
  document.getElementById("recMonth").value = rec.month;
  document.getElementById("recRegion").value = rec.region;
  document.getElementById("recChannel").value = rec.channel;
  document.getElementById("recRevenue").value = rec.revenue;
  document.getElementById("recProfit").value = rec.profit;
  document.getElementById("recOrders").value = rec.orders;
  document.getElementById("recordFormMsg").textContent = "";
  document.getElementById("recordModal").classList.remove("hidden");
}

function closeRecordModal() {
  document.getElementById("recordModal").classList.add("hidden");
}

async function saveRecord(event) {
  event.preventDefault();
  const editId = document.getElementById("editRecordId").value;
  const msgEl = document.getElementById("recordFormMsg");

  const payload = {
    month: document.getElementById("recMonth").value.trim(),
    region: document.getElementById("recRegion").value,
    channel: document.getElementById("recChannel").value.trim(),
    revenue: parseFloat(document.getElementById("recRevenue").value),
    profit: parseFloat(document.getElementById("recProfit").value),
    orders: parseInt(document.getElementById("recOrders").value, 10),
    source: "Manual",
  };

  msgEl.className = "text-xs text-center text-cyan-300";
  msgEl.textContent = editId ? "Updating record..." : "Saving to Neon Cloud DB...";

  const url = editId ? `${API_BASE}/api/records/${editId}` : `${API_BASE}/api/records`;
  const method = editId ? "PUT" : "POST";

  try {
    const res = await fetch(url, {
      method,
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
    });

    if (res.status === 401) {
      handleUnauthorized();
      return;
    }

    const data = await res.json();
    if (!res.ok) {
      msgEl.className = "text-xs text-center text-rose-400";
      msgEl.textContent = data.detail || "Could not save record.";
      return;
    }

    closeRecordModal();
    await loadDashboard();
  } catch {
    msgEl.className = "text-xs text-center text-rose-400";
    msgEl.textContent = "Server error while saving record.";
  }
}

async function deleteRecord(recordId) {
  if (!confirm("Delete this record permanently from your Neon cloud database?")) return;

  try {
    const res = await fetch(`${API_BASE}/api/records/${recordId}`, {
      method: "DELETE",
      headers: authHeaders(),
    });

    if (res.status === 401) {
      handleUnauthorized();
      return;
    }

    const data = await res.json();
    if (!res.ok) {
      alert(data.detail || "Unable to delete record.");
      return;
    }

    await loadDashboard();
  } catch {
    alert("Server error while deleting record.");
  }
}

// 8. Export Report JSON
function exportReport() {
  const blob = new Blob([JSON.stringify(currentRecords, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "AetherIQ_Report.json";
  a.click();
  URL.revokeObjectURL(url);
}

// 9. AI Chat Widget (JWT-Secured so AI reads only the logged-in user's records)
function toggleAIChat() {
  const box = document.getElementById("ai-chat-box");
  if (!box) return;
  if (box.classList.contains("hidden") || box.style.display === "none") {
    box.classList.remove("hidden");
    box.style.display = "block";
  } else {
    box.classList.add("hidden");
    box.style.display = "none";
  }
}

async function sendAIMessage() {
  const input = document.getElementById("ai-chat-input");
  const messages = document.getElementById("ai-chat-messages");
  const text = input.value.trim();
  if (!text) return;

  messages.innerHTML += `
    <div class="self-end bg-cyan-600/80 text-white px-3 py-2 rounded-xl max-w-[85%]">
      ${escapeHtml(text)}
    </div>
  `;
  input.value = "";

  const loadingId = "ai-load-" + Date.now();
  messages.innerHTML += `
    <div id="${loadingId}" class="bg-slate-800/90 border border-slate-700/70 px-3 py-2 rounded-xl text-slate-400">
      Thinking...
    </div>
  `;
  messages.scrollTop = messages.scrollHeight;

  try {
    const res = await fetch(`${API_BASE}/api/ai-chat`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ message: text }),
    });
    const data = await res.json();
    const el = document.getElementById(loadingId);
    if (el) {
      el.className = "bg-slate-800/90 border border-cyan-400/25 px-3 py-2 rounded-xl text-slate-200";
      el.innerText = data.reply || "No response received.";
    }
  } catch {
    const el = document.getElementById(loadingId);
    if (el) {
      el.className = "bg-rose-900/50 border border-rose-500/30 px-3 py-2 rounded-xl text-rose-200";
      el.innerText = "Error connecting to AI assistant.";
    }
  }
  messages.scrollTop = messages.scrollHeight;
}

window.addEventListener("DOMContentLoaded", loadDashboard);

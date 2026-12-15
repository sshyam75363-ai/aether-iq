const API_BASE = window.location.origin;
const token = localStorage.getItem("token");

// Redirect to login if not authenticated
if (!token) window.location.href = "login.html";

// Show Admin button & Plan badge
if (localStorage.getItem("role") === "admin") {
  document.getElementById("adminLink")?.classList.remove("hidden");
}
if (localStorage.getItem("plan") && localStorage.getItem("plan") !== "Free") {
  document.getElementById("planBtn").innerText = `💎 ${localStorage.getItem("plan")} Plan`;
}

const authHeaders = () => ({
  Authorization: `Bearer ${localStorage.getItem("token")}`
});

let currentRecords = [];
let trendChartInstance = null;
let channelChartInstance = null;

// 1. Load data from FastAPI + SQLite Backend
async function loadDashboard() {
  const region = document.getElementById("regionFilter").value;
  const statusEl = document.getElementById("apiStatus");

  try {
    const res = await fetch(`${API_BASE}/api/analytics?region=${region}`, {
      headers: authHeaders()
    });

    if (res.status === 401) {
      logout();
      return;
    }

    const data = await res.json();
    currentRecords = data.records;

    statusEl.innerText = "● FastAPI + SQLite Live (Secured)";
    statusEl.className = "px-3 py-1 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/30";

    renderUI(data.kpis, data.records);
  } catch (err) {
    statusEl.innerText = "● Backend Offline (Run server.py)";
    statusEl.className = "px-3 py-1 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/30";
  }
}

// 2. Upload CSV (Pro / Admin only)
document.getElementById("csvInput").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const formData = new FormData();
  formData.append("file", file);

  const res = await fetch(`${API_BASE}/api/upload-csv`, {
    method: "POST",
    headers: authHeaders(),
    body: formData
  });

  if (res.status === 403) {
    alert("🔒 Free Plan Restriction: Click 'Upgrade to Pro' to unlock CSV Upload!");
    return;
  }
  loadDashboard();
});

// 3. Sync External REST API (Pro / Admin only)
async function syncExternalAPI() {
  const res = await fetch("https://dummyjson.com/products?limit=3");
  const json = await res.json();
  const months = ["Jul", "Aug", "Sep"];

  for (let i = 0; i < json.products.length; i++) {
    const p = json.products[i];
    const rev = Math.round(p.price * p.stock * 10);
    const saveRes = await fetch(`${API_BASE}/api/ingest`, {
      method: "POST",
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({
        month: months[i],
        region: "Global",
        channel: "API Partner",
        revenue: rev,
        profit: Math.round(rev * 0.35),
        orders: p.stock * 3,
        source: "External API"
      })
    });

    if (saveRes.status === 403) {
      alert("🔒 Free Plan Restriction: Click 'Upgrade to Pro' to unlock Live API Sync!");
      return;
    }
  }
  loadDashboard();
}

// 4. Upgrade Subscription Plan
async function upgradeToPro() {
  const res = await fetch(`${API_BASE}/api/subscribe`, {
    method: "POST",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({ plan: "Pro" })
  });
  const data = await res.json();
  localStorage.setItem("token", data.token);
  localStorage.setItem("plan", data.plan);
  alert("🎉 Upgraded to Pro Plan! CSV Upload & Live API Sync unlocked.");
  location.reload();
}

// 5. Logout
function logout() {
  localStorage.clear();
  window.location.href = "login.html";
}

// 6. Render KPIs, Insights, Charts & Table
function renderUI(kpis, records) {
  document.getElementById("kpi-revenue").innerText = `$${kpis.total_revenue.toLocaleString()}`;
  document.getElementById("kpi-profit").innerText = `$${kpis.total_profit.toLocaleString()}`;
  document.getElementById("kpi-margin").innerText = `Profit Margin: ${kpis.profit_margin}%`;
  document.getElementById("kpi-orders").innerText = kpis.total_orders.toLocaleString();
  document.getElementById("kpi-aov").innerText = `Avg Order Value: $${kpis.avg_order_value}`;

  const channelMap = {};
  records.forEach(r => channelMap[r.channel] = (channelMap[r.channel] || 0) + r.revenue);
  const topChannel = Object.entries(channelMap).sort((a, b) => b[1] - a[1])[0] || ["N/A", 0];
  document.getElementById("kpi-top").innerText = topChannel[0];

  const peak = records.reduce((max, r) => r.revenue > max.revenue ? r : max, records[0] || { month: "-", revenue: 0, source: "-" });
  const insights = [
    `Peak revenue recorded in <b>${peak.month}</b> at <b>$${peak.revenue.toLocaleString()}</b> (Source: ${peak.source}).`,
    `<b>${topChannel[0]}</b> is the #1 channel, driving <b>${kpis.total_revenue ? ((topChannel[1] / kpis.total_revenue) * 100).toFixed(1) : 0}%</b> of total sales.`,
    kpis.profit_margin >= 30
      ? `Strong net margin of <b>${kpis.profit_margin}%</b> indicates healthy scaling potential.`
      : `Net margin is <b>${kpis.profit_margin}%</b>—review channel acquisition costs.`
  ];
  document.getElementById("insightsList").innerHTML = insights.map(i => `<li>${i}</li>`).join("");

  if (trendChartInstance) trendChartInstance.destroy();
  trendChartInstance = new Chart(document.getElementById("trendChart"), {
    type: "line",
    data: {
      labels: records.map(r => r.month),
      datasets: [
        { label: "Revenue ($)", data: records.map(r => r.revenue), borderColor: "#22d3ee", backgroundColor: "rgba(34,211,238,0.12)", fill: true, tension: 0.35 , pointRadius: 4, pointHoverRadius: 7, pointHitRadius: 20},
        { label: "Profit ($)", data: records.map(r => r.profit), borderColor: "#818cf8", backgroundColor: "rgba(129,140,248,0.12)", fill: true, tension: 0.35 , pointRadius: 4, pointHoverRadius: 7, pointHitRadius: 20 }
      ]
    },
    options: { plugins: { legend: { labels: { color: "#cbd5e1" } } }, scales: { x: { ticks: { color: "#94a3b8" } }, y: { ticks: { color: "#94a3b8" } } }, interaction: { mode: "index", intersect: false } }
  });

  if (channelChartInstance) channelChartInstance.destroy();
  channelChartInstance = new Chart(document.getElementById("channelChart"), {
    type: "doughnut",
    data: {
      labels: Object.keys(channelMap),
      datasets: [{ data: Object.values(channelMap), backgroundColor: ["#22d3ee", "#818cf8", "#34d399", "#fbbf24", "#f472b6"], borderWidth: 0 }]
    },
    options: { plugins: { legend: { position: "bottom", labels: { color: "#cbd5e1" } } } }
  });
 
  document.getElementById("recordCount").innerText = `${records.length} records`;
  document.getElementById("dataTable").innerHTML = records.map(r => `
    <tr class="hover:bg-slate-800/50">
      <td class="py-2.5 font-medium">${r.month}</td>
      <td class="py-2.5">${r.region}</td>
      <td class="py-2.5">${r.channel}</td>
      <td class="py-2.5 text-cyan-300">$${r.revenue.toLocaleString()}</td>
      <td class="py-2.5 text-emerald-300">$${r.profit.toLocaleString()}</td>
      <td class="py-2.5">${r.orders}</td>
      <td class="py-2.5"><span class="text-xs px-2 py-0.5 rounded bg-slate-700">${r.source}</span></td>
    </tr>
  `).join("");
}

function exportReport() {
  const blob = new Blob([JSON.stringify(currentRecords, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "AetherIQ_Report.json";
  a.click();
}

loadDashboard();
function toggleAIChat() {
  const box = document.getElementById("ai-chat-box");
  box.style.display = box.style.display === "none" ? "block" : "none";
}

async function sendAIMessage() {
  const input = document.getElementById("ai-chat-input");
  const messages = document.getElementById("ai-chat-messages");
  const text = input.value.trim();
  if (!text) return;

  messages.innerHTML += `<div style="align-self:flex-end; background:#2563eb; color:#fff; padding:8px 10px; border-radius:8px; max-width:85%;">${text}</div>`;
  input.value = "";
  const loadingId = "ai-load-" + Date.now();
  messages.innerHTML += `<div id="${loadingId}" style="background:#1e293b; color:#94a3b8; padding:8px 10px; border-radius:8px;">Thinking...</div>`;
  messages.scrollTop = messages.scrollHeight;

  try {
    const res = await fetch("/api/ai-chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: text })
    });
    const data = await res.json();
    document.getElementById(loadingId).innerText = data.reply || "No response received.";
  } catch (err) {
    document.getElementById(loadingId).innerText = "Error connecting to AI assistant.";
  }
  messages.scrollTop = messages.scrollHeight;
}

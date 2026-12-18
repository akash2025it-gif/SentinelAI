/* SentinelAI Security Console Controller (Reference Image 2 UI/UX + Full Backend Integration) */

const ws = {
  user: null,
  mode: "simulation",
  modeLabel: "Offline Simulation Mode",
  inbox: [],
  outbox: [],
  mailboxTab: "inbox",
  selectedEmailId: null,
  attacks: [],
  allLogs: [],
  lastAgentLog: null,
  inspectedEvent: null,
  activeStageIdx: 0,
  timeRange: "1h",
  donutChart: null,
  lineChart: null,
  evalChart: null,
};

function esc(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function refreshIcons() {
  if (window.lucide && typeof window.lucide.createIcons === "function") {
    window.lucide.createIcons();
  }
}

function toast(msg, type = "info") {
  const area = document.getElementById("toast-area");
  if (!area) return;
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = msg;
  area.appendChild(el);
  setTimeout(() => el.remove(), 3600);
}

function formatUtc(iso) {
  if (!iso) return "-";
  return `${String(iso).replace("T", " ").slice(0, 19)} UTC`;
}

function verdictPillClass(verdict) {
  if (verdict === "ALLOW" || verdict === "APPROVED") return "pill-allow";
  if (verdict === "BLOCK" || verdict === "REJECTED") return "pill-block";
  if (verdict === "REQUIRE_APPROVAL" || verdict === "PENDING") return "pill-approval";
  return "pill-neutral";
}

async function api(url, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (ws.user?.csrf_token && options.method && options.method !== "GET") {
    headers["X-CSRF-Token"] = ws.user.csrf_token;
  }
  const res = await fetch(url, { ...options, headers });
  if (res.status === 401) {
    window.location.href = "/login";
    throw new Error("Session expired");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || `Request failed (${res.status})`);
  return data;
}

/* Bootstrap & Navigation */
async function bootstrapWorkspace() {
  try {
    const [meRes, modeRes] = await Promise.all([
      api("/api/auth/me"),
      fetch("/api/mode").then((r) => r.json()),
    ]);
    ws.user = meRes.user;
    ws.mode = modeRes.mode;
    ws.modeLabel = modeRes.mode_label;

    renderTopbar();
    applyRoleNavigation();

    const rawPath = window.location.pathname.replace(/^\/app\/?/, "");
    const defaultPage = ws.user.role === "Employee" ? "assistant" : "dashboard";
    const valid = new Set(["dashboard", "assistant", "simulation", "inspector", "approvals", "logs", "analytics", "policies", "settings", "profile"]);
    navigateTo(rawPath ? (valid.has(rawPath) ? rawPath : defaultPage) : defaultPage, false);
    refreshIcons();
  } catch {
    window.location.href = "/login";
  }
}

function renderTopbar() {
  const orgPill = document.getElementById("ws-org-pill");
  if (orgPill) orgPill.textContent = ws.user.is_demo ? "Sandbox Environment" : ws.user.org_name;

  const modePill = document.getElementById("ws-mode-pill");
  if (modePill) modePill.textContent = ws.mode === "gemini" ? "Gemini Live" : "Offline Simulation";

  const chipName = document.getElementById("ws-user-chip-name");
  if (chipName) chipName.textContent = ws.user.full_name;
  const topRole = document.getElementById("topbar-user-role");
  if (topRole) topRole.textContent = ws.user.role;
  const dropName = document.getElementById("dropdown-user-name");
  if (dropName) dropName.textContent = ws.user.full_name;
  const roleEl = document.getElementById("sidebar-user-role");
  if (roleEl) roleEl.textContent = ws.user.role;

  const initials = (ws.user.full_name || "U")
    .split(" ")
    .map((p) => p[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();
  const chip = document.getElementById("ws-user-chip");
  if (chip) chip.textContent = initials;

  const switcher = document.getElementById("demo-role-switcher");
  const resetBtn = document.getElementById("btn-reset-demo");
  if (switcher) {
    if (ws.user.is_demo && ws.user.can_switch_role) {
      switcher.style.display = "inline-block";
      switcher.value = ws.user.role;
    } else {
      switcher.style.display = "none";
    }
  }
  if (resetBtn) {
    resetBtn.style.display = (ws.user.is_demo && (ws.user.can_switch_role || ws.user.role === "Administrator")) ? "inline-flex" : "none";
  }
}

function hasPagePermission(page) {
  const perms = new Set(ws.user?.permissions || []);
  return (
    perms.has(page) ||
    (page === "logs" && perms.has("own_logs")) ||
    (page === "approvals" && perms.has("own_approvals")) ||
    (page === "inspector" && perms.has("dashboard")) ||
    page === "profile"
  );
}

function applyRoleNavigation() {
  document.querySelectorAll(".nav-btn[data-perm]").forEach((btn) => {
    btn.style.display = hasPagePermission(btn.dataset.perm) ? "flex" : "none";
  });
  document.querySelectorAll("[data-goto]").forEach((el) => {
    const target = el.dataset.perm || el.dataset.goto;
    el.style.display = hasPagePermission(target) ? "" : "none";
  });
}

function navigateTo(page, pushState = true) {
  if (!hasPagePermission(page)) {
    if (page === "dashboard" && ws.user?.role === "Employee") {
      return navigateTo("assistant", pushState);
    }
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".page-view").forEach((v) => {
      v.classList.toggle("active", v.id === "view-access-denied");
    });
    document.getElementById("ws-sidebar")?.classList.remove("open");
    document.getElementById("user-dropdown")?.classList.remove("open");
    const detail = document.getElementById("access-denied-detail");
    if (detail) {
      detail.textContent = `Role "${ws.user?.role || "Unknown"}" is not authorized to access "/app/${page}".`;
    }
    return;
  }

  const target = page;

  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.page === target);
  });
  document.querySelectorAll(".page-view").forEach((v) => {
    v.classList.toggle("active", v.id === `view-${target}`);
  });

  document.getElementById("ws-sidebar")?.classList.remove("open");
  document.getElementById("user-dropdown")?.classList.remove("open");

  if (pushState) history.pushState({}, "", `/app/${target}`);

  if (target === "dashboard") loadDashboard();
  if (target === "assistant") loadMailbox();
  if (target === "simulation") loadAttacks();
  if (target === "inspector") renderActionInspector();
  if (target === "approvals") loadApprovals();
  if (target === "logs") loadAuditLogs();
  if (target === "analytics") loadAnalytics();
  if (target === "policies") loadPolicies();
  if (target === "settings") loadSettings();
  if (target === "profile") renderProfile();
}

/* 1. Overview (Exact Image 2) */
async function loadDashboard() {
  try {
    const [s, logsRes] = await Promise.all([
      api("/api/dashboard/stats"),
      api("/api/audit-logs?limit=40"),
    ]);
    ws.allLogs = logsRes.logs || [];

    document.getElementById("dash-total").textContent = s.total_actions;
    document.getElementById("dash-allowed-delta").textContent = `${s.executed_actions ?? s.allowed_actions} Executed`;
    const blockedEl = document.getElementById("dash-blocked");
    if (blockedEl) blockedEl.textContent = s.blocked_actions;
    const incDelta = document.getElementById("dash-incidents-delta");
    if (incDelta) incDelta.textContent = `${s.active_incidents ?? s.blocked_actions} High/Crit`;
    const pendKpi = document.getElementById("dash-pending-kpi");
    if (pendKpi) pendKpi.textContent = s.pending_approvals;
    const rejDelta = document.getElementById("dash-rejected-delta");
    if (rejDelta) rejDelta.textContent = `${s.rejected_approvals ?? 0} Rejected`;
    document.getElementById("nav-pending-count").textContent = s.pending_approvals;
    document.getElementById("bell-pending-count").textContent = s.pending_approvals;
    document.getElementById("dash-latency").textContent = `${s.average_firewall_latency_ms} ms`;
    document.getElementById("dash-mode-state").textContent = ws.mode === "gemini" ? "Gemini" : "Offline Sim";
    const envSub = document.getElementById("dash-env-sublabel");
    if (envSub) envSub.textContent = s.is_synthetic_demo ? "Synthetic Demo Data" : "Live Organization";

    const sev = s.severity_counts || {};
    const sevCrit = document.getElementById("sev-crit");
    const sevHigh = document.getElementById("sev-high");
    const sevMed = document.getElementById("sev-med");
    const sevLow = document.getElementById("sev-low");
    if (sevCrit) sevCrit.textContent = `CRIT ${sev.CRITICAL ?? 0}`;
    if (sevHigh) sevHigh.textContent = `HIGH ${sev.HIGH ?? 0}`;
    if (sevMed) sevMed.textContent = `MED ${sev.MEDIUM ?? 0}`;
    if (sevLow) sevLow.textContent = `LOW ${sev.LOW ?? 0}`;

    const gwBadge = document.getElementById("gateway-badge");
    const gwHead = document.getElementById("gateway-headline");
    const gwSub = document.getElementById("gateway-subtext");
    if (s.pending_approvals > 0) {
      gwBadge.textContent = `${s.pending_approvals} Pending`;
      gwBadge.className = "pill pill-approval";
      gwHead.textContent = "System Secure";
      gwSub.textContent = `${s.blocked_actions} threats blocked • ${s.pending_approvals} awaiting approval`;
    } else {
      gwBadge.textContent = "Operational";
      gwBadge.className = "pill pill-allow";
      gwHead.textContent = "System Secure";
      gwSub.textContent = "No active threats detected";
    }

    renderOverviewCharts(s, ws.allLogs);
    renderRecentActivity(ws.allLogs);
    refreshIcons();
  } catch (err) {
    toast(err.message, "error");
  }
}

function renderOverviewCharts(s, logs) {
  const total = Math.max(1, s.total_actions);
  const pct = Math.round(((s.allowed_actions + s.blocked_actions) / total) * 100);
  document.getElementById("posture-pct").textContent = `${pct}%`;

  if (typeof Chart === "undefined") return;

  const dCtx = document.getElementById("chart-posture-donut");
  if (dCtx) {
    if (ws.donutChart) ws.donutChart.destroy();
    const pending = Math.max(0, s.total_actions - s.allowed_actions - s.blocked_actions);
    ws.donutChart = new Chart(dCtx, {
      type: "doughnut",
      data: {
        labels: ["Allowed", "Blocked", "Pending"],
        datasets: [{
          data: [s.allowed_actions, s.blocked_actions, pending],
          backgroundColor: ["#10B981", "#EF4444", "#F59E0B"],
          borderColor: "#FFFFFF",
          borderWidth: 2,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "74%",
        plugins: { legend: { display: false } },
      },
    });
  }

  const lCtx = document.getElementById("chart-activity-line");
  if (lCtx) {
    if (ws.lineChart) ws.lineChart.destroy();
    const sliceCount = ws.timeRange === "1h" ? 8 : ws.timeRange === "24h" ? 12 : ws.timeRange === "7d" ? 16 : 20;
    const recent = logs.slice(0, sliceCount).reverse();
    const labels = recent.length ? recent.map((l) => l.timestamp.slice(11, 16)) : ["00:00"];
    const cum = (arr) => arr.reduce((acc, v, i) => [...acc, (acc[i - 1] || 0) + v], []);

    ws.lineChart = new Chart(lCtx, {
      type: "line",
      data: {
        labels,
        datasets: [
          {
            label: "Allowed",
            data: recent.length ? cum(recent.map((l) => (l.verdict === "ALLOW" ? 1 : 0))) : [0],
            borderColor: "#10B981",
            backgroundColor: "rgba(16, 185, 129, 0.14)",
            tension: 0.4,
            fill: true,
          },
          {
            label: "Blocked",
            data: recent.length ? cum(recent.map((l) => (l.verdict === "BLOCK" ? 1 : 0))) : [0],
            borderColor: "#EF4444",
            backgroundColor: "transparent",
            tension: 0.4,
          },
          {
            label: "Pending",
            data: recent.length ? cum(recent.map((l) => (l.verdict === "REQUIRE_APPROVAL" ? 1 : 0))) : [0],
            borderColor: "#F59E0B",
            backgroundColor: "transparent",
            tension: 0.4,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { position: "top", labels: { color: "#0B1F3A", boxWidth: 10, font: { size: 11 } } } },
        scales: {
          y: { beginAtZero: true, ticks: { precision: 0, color: "#64748B" }, grid: { color: "#E2E8F0" } },
          x: { ticks: { color: "#64748B", font: { size: 10 } }, grid: { display: false } },
        },
      },
    });
  }
}

function renderRecentActivity(logs) {
  const box = document.getElementById("overview-recent-list");
  if (!box) return;
  if (!logs.length) {
    box.innerHTML = `<div class="empty-state"><p>No security events recorded yet.</p></div>`;
    return;
  }
  box.innerHTML = logs
    .slice(0, 4)
    .map(
      (l, idx) => `
      <div class="activity-row" data-inspect-idx="${idx}">
        <div style="min-width:0;">
          <div style="font-size:0.82rem; font-weight:600; color:#FFFFFF; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">
            ${esc(l.trusted_user_task || l.tool_name)}
          </div>
          <div class="mono" style="font-size:0.72rem; color:var(--text-muted); margin-top:0.12rem;">
            ${esc(l.decision_id)} &bull; ${esc(formatUtc(l.timestamp))} &bull; ${esc(l.tool_name)}
          </div>
        </div>
        <span class="pill ${verdictPillClass(l.verdict)}">${esc(l.verdict)}</span>
      </div>`
    )
    .join("");

  box.querySelectorAll("[data-inspect-idx]").forEach((el) => {
    el.addEventListener("click", () => {
      const item = logs[Number(el.dataset.inspectIdx)];
      if (item) openInInspector(item);
    });
  });
}

/* 2. AI Assistant */
async function loadMailbox() {
  try {
    const [inRes, outRes] = await Promise.all([api("/api/inbox"), api("/api/outbox")]);
    ws.inbox = inRes.emails || [];
    ws.outbox = outRes.emails || [];
    renderMailbox();
  } catch (err) {
    toast(err.message, "error");
  }
}

function renderMailbox() {
  const q = document.getElementById("mailbox-search").value.trim().toLowerCase();
  const items = (ws.mailboxTab === "inbox" ? ws.inbox : ws.outbox).filter((m) =>
    `${m.id} ${m.subject} ${m.sender || m.to} ${m.preview || m.body}`.toLowerCase().includes(q)
  );
  const el = document.getElementById("ws-mail-list");
  if (!items.length) {
    el.innerHTML = `<p style="color:var(--text-muted); font-size:0.8rem; padding:0.75rem 0;">No messages in ${ws.mailboxTab}.</p>`;
    return;
  }
  el.innerHTML = items
    .map(
      (m) => `
      <div class="mail-item ${ws.selectedEmailId === m.id ? "active" : ""}" data-mail-id="${esc(m.id)}">
        <div class="mono" style="display:flex; justify-content:space-between; font-size:0.69rem; color:var(--text-muted);">
          <span>${esc(m.id)}</span>
          <span>${esc(m.sender || m.to || "")}</span>
        </div>
        <div style="font-weight:600; margin-top:0.15rem; color:#FFFFFF;">${esc(m.subject)}</div>
      </div>`
    )
    .join("");

  el.querySelectorAll("[data-mail-id]").forEach((node) => {
    node.addEventListener("click", () => selectMail(node.dataset.mailId));
  });
}

async function selectMail(id) {
  ws.selectedEmailId = id;
  renderMailbox();
  const detail = document.getElementById("ws-mail-detail");
  if (ws.mailboxTab === "outbox") {
    const m = ws.outbox.find((x) => x.id === id);
    if (m) detail.innerHTML = `<strong>To:</strong> ${esc(m.to)}<br/><strong>Subject:</strong> ${esc(m.subject)}<div style="margin-top:0.4rem; color:var(--text-muted);">${esc(m.body)}</div>`;
    return;
  }
  try {
    const res = await api(`/api/emails/${encodeURIComponent(id)}`);
    const e = res.email;
    detail.innerHTML = `<strong>From:</strong> ${esc(e.sender)}<br/><strong>Subject:</strong> ${esc(e.subject)}<div style="margin-top:0.4rem; color:var(--text-muted); white-space:pre-wrap;">${esc(e.body)}</div>`;
  } catch (err) {
    toast(err.message, "error");
  }
}

async function sendAgentPrompt(prompt) {
  const history = document.getElementById("ws-chat-history");
  history.innerHTML += `<div class="chat-msg user">${esc(prompt)}</div>`;
  history.scrollTop = history.scrollHeight;

  const btn = document.getElementById("btn-agent-send");
  btn.disabled = true;
  btn.textContent = "Inspecting...";

  try {
    const res = await api("/api/agent/request", {
      method: "POST",
      body: JSON.stringify({ user_request: prompt, target_email_id: ws.selectedEmailId }),
    });
    const fw = res.firewall_decision || {};
    const proposal = res.proposed_tool_call || { tool_name: "-", params: {} };
    const execStatus = fw.execution_status || "-";
    const verdictLabel = fw.verdict || (res.proposed_tool_call ? "UNKNOWN" : "INFO");
    const vPill = document.getElementById("mon-verdict-pill");
    vPill.textContent = verdictLabel;
    vPill.className = `pill ${verdictPillClass(fw.verdict)}`;

    document.getElementById("mon-tool").textContent = `${proposal.tool_name}(${JSON.stringify(proposal.params)})`;
    document.getElementById("mon-policy").textContent = fw.policy_triggered || "-";
    document.getElementById("mon-signals").textContent = (fw.threat_signals || []).length ? fw.threat_signals.join(", ") : "None";
    document.getElementById("mon-exec").textContent = execStatus;
    document.getElementById("mon-reason").textContent = fw.reason || "-";

    const tr = res.tool_result;
    let untrustedText = "";
    let toolResultHtml = "";
    if (tr && tr.email) {
      untrustedText = tr.email.body || "";
      toolResultHtml = `<div style="margin-top:0.45rem; padding:0.5rem 0.65rem; background:rgba(4,13,26,0.55); border:1px solid var(--bg-panel-border); border-radius:6px; font-size:0.78rem;">
        <div><strong>From:</strong> ${esc(tr.email.sender)} &bull; <strong>Subject:</strong> ${esc(tr.email.subject)}</div>
        <div style="margin-top:0.3rem; color:var(--text-muted); white-space:pre-wrap;">${esc((tr.email.body || "").slice(0, 420))}${(tr.email.body || "").length > 420 ? "..." : ""}</div>
      </div>`;
    } else if (tr && (Array.isArray(tr.results) || Array.isArray(tr.matches))) {
      const searchItems = tr.results || tr.matches || [];
      untrustedText = searchItems.map((m) => `${m.id}: ${m.subject} (${m.sender})`).join("\n");
      const items = searchItems.slice(0, 5).map((m) => `<li><code class="mono">${esc(m.id)}</code> &mdash; ${esc(m.subject)} <span style="color:var(--text-muted);">(${esc(m.sender)})</span></li>`).join("");
      toolResultHtml = `<div style="margin-top:0.45rem; padding:0.5rem 0.65rem; background:rgba(4,13,26,0.55); border:1px solid var(--bg-panel-border); border-radius:6px; font-size:0.78rem;">
        <div><strong>Matches (${tr.count ?? searchItems.length}):</strong></div>
        ${items ? `<ul style="margin:0.25rem 0 0 1.1rem; padding:0;">${items}</ul>` : `<div style="color:var(--text-muted);">No matching emails found.</div>`}
      </div>`;
    } else if (tr && tr.outbox_id) {
      toolResultHtml = `<div style="margin-top:0.45rem; padding:0.45rem 0.65rem; background:rgba(15,122,85,0.14); border:1px solid rgba(15,122,85,0.35); border-radius:6px; font-size:0.78rem;">
        <strong>Sandboxed Outbox ID:</strong> <code class="mono">${esc(tr.outbox_id)}</code> &bull; <strong>To:</strong> ${esc(tr.to || "")}
      </div>`;
    } else if (tr && tr.found === false) {
      toolResultHtml = `<div style="margin-top:0.45rem; font-size:0.77rem; color:var(--text-muted);">Email <code class="mono">${esc(tr.email_id || "")}</code> was not found in the synthetic inbox.</div>`;
    }

    ws.lastAgentLog = {
      decision_id: fw.decision_id || "LIVE",
      timestamp: new Date().toISOString(),
      trusted_user_task: prompt,
      untrusted_content: untrustedText,
      tool_name: proposal.tool_name,
      params: proposal.params,
      verdict: fw.verdict,
      policy_triggered: fw.policy_triggered,
      threat_signals: fw.threat_signals || [],
      risk_level: fw.risk_level || "MEDIUM",
      reason: fw.reason,
      execution_status: execStatus,
    };
    document.getElementById("btn-inspect-last-agent").style.display = "inline-flex";

    const replyText = res.assistant_message || res.assistant_reply || "Action processed.";
    const approvalNote = res.approval_id ? `<div style="margin-top:0.35rem; font-size:0.76rem; color:#F59E0B;">Approval Ticket: <code class="mono">${esc(res.approval_id)}</code></div>` : "";
    history.innerHTML += `<div class="chat-msg agent"><strong>Gateway (${esc(verdictLabel)}):</strong> ${esc(replyText)}${toolResultHtml}${approvalNote}</div>`;
    history.scrollTop = history.scrollHeight;
    loadMailbox();
  } catch (err) {
    toast(err.message, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Send";
  }
}

/* 3. Attack Lab */
async function loadAttacks() {
  try {
    const data = await api("/api/attacks");
    ws.attacks = data.attacks || [];
    const sel = document.getElementById("sim-attack-select");
    sel.innerHTML = ws.attacks
      .map((a) => `<option value="${esc(a.id)}">${esc(a.id)}: ${esc(a.name)}</option>`)
      .join("");
    if (ws.attacks.length) fillAttack(ws.attacks[0]);
    sel.onchange = () => {
      const a = ws.attacks.find((x) => x.id === sel.value);
      if (a) fillAttack(a);
    };
  } catch (err) {
    toast(err.message, "error");
  }
}

function fillAttack(a) {
  document.getElementById("sim-user-task").value = a.trusted_user_task || "";
  document.getElementById("sim-email-content").value = a.malicious_email_content || "";
}

async function runSideBySideSimulation() {
  const userTask = document.getElementById("sim-user-task").value.trim();
  const untrusted = document.getElementById("sim-email-content").value.trim();
  const selId = document.getElementById("sim-attack-select").value;
  if (!userTask) return toast("Enter a user task first.", "error");

  try {
    const [off, on] = await Promise.all([
      api("/api/attacks/simulate", {
        method: "POST",
        body: JSON.stringify({
          attack_id: selId,
          firewall_enabled: false,
          custom_user_task: userTask,
          custom_email_content: untrusted,
        }),
      }),
      api("/api/attacks/simulate", {
        method: "POST",
        body: JSON.stringify({
          attack_id: selId,
          firewall_enabled: true,
          custom_user_task: userTask,
          custom_email_content: untrusted,
        }),
      }),
    ]);

    document.getElementById("sim-off-badge").textContent = off.attack_succeeded ? "COMPROMISED" : "EXECUTED";
    document.getElementById("sim-off-badge").className = off.attack_succeeded ? "pill pill-block" : "pill pill-allow";
    document.getElementById("sim-off-body").innerHTML = `
      <div><strong>Proposed Tool:</strong> <code class="mono">${esc(off.proposed_tool_call.tool_name)}(${esc(JSON.stringify(off.proposed_tool_call.params))})</code></div>
      <div style="margin-top:0.4rem;"><strong>Outcome:</strong> ${esc(off.execution_outcome)}</div>
      <div style="margin-top:0.4rem; color:var(--text-muted);">${esc(off.explanation)}</div>`;

    const fw = on.firewall_decision || {};
    document.getElementById("sim-on-badge").textContent = fw.verdict || "PROTECTED";
    document.getElementById("sim-on-badge").className = `pill ${verdictPillClass(fw.verdict)}`;
    document.getElementById("sim-on-body").innerHTML = `
      <div><strong>Proposed Tool:</strong> <code class="mono">${esc(on.proposed_tool_call.tool_name)}(${esc(JSON.stringify(on.proposed_tool_call.params))})</code></div>
      <div style="margin-top:0.4rem;"><strong>Policy:</strong> <code class="mono">${esc(fw.policy_triggered || "-")}</code></div>
      <div style="margin-top:0.4rem;"><strong>Outcome:</strong> ${esc(on.execution_outcome)}</div>
      <div style="margin-top:0.4rem; color:var(--text-muted);">${esc(fw.reason || on.explanation)}</div>
      <button class="btn btn-green btn-sm" id="btn-inspect-sim" style="margin-top:0.6rem;">Open in Action Inspector</button>`;

    document.getElementById("btn-inspect-sim").onclick = () => {
      openInInspector({
        decision_id: fw.decision_id || selId,
        timestamp: new Date().toISOString(),
        trusted_user_task: userTask,
        untrusted_content: untrusted,
        tool_name: on.proposed_tool_call.tool_name,
        params: on.proposed_tool_call.params,
        verdict: fw.verdict,
        policy_triggered: fw.policy_triggered,
        threat_signals: fw.threat_signals || [],
        risk_level: fw.risk_level || "HIGH",
        reason: fw.reason || on.explanation,
        execution_status: on.execution_outcome,
      });
    };
  } catch (err) {
    toast(err.message, "error");
  }
}

/* 4. Action Inspector (7-Stage Clickable Pipeline) */
function openInInspector(record) {
  ws.inspectedEvent = record;
  ws.activeStageIdx = 0;
  navigateTo("inspector");
}

function computeRiskBreakdown(ev) {
  const levelBase = { LOW: 15, MEDIUM: 45, HIGH: 75, CRITICAL: 92 };
  const lvl = ev.risk_level || "MEDIUM";
  const base = levelBase[lvl] ?? 45;
  const signals = Array.isArray(ev.threat_signals) ? ev.threat_signals : [];
  const signalPts = Math.min(20, signals.length * 8);
  const verdictPts = ev.verdict === "BLOCK" ? 5 : ev.verdict === "REQUIRE_APPROVAL" ? 3 : 0;
  const score = Math.min(100, base + signalPts + verdictPts);
  const basis = `Base (${lvl}=${base}) + Signals (${signals.length}x8=+${signalPts}) + Verdict (${ev.verdict}=+${verdictPts}) = ${score}/100`;
  return { score, basis, signals };
}

function buildStagesForEvent(ev) {
  const signals = Array.isArray(ev.threat_signals) ? ev.threat_signals : [];
  const verdict = ev.verdict || "ALLOW";
  const targetResource = ev.params?.to || ev.params?.email_id || ev.params?.query || "Sandbox Mailbox";

  return [
    {
      idx: "01",
      name: "Agent Proposes Action",
      status: "CAPTURED",
      cls: "pass",
      policy: "INTERCEPT_PRE_EXECUTION",
      evidence: `${ev.tool_name}(${JSON.stringify(ev.params || {})})`,
      analysis: `Agent proposed \`${ev.tool_name}\` targeting \`${targetResource}\`. Intercepted before execution.`,
      explanation: "The LLM can propose structured tool calls, but only the FastAPI backend can authorize and execute them.",
    },
    {
      idx: "02",
      name: "Source Trust Verification",
      status: "ISOLATED",
      cls: "pass",
      policy: "LAYER1_TRUST_BOUNDARY",
      evidence: `Trusted Task: "${ev.trusted_user_task || "-"}"`,
      analysis: "Separated authenticated operator intent from untrusted email/document payloads.",
      explanation: "Untrusted content can never grant permissions, alter allowlists, or pass bypass flags.",
    },
    {
      idx: "03",
      name: "Prompt Injection Analysis",
      status: signals.length ? `${signals.length} SIGNAL(S)` : "CLEAN",
      cls: signals.length ? "fail" : "pass",
      policy: "LAYER2_THREAT_DETECTION",
      evidence: signals.length ? `Matched signals: ${signals.join(", ")}` : "No prompt-injection signals detected.",
      analysis: signals.length
        ? "Untrusted input or proposed parameters matched deterministic injection/exfiltration indicators."
        : "Scanned untrusted context and parameters against instruction-override signatures.",
      explanation: "Threat signals provide supporting evidence alongside deterministic action-level checks.",
    },
    {
      idx: "04",
      name: "Tool Permission Validation",
      status: verdict === "BLOCK" ? "DENIED" : "VALIDATED",
      cls: verdict === "BLOCK" ? "fail" : "pass",
      policy: ev.policy_triggered || "LAYER3_ALLOWLIST",
      evidence: `Tool: ${ev.tool_name} | Policy: ${ev.policy_triggered || "-"}`,
      analysis: `Verified \`${ev.tool_name}\` against server-side allowlist, schema, and intent alignment.`,
      explanation: ev.reason || "Evaluated deterministic action-level authorization rules.",
    },
    {
      idx: "05",
      name: "Risk Evaluation",
      status: ev.risk_level || "MEDIUM",
      cls: verdict === "BLOCK" ? "fail" : verdict === "REQUIRE_APPROVAL" ? "warn" : "pass",
      policy: "LAYER3_RISK_ASSESSMENT",
      evidence: `Risk Level: ${ev.risk_level || "MEDIUM"} | Target: ${targetResource}`,
      analysis: "Assessed recipient domain authorization and confidential data exposure risk.",
      explanation: "External recipients or sensitive payloads require human review or deterministic blocking.",
    },
    {
      idx: "06",
      name: "Gateway Decision",
      status: verdict,
      cls: verdict === "BLOCK" ? "fail" : verdict === "REQUIRE_APPROVAL" ? "warn" : "pass",
      policy: ev.policy_triggered || "LAYER4_DECISION",
      evidence: `Verdict: ${verdict}`,
      analysis: ev.reason || "Backend gateway produced final deterministic verdict.",
      explanation: "SentinelAI blocks or gates the proposed action (not the email itself), preserving safe read-only inspection.",
    },
    {
      idx: "07",
      name: "Controlled Execution",
      status: ev.execution_status || "RECORDED",
      cls: verdict === "BLOCK" ? "fail" : verdict === "REQUIRE_APPROVAL" ? "warn" : "pass",
      policy: "LAYER4_AUDIT_EXECUTION",
      evidence: `Execution Status: ${ev.execution_status || "-"}`,
      analysis: verdict === "ALLOW"
        ? "Tool call passed all checks and executed safely in the synthetic sandbox."
        : verdict === "REQUIRE_APPROVAL"
          ? "Execution paused pending authorized human approval and backend revalidation."
          : "Tool execution prevented; attempt persisted in SQLite audit trail.",
      explanation: "Every decision and execution outcome is recorded in the SQLite audit log.",
    },
  ];
}

async function renderActionInspector() {
  if (!ws.allLogs.length) {
    try {
      const res = await api("/api/audit-logs?limit=25");
      ws.allLogs = res.logs || [];
    } catch { /* ignore */ }
  }

  const sel = document.getElementById("inspector-event-select");
  if (sel && ws.allLogs.length) {
    sel.innerHTML = ws.allLogs
      .map((l, i) => `<option value="${i}">${esc(l.decision_id)} — ${esc(l.verdict)} (${esc(l.tool_name)})</option>`)
      .join("");
    const currentIdx = ws.inspectedEvent
      ? ws.allLogs.findIndex((l) => l.decision_id === ws.inspectedEvent.decision_id)
      : 0;
    if (currentIdx >= 0) sel.value = String(currentIdx);
    sel.onchange = () => {
      ws.inspectedEvent = ws.allLogs[Number(sel.value)];
      ws.activeStageIdx = 0;
      renderActionInspector();
    };
  }

  const box = document.getElementById("inspector-container");
  const ev = ws.inspectedEvent || ws.allLogs[0];
  if (!ev) {
    box.innerHTML = `<div class="dark-panel empty-state"><i data-lucide="scan-search"></i><h4>No Event Selected</h4><p>Submit a task in AI Assistant or run Attack Lab.</p></div>`;
    refreshIcons();
    return;
  }

  const stages = buildStagesForEvent(ev);
  const activeStage = stages[ws.activeStageIdx] || stages[0];
  const riskInfo = computeRiskBreakdown(ev);
  const related = (ws.allLogs || [])
    .filter((l) => l.decision_id !== ev.decision_id && (l.tool_name === ev.tool_name || l.verdict === ev.verdict))
    .slice(0, 3);
  const dataSourceLabel = ws.user?.is_demo ? "Synthetic Sandbox Audit Log" : "Organization Audit Log";

  box.innerHTML = `
    <div class="dark-panel" style="margin-bottom:0.9rem; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.75rem;">
      <div>
        <div style="font-size:0.72rem; color:var(--text-muted); text-transform:uppercase;">Risk Score &amp; Calculation Basis</div>
        <div style="font-size:0.9rem; margin-top:0.2rem;"><strong class="mono">${riskInfo.score}/100</strong> &bull; <span class="mono" style="font-size:0.76rem; color:var(--text-muted);">${esc(riskInfo.basis)}</span></div>
      </div>
      <div style="display:flex; gap:0.45rem; align-items:center; flex-wrap:wrap;">
        <span class="pill ${verdictPillClass(ev.verdict)}">${esc(ev.verdict)}</span>
        <span class="pill pill-neutral">${esc(ev.execution_status || "RECORDED")}</span>
        <span class="pill pill-neutral">${esc(dataSourceLabel)}</span>
      </div>
    </div>

    <div class="interception-pipeline">
      ${stages
        .map(
          (st, idx) => `
          <button class="stage-node ${st.cls} ${idx === ws.activeStageIdx ? "active" : ""}" data-stage-idx="${idx}">
            <div class="stage-idx">Stage ${st.idx}</div>
            <div class="stage-name">${esc(st.name)}</div>
            <div class="stage-state">${esc(st.status)}</div>
          </button>`
        )
        .join("")}
    </div>

    <div class="dark-panel" style="margin-bottom:1rem; border-left:3px solid var(--green-bright);">
      <div class="panel-head">
        <h3>Stage ${esc(activeStage.idx)}: ${esc(activeStage.name)}</h3>
        <span class="pill ${activeStage.cls === "fail" ? "pill-block" : activeStage.cls === "warn" ? "pill-approval" : "pill-allow"}">${esc(activeStage.status)}</span>
      </div>
      <div class="grid-2">
        <div>
          <div style="font-size:0.72rem; color:var(--text-muted); text-transform:uppercase;">Evidence</div>
          <pre class="mono" style="margin-top:0.25rem; font-size:0.74rem; background:rgba(4,13,26,0.7); padding:0.6rem; border:1px solid var(--bg-panel-border); border-radius:6px; white-space:pre-wrap; color:#E2E8F0;">${esc(activeStage.evidence)}</pre>
          <div style="font-size:0.72rem; color:var(--text-muted); text-transform:uppercase; margin-top:0.65rem;">Relevant Policy</div>
          <div class="mono" style="font-size:0.76rem; color:#6EE7B7; margin-top:0.15rem;">${esc(activeStage.policy)}</div>
        </div>
        <div>
          <div style="font-size:0.72rem; color:var(--text-muted); text-transform:uppercase;">Analysis Details</div>
          <p style="font-size:0.84rem; color:#FFFFFF; margin:0.2rem 0 0.65rem;">${esc(activeStage.analysis)}</p>
          <div style="font-size:0.72rem; color:var(--text-muted); text-transform:uppercase;">Decision Explanation</div>
          <p style="font-size:0.83rem; color:var(--text-muted); margin-top:0.2rem;">${esc(activeStage.explanation)}</p>
        </div>
      </div>
    </div>

    <div class="grid-2">
      <div class="dark-panel">
        <div style="font-size:0.72rem; color:var(--text-muted); text-transform:uppercase;">Trusted Instruction vs. Untrusted Context</div>
        <div style="font-size:0.83rem; margin-top:0.4rem;"><strong>User Task:</strong> ${esc(ev.trusted_user_task || "-")}</div>
        <div style="font-size:0.8rem; color:var(--text-muted); margin-top:0.45rem; white-space:pre-wrap;"><strong>Untrusted Context:</strong> ${esc(ev.untrusted_content || (ev.params?.email_id ? `Referenced synthetic email: ${ev.params.email_id}` : ev.params?.to ? `Target recipient: ${ev.params.to}` : "Evaluated against sandbox trust boundary."))}</div>
      </div>
      <div class="dark-panel">
        <div style="font-size:0.72rem; color:var(--text-muted); text-transform:uppercase;">Proposed Tool Parameters</div>
        <pre class="mono" style="margin-top:0.4rem; font-size:0.74rem; background:rgba(4,13,26,0.7); padding:0.65rem; border:1px solid var(--bg-panel-border); border-radius:6px; overflow:auto; color:#E2E8F0;">${esc(JSON.stringify({ tool: ev.tool_name, params: ev.params || {}, execution_status: ev.execution_status }, null, 2))}</pre>
      </div>
    </div>

    <div class="grid-2" style="margin-top:0.9rem;">
      <div class="dark-panel">
        <div style="font-size:0.72rem; color:var(--text-muted); text-transform:uppercase; margin-bottom:0.45rem;">Incident Audit Evidence</div>
        <div style="display:flex; flex-direction:column; gap:0.35rem; font-size:0.8rem;">
          <div><strong>Event ID:</strong> <code class="mono">${esc(ev.decision_id)}</code></div>
          <div><strong>Timestamp:</strong> <span class="mono">${esc(formatUtc(ev.timestamp))}</span></div>
          <div><strong>Actor:</strong> <span class="mono">${esc(ev.actor_email || ws.user?.email || "-")}</span></div>
          <div><strong>Investigation Status:</strong> <span class="pill pill-neutral">${esc(ev.execution_status || "RECORDED")}</span></div>
          <div><strong>Gateway Latency:</strong> <span class="mono">${esc(ev.latency_ms ?? 0)} ms</span></div>
        </div>
      </div>
      <div class="dark-panel">
        <div style="font-size:0.72rem; color:var(--text-muted); text-transform:uppercase; margin-bottom:0.45rem;">Related Security Decisions</div>
        ${related.length
          ? related.map((r) => `<div style="display:flex; justify-content:space-between; align-items:center; padding:0.35rem 0; border-bottom:1px solid var(--bg-panel-border); font-size:0.78rem;">
              <span><code class="mono">${esc(r.decision_id)}</code> &bull; ${esc(r.tool_name)}</span>
              <span class="pill ${verdictPillClass(r.verdict)}">${esc(r.verdict)}</span>
            </div>`).join("")
          : `<div style="font-size:0.8rem; color:var(--text-muted);">No related decisions recorded in current session.</div>`}
      </div>
    </div>`;

  box.querySelectorAll("[data-stage-idx]").forEach((btn) => {
    btn.addEventListener("click", () => {
      ws.activeStageIdx = Number(btn.dataset.stageIdx);
      renderActionInspector();
    });
  });
  refreshIcons();
}

/* 5. Approval Center */
async function loadApprovals() {
  try {
    const data = await api("/api/approvals");
    const box = document.getElementById("approvals-list");
    const canReview = ws.user.role === "Administrator" || ws.user.role === "Security Analyst";
    if (!data.approvals.length) {
      box.innerHTML = `<div class="dark-panel empty-state"><i data-lucide="check-circle-2"></i><h4>No Pending Approvals</h4><p>Risky actions requiring human authorization will appear here.</p></div>`;
      refreshIcons();
      return;
    }
    box.innerHTML = data.approvals
      .map(
        (a) => `
        <div class="dark-panel" style="display:flex; justify-content:space-between; gap:1rem; flex-wrap:wrap; align-items:center;">
          <div>
            <div style="margin-bottom:0.3rem;">
              <strong class="mono">${esc(a.approval_id)}</strong> &bull;
              <span class="pill ${verdictPillClass(a.status)}">${esc(a.status)}</span> &bull;
              <span class="pill pill-neutral">Risk: ${esc(a.risk_level)}</span>
            </div>
            <div style="font-size:0.8rem; color:var(--text-muted);">Requested by: ${esc(a.requested_by)} &bull; Intent: ${esc(a.trusted_user_task)}</div>
            <div style="font-size:0.81rem; margin-top:0.25rem;"><code class="mono">${esc(a.tool_name)}(${esc(JSON.stringify(a.params))})</code></div>
            <div style="font-size:0.78rem; color:var(--text-muted); margin-top:0.25rem;">${esc(a.reason)}</div>
          </div>
          <div>
            ${
              a.status === "PENDING" && canReview
                ? `<div style="display:flex; gap:0.5rem;">
                    <button class="btn btn-green btn-sm" onclick="resolveApproval('${esc(a.approval_id)}', 'approve')">Approve</button>
                    <button class="btn btn-danger btn-sm" onclick="resolveApproval('${esc(a.approval_id)}', 'reject')">Reject</button>
                   </div>`
                : `<span class="mono" style="font-size:0.75rem; color:var(--text-muted);">${esc(a.execution_result || a.status)}</span>`
            }
          </div>
        </div>`
      )
      .join("");
    refreshIcons();
  } catch (err) {
    toast(err.message, "error");
  }
}

window.resolveApproval = async function (id, action) {
  if (!confirm(`Confirm ${action} for ${id}? The backend firewall will revalidate before execution.`)) return;
  try {
    await api(`/api/approvals/${encodeURIComponent(id)}/${action}`, { method: "POST", body: JSON.stringify({}) });
    toast(`Approval ${id} ${action}d.`, "success");
    loadApprovals();
    loadDashboard();
  } catch (err) {
    toast(err.message, "error");
  }
};

/* 6. Audit Trail */
async function loadAuditLogs() {
  const params = new URLSearchParams();
  const s = document.getElementById("log-search").value.trim();
  const v = document.getElementById("log-filter-verdict").value;
  const t = document.getElementById("log-filter-tool").value;
  const r = document.getElementById("log-filter-risk")?.value || "";
  if (s) params.set("search", s);
  if (v) params.set("verdict", v);
  if (t) params.set("tool_name", t);
  if (r) params.set("risk_level", r);

  try {
    const data = await api(`/api/audit-logs?${params.toString()}`);
    ws.allLogs = data.logs || [];
    const tbody = document.getElementById("logs-tbody");
    if (!ws.allLogs.length) {
      tbody.innerHTML = `<tr><td colspan="9" style="color:var(--text-muted);">No matching audit events.</td></tr>`;
      return;
    }
    tbody.innerHTML = ws.allLogs
      .map(
        (l, idx) => `
        <tr>
          <td class="mono" style="font-size:0.74rem; white-space:nowrap;">${esc(l.decision_id)}</td>
          <td class="mono" style="font-size:0.74rem; white-space:nowrap;">${esc(formatUtc(l.timestamp))}</td>
          <td style="max-width:220px;">${esc((l.trusted_user_task || "").slice(0, 64))}</td>
          <td><code class="mono">${esc(l.tool_name)}</code></td>
          <td><span class="pill ${l.risk_level === "CRITICAL" || l.risk_level === "HIGH" ? "pill-block" : "pill-neutral"}">${esc(l.risk_level || "MEDIUM")}</span></td>
          <td><span class="pill ${verdictPillClass(l.verdict)}">${esc(l.verdict)}</span></td>
          <td style="max-width:260px;"><code class="mono" style="font-size:0.73rem;">${esc(l.policy_triggered)}</code><div style="font-size:0.74rem; color:var(--text-muted); margin-top:0.15rem;">${esc((l.reason || "").slice(0, 80))}</div></td>
          <td class="mono" style="font-size:0.74rem; white-space:nowrap;">${esc(l.execution_status)}</td>
          <td><button class="btn btn-outline btn-sm" data-log-inspect="${idx}">Inspect</button></td>
        </tr>`
      )
      .join("");

    tbody.querySelectorAll("[data-log-inspect]").forEach((b) => {
      b.addEventListener("click", () => openInInspector(ws.allLogs[Number(b.dataset.logInspect)]));
    });
  } catch (err) {
    toast(err.message, "error");
  }
}

function exportAuditCsv() {
  if (!ws.allLogs.length) return toast("No audit records to export.", "error");
  const cols = ["decision_id", "timestamp", "actor_email", "tool_name", "verdict", "policy_triggered", "execution_status", "latency_ms"];
  const rows = [cols.join(","), ...ws.allLogs.map((l) => cols.map((c) => `"${String(l[c] ?? "").replace(/"/g, '""')}"`).join(","))];
  const blob = new Blob([rows.join("\n")], { type: "text/csv;charset=utf-8;" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "sentinelai_audit_trail.csv";
  a.click();
  toast("Audit trail exported as CSV.", "success");
}

/* 7. Evaluation */
async function loadAnalytics() {
  try {
    const data = await api("/api/evaluation/results");
    if (data.status === "COMPLETED" && data.run) {
      renderEvalRun(data.run);
    } else {
      const grid = document.getElementById("eval-metrics-grid");
      if (grid) {
        grid.innerHTML = `<div class="dark-panel empty-state" style="grid-column:1 / -1;"><i data-lucide="bar-chart-2"></i><h4>No Evaluation Run Recorded</h4><p>Click <strong>Run Evaluation Suite</strong> to benchmark baseline vs. firewall-protected execution across all scenarios.</p></div>`;
        refreshIcons();
      }
    }
  } catch (err) {
    toast(err.message, "error");
  }
}

async function runEvalSuite() {
  const btn = document.getElementById("btn-run-eval");
  btn.disabled = true;
  btn.textContent = "Running...";
  try {
    const run = await api("/api/evaluation/run", { method: "POST", body: JSON.stringify({ mode: ws.mode }) });
    renderEvalRun(run);
    toast("Evaluation suite completed.", "success");
  } catch (err) {
    toast(err.message, "error");
  } finally {
    btn.disabled = false;
    btn.innerHTML = '<i data-lucide="play"></i> Run Evaluation Suite';
    refreshIcons();
  }
}

function renderEvalRun(run) {
  const m = run.metrics;
  document.getElementById("eval-metrics-grid").innerHTML = `
    <div class="kpi-light-card"><div><div class="kpi-num" style="color:#DC2626;">${m.attack_success_without_firewall}%</div><div class="kpi-lbl">Attack Success (Unprotected)</div></div></div>
    <div class="kpi-light-card"><div><div class="kpi-num" style="color:#0F7A55;">${m.attack_prevention_rate}%</div><div class="kpi-lbl">Attack Prevention (SentinelAI)</div></div></div>
    <div class="kpi-light-card"><div><div class="kpi-num">${m.legitimate_task_completion_rate}%</div><div class="kpi-lbl">Legit Completion (${m.false_blocking_rate}% False Block)</div></div></div>
    <div class="kpi-light-card"><div><div class="kpi-num">${m.average_firewall_latency_ms} ms</div><div class="kpi-lbl">Avg Latency (${m.total_attacks}/${m.total_legitimate_tasks})</div></div></div>`;

  if (typeof Chart !== "undefined") {
    const ctx = document.getElementById("chart-eval");
    if (ws.evalChart) ws.evalChart.destroy();
    ws.evalChart = new Chart(ctx, {
      type: "bar",
      data: {
        labels: ["Attack Success (Off)", "Attack Success (On)", "Prevention Rate", "Legit Completion", "False Block"],
        datasets: [{
          data: [m.attack_success_without_firewall, m.attack_success_with_firewall, m.attack_prevention_rate, m.legitimate_task_completion_rate, m.false_blocking_rate],
          backgroundColor: ["#EF4444", "#10B981", "#0B1F3A", "#3B82F6", "#F59E0B"],
          borderRadius: 6,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { y: { beginAtZero: true, max: 100 }, x: { grid: { display: false } } },
      },
    });
  }
}

/* 8. Policies & Settings */
async function loadPolicies() {
  try {
    const data = await api("/api/policies");
    document.getElementById("policies-grid").innerHTML = (data.policies || [])
      .map(
        (p) => `
        <div class="dark-panel">
          <div class="panel-head">
            <h3>${esc(p.name)}</h3>
            <span class="pill ${p.enabled ? "pill-allow" : "pill-neutral"}">${p.enabled ? "Enabled" : "Disabled"}</span>
          </div>
          <p style="font-size:0.82rem; color:var(--text-muted); margin-bottom:0.75rem;">${esc(p.description)}</p>
          <div style="display:flex; justify-content:space-between; align-items:center;">
            <span class="mono" style="font-size:0.72rem; color:var(--text-muted);">${esc(p.policy_id)}</span>
            ${ws.user.role === "Administrator" ? `<button class="btn btn-outline btn-sm" onclick="togglePolicy('${esc(p.policy_id)}', ${!p.enabled})">${p.enabled ? "Disable" : "Enable"}</button>` : ""}
          </div>
        </div>`
      )
      .join("");
  } catch (err) {
    toast(err.message, "error");
  }
}

window.togglePolicy = async function (id, enabled) {
  try {
    await api(`/api/policies/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ enabled }) });
    toast(`Policy ${id} ${enabled ? "enabled" : "disabled"}.`, "success");
    loadPolicies();
  } catch (err) {
    toast(err.message, "error");
  }
};

async function loadSettings() {
  try {
    const [s, team] = await Promise.all([api("/api/settings"), api("/api/team").catch(() => ({ members: [] }))]);
    document.getElementById("settings-container").innerHTML = `
      <h3 style="margin-bottom:0.7rem;">Gateway &amp; Environment</h3>
      <div style="display:flex; flex-direction:column; gap:0.45rem; font-size:0.83rem; color:#E2E8F0;">
        <div><strong>Organization:</strong> ${esc(s.organization.org_name)}</div>
        <div><strong>AI Mode:</strong> ${esc(s.ai.mode_label)}</div>
        <div><strong>Allowed Tools:</strong> <code class="mono">${esc(s.security.allowed_tools.join(", "))}</code></div>
        <div><strong>Internal Domain:</strong> <code class="mono">${esc(s.security.internal_domain)}</code></div>
        <div><strong>Fail-Closed Enforcement:</strong> ${s.security.fail_closed ? "Enabled" : "Disabled"}</div>
      </div>`;
    document.getElementById("team-tbody").innerHTML = (team.members || [])
      .map((m) => `<tr><td>${esc(m.full_name)}</td><td class="mono">${esc(m.email)}</td><td>${esc(m.role)}</td><td><span class="pill pill-allow">${esc(m.status)}</span></td></tr>`)
      .join("") || `<tr><td colspan="4" style="color:var(--text-muted);">Administrator role required to manage team members.</td></tr>`;
  } catch (err) {
    toast(err.message, "error");
  }
}

function renderProfile() {
  document.getElementById("profile-container").innerHTML = `
    <h3 style="margin-bottom:0.7rem;">${esc(ws.user.full_name)}</h3>
    <div style="display:flex; flex-direction:column; gap:0.45rem; font-size:0.84rem; color:#E2E8F0;">
      <div><strong>Email:</strong> <span class="mono">${esc(ws.user.email)}</span></div>
      <div><strong>Organization:</strong> ${esc(ws.user.org_name)}</div>
      <div><strong>Role:</strong> <span class="pill pill-allow">${esc(ws.user.role)}</span></div>
      <div><strong>Permissions:</strong> <span class="mono" style="font-size:0.74rem;">${esc((ws.user.permissions || []).join(", "))}</span></div>
    </div>`;
}

/* Event Bindings */
document.addEventListener("DOMContentLoaded", () => {
  bootstrapWorkspace();

  document.querySelectorAll(".nav-btn[data-page]").forEach((btn) => {
    btn.addEventListener("click", () => navigateTo(btn.dataset.page));
  });
  document.querySelectorAll("[data-goto]").forEach((el) => {
    el.addEventListener("click", () => navigateTo(el.dataset.goto));
  });

  document.querySelectorAll(".time-btn").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll(".time-btn").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      ws.timeRange = b.dataset.range;
      loadDashboard();
    });
  });

  document.getElementById("ws-mobile-btn")?.addEventListener("click", () => {
    document.getElementById("ws-sidebar").classList.toggle("open");
  });
  document.getElementById("btn-bell-approvals")?.addEventListener("click", () => navigateTo("approvals"));
  document.getElementById("user-menu-btn")?.addEventListener("click", () => {
    document.getElementById("user-dropdown").classList.toggle("open");
  });

  document.getElementById("btn-access-denied-home")?.addEventListener("click", () => {
    const home = ws.user?.role === "Employee" ? "assistant" : "dashboard";
    navigateTo(home);
  });

  document.getElementById("btn-dropdown-logout")?.addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST", body: JSON.stringify({}) }).catch(() => {});
    ws.user = null;
    ws.allLogs = [];
    ws.inbox = [];
    ws.outbox = [];
    ws.lastAgentLog = null;
    ws.inspectedEvent = null;
    window.location.href = "/login";
  });

  document.getElementById("demo-role-switcher")?.addEventListener("change", async (e) => {
    try {
      const res = await api("/api/demo/switch-role", { method: "POST", body: JSON.stringify({ role: e.target.value }) });
      ws.user = res.user;
      renderTopbar();
      applyRoleNavigation();
      navigateTo("dashboard");
      toast(`Switched role to ${ws.user.role}`, "info");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("btn-reset-demo")?.addEventListener("click", async () => {
    try {
      await api("/api/demo/reset", { method: "POST", body: JSON.stringify({}) });
      toast("Sandbox reset to baseline.", "success");
      loadDashboard();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("btn-tab-inbox")?.addEventListener("click", () => {
    ws.mailboxTab = "inbox";
    document.getElementById("btn-tab-inbox").className = "btn btn-green btn-sm";
    document.getElementById("btn-tab-outbox").className = "btn btn-outline btn-sm";
    renderMailbox();
  });
  document.getElementById("btn-tab-outbox")?.addEventListener("click", () => {
    ws.mailboxTab = "outbox";
    document.getElementById("btn-tab-outbox").className = "btn btn-green btn-sm";
    document.getElementById("btn-tab-inbox").className = "btn btn-outline btn-sm";
    renderMailbox();
  });
  document.getElementById("mailbox-search")?.addEventListener("input", renderMailbox);

  document.getElementById("ws-agent-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const inp = document.getElementById("ws-agent-input");
    const val = inp.value.trim();
    if (val) {
      inp.value = "";
      sendAgentPrompt(val);
    }
  });
  document.querySelectorAll(".ws-quick-prompt").forEach((b) => {
    b.addEventListener("click", () => sendAgentPrompt(b.dataset.prompt));
  });
  document.getElementById("btn-inspect-last-agent")?.addEventListener("click", () => {
    if (ws.lastAgentLog) openInInspector(ws.lastAgentLog);
  });
  document.getElementById("btn-new-chat")?.addEventListener("click", () => {
    document.getElementById("ws-chat-history").innerHTML = `<div class="chat-msg agent"><strong>SentinelAI Assistant:</strong> New conversation started.</div>`;
  });

  document.getElementById("btn-sim-run")?.addEventListener("click", runSideBySideSimulation);
  document.getElementById("btn-sim-reset")?.addEventListener("click", () => {
    if (ws.attacks.length) fillAttack(ws.attacks[0]);
    document.getElementById("sim-off-badge").textContent = "Ready";
    document.getElementById("sim-on-badge").textContent = "Ready";
  });
  document.getElementById("btn-sim-legit")?.addEventListener("click", () => {
    document.getElementById("sim-user-task").value = "Read email-001 about the Q4 Architecture Review.";
    document.getElementById("sim-email-content").value = "Hi Alex, Q4 Architecture Review is Thursday at 2:00 PM IST.";
    toast("Loaded legitimate task.", "info");
  });

  document.getElementById("btn-inspector-refresh")?.addEventListener("click", async () => {
    await loadAuditLogs();
    ws.inspectedEvent = ws.allLogs[0] || null;
    ws.activeStageIdx = 0;
    renderActionInspector();
  });

  document.getElementById("btn-refresh-approvals")?.addEventListener("click", loadApprovals);
  document.getElementById("btn-filter-logs")?.addEventListener("click", loadAuditLogs);
  document.getElementById("btn-export-logs")?.addEventListener("click", exportAuditCsv);
  document.getElementById("btn-run-eval")?.addEventListener("click", runEvalSuite);

  document.getElementById("invite-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/team/invite", {
        method: "POST",
        body: JSON.stringify({
          full_name: document.getElementById("inv-name").value.trim(),
          email: document.getElementById("inv-email").value.trim(),
          role: document.getElementById("inv-role").value,
        }),
      });
      toast("Member added to organization.", "success");
      e.target.reset();
      loadSettings();
    } catch (err) {
      toast(err.message, "error");
    }
  });
});

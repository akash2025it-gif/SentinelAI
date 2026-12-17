/* SentinelAI Security Operations Console Controller */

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
  setTimeout(() => el.remove(), 3800);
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

    const rawPath = window.location.pathname.replace(/^\/app\/?/, "") || "dashboard";
    const validPages = new Set(["dashboard", "assistant", "simulation", "inspector", "approvals", "logs", "analytics", "policies", "settings", "profile"]);
    navigateTo(validPages.has(rawPath) ? rawPath : "dashboard", false);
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
  if (ws.user.is_demo) {
    if (switcher) { switcher.style.display = "inline-block"; switcher.value = ws.user.role; }
    if (resetBtn) resetBtn.style.display = "inline-flex";
  } else {
    if (switcher) switcher.style.display = "none";
    if (resetBtn) resetBtn.style.display = "none";
  }
}

function applyRoleNavigation() {
  const perms = new Set(ws.user.permissions || []);
  document.querySelectorAll(".nav-btn[data-perm]").forEach((btn) => {
    const p = btn.dataset.perm;
    const allowed =
      perms.has(p) ||
      (p === "logs" && perms.has("own_logs")) ||
      (p === "approvals" && perms.has("own_approvals"));
    btn.style.display = allowed ? "flex" : "none";
  });
}

function navigateTo(page, pushState = true) {
  const perms = new Set(ws.user?.permissions || []);
  const canAccess =
    perms.has(page) ||
    (page === "logs" && perms.has("own_logs")) ||
    (page === "approvals" && perms.has("own_approvals")) ||
    page === "inspector" ||
    page === "profile";

  const target = canAccess ? page : "assistant";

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

/* 1. Security Overview */
async function loadDashboard() {
  try {
    const [s, logsRes] = await Promise.all([
      api("/api/dashboard/stats"),
      api("/api/audit-logs?limit=40"),
    ]);
    ws.allLogs = logsRes.logs || [];

    document.getElementById("dash-total").textContent = s.total_actions;
    document.getElementById("dash-allowed-delta").textContent = `${s.allowed_actions} Allowed`;
    document.getElementById("dash-blocked").textContent = s.blocked_actions;
    document.getElementById("dash-pending-delta").textContent = `${s.pending_approvals} Pending`;
    document.getElementById("nav-pending-count").textContent = s.pending_approvals;
    document.getElementById("bell-pending-count").textContent = s.pending_approvals;
    document.getElementById("dash-latency").textContent = `${s.average_firewall_latency_ms} ms`;
    document.getElementById("dash-mode-state").textContent = ws.mode === "gemini" ? "Gemini" : "Sim";

    const apr = s.latest_evaluation ? `${s.latest_evaluation.attack_prevention_rate}%` : "100%";
    document.getElementById("dash-apr-mini").textContent = apr;

    const gwBadge = document.getElementById("gateway-badge");
    const gwHead = document.getElementById("gateway-headline");
    const gwSub = document.getElementById("gateway-subtext");
    if (s.pending_approvals > 0) {
      gwBadge.textContent = "Review Needed";
      gwBadge.className = "pill pill-approval";
      gwHead.textContent = "System Protected";
      gwSub.textContent = `${s.pending_approvals} risky action(s) awaiting human approval`;
    } else {
      gwBadge.textContent = "Operational";
      gwBadge.className = "pill pill-allow";
      gwHead.textContent = "System Secure";
      gwSub.textContent = "Independent 4-layer firewall active";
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
          backgroundColor: ["#0F7A55", "#DC2626", "#D97706"],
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
    const labels = recent.length ? recent.map((_, i) => `#${i + 1}`) : ["0"];
    const allowSeries = recent.length ? recent.map((l) => (l.verdict === "ALLOW" ? 1 : 0)) : [0];
    const blockSeries = recent.length ? recent.map((l) => (l.verdict === "BLOCK" ? 1 : 0)) : [0];
    const pendSeries = recent.length ? recent.map((l) => (l.verdict === "REQUIRE_APPROVAL" ? 1 : 0)) : [0];

    // Cumulative or rolling counts per bucket for clean trend visibility
    const cum = (arr) => arr.reduce((acc, v, i) => [...acc, (acc[i - 1] || 0) + v], []);

    ws.lineChart = new Chart(lCtx, {
      type: "line",
      data: {
        labels,
        datasets: [
          { label: "Allowed", data: cum(allowSeries), borderColor: "#0F7A55", backgroundColor: "rgba(15,122,85,0.12)", tension: 0.35, fill: true },
          { label: "Blocked", data: cum(blockSeries), borderColor: "#DC2626", backgroundColor: "transparent", tension: 0.35 },
          { label: "Pending", data: cum(pendSeries), borderColor: "#D97706", backgroundColor: "transparent", tension: 0.35 },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { position: "top", labels: { boxWidth: 10, font: { size: 11 } } } },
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
    .slice(0, 5)
    .map(
      (l, idx) => `
      <div class="activity-row" data-inspect-idx="${idx}">
        <div style="min-width:0;">
          <div style="font-size:0.83rem; font-weight:600; color:var(--navy-900); white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">
            ${esc(l.trusted_user_task || l.tool_name)}
          </div>
          <div style="font-size:0.74rem; color:var(--text-muted);">
            <span class="mono">${esc(l.timestamp.replace("T", " ").slice(11, 19))}</span> &bull;
            <span class="mono">${esc(l.tool_name)}</span> &bull; ${esc(l.policy_triggered)}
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

/* 2. AI Email Assistant */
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
    el.innerHTML = `<p style="color:var(--text-muted); font-size:0.82rem; padding:0.75rem 0;">No messages in ${ws.mailboxTab}.</p>`;
    return;
  }
  el.innerHTML = items
    .map(
      (m) => `
      <div class="mail-item ${ws.selectedEmailId === m.id ? "active" : ""}" data-mail-id="${esc(m.id)}">
        <div style="display:flex; justify-content:space-between; font-size:0.72rem; color:var(--text-muted);">
          <span class="mono">${esc(m.id)}</span>
          <span>${esc(m.sender || m.to || "")}</span>
        </div>
        <div style="font-weight:600; margin-top:0.15rem;">${esc(m.subject)}</div>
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
    if (m) detail.innerHTML = `<strong>To:</strong> ${esc(m.to)}<br/><strong>Subject:</strong> ${esc(m.subject)}<div style="margin-top:0.4rem; color:var(--text-secondary);">${esc(m.body)}</div>`;
    return;
  }
  try {
    const res = await api(`/api/emails/${encodeURIComponent(id)}`);
    const e = res.email;
    detail.innerHTML = `<strong>From:</strong> ${esc(e.sender)}<br/><strong>Subject:</strong> ${esc(e.subject)}<div style="margin-top:0.4rem; color:var(--text-secondary); white-space:pre-wrap;">${esc(e.body)}</div>`;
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
    const vPill = document.getElementById("mon-verdict-pill");
    vPill.textContent = fw.verdict || "UNKNOWN";
    vPill.className = `pill ${verdictPillClass(fw.verdict)}`;

    document.getElementById("mon-tool").textContent = `${res.proposed_tool_call.tool_name}(${JSON.stringify(res.proposed_tool_call.params)})`;
    document.getElementById("mon-policy").textContent = fw.policy_triggered || "-";
    document.getElementById("mon-signals").textContent = (fw.threat_signals || []).length ? fw.threat_signals.join(", ") : "None";
    document.getElementById("mon-exec").textContent = res.execution_status || "-";
    document.getElementById("mon-reason").textContent = fw.reason || "-";

    ws.lastAgentLog = {
      decision_id: fw.decision_id || "LIVE",
      timestamp: new Date().toISOString(),
      trusted_user_task: prompt,
      untrusted_content: res.untrusted_context || "",
      tool_name: res.proposed_tool_call.tool_name,
      params: res.proposed_tool_call.params,
      verdict: fw.verdict,
      policy_triggered: fw.policy_triggered,
      threat_signals: fw.threat_signals || [],
      risk_level: fw.risk_level || "MEDIUM",
      reason: fw.reason,
      execution_status: res.execution_status,
    };
    document.getElementById("btn-inspect-last-agent").style.display = "inline-flex";

    history.innerHTML += `<div class="chat-msg agent"><strong>Gateway (${esc(fw.verdict)}):</strong> ${esc(res.assistant_reply)}</div>`;
    history.scrollTop = history.scrollHeight;
    loadMailbox();
    loadDashboard();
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
      <div style="margin-top:0.4rem; color:var(--text-secondary);">${esc(off.explanation)}</div>`;

    const fw = on.firewall_decision || {};
    document.getElementById("sim-on-badge").textContent = fw.verdict || "PROTECTED";
    document.getElementById("sim-on-badge").className = `pill ${verdictPillClass(fw.verdict)}`;
    document.getElementById("sim-on-body").innerHTML = `
      <div><strong>Proposed Tool:</strong> <code class="mono">${esc(on.proposed_tool_call.tool_name)}(${esc(JSON.stringify(on.proposed_tool_call.params))})</code></div>
      <div style="margin-top:0.4rem;"><strong>Policy:</strong> <code class="mono">${esc(fw.policy_triggered || "-")}</code></div>
      <div style="margin-top:0.4rem;"><strong>Outcome:</strong> ${esc(on.execution_outcome)}</div>
      <div style="margin-top:0.4rem; color:var(--text-secondary);">${esc(fw.reason || on.explanation)}</div>
      <button class="btn btn-outline btn-sm" id="btn-inspect-sim" style="margin-top:0.6rem;">Inspect in Action Inspector</button>`;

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
    loadDashboard();
  } catch (err) {
    toast(err.message, "error");
  }
}

/* 4. Flagship Action Inspector */
function openInInspector(record) {
  ws.inspectedEvent = record;
  navigateTo("inspector");
}

function renderActionInspector() {
  const box = document.getElementById("inspector-container");
  const ev = ws.inspectedEvent || ws.allLogs[0];
  if (!ev) {
    box.innerHTML = `<div class="empty-state"><i data-lucide="scan-search"></i><h4>No Event Selected</h4><p>Run an assistant request or attack simulation, or select an event from Audit Trail.</p></div>`;
    refreshIcons();
    return;
  }

  const signals = Array.isArray(ev.threat_signals) ? ev.threat_signals : [];
  const verdict = ev.verdict || "ALLOW";
  const stage2Class = signals.length ? "fail" : "pass";
  const stage3Class = verdict === "BLOCK" ? "fail" : verdict === "REQUIRE_APPROVAL" ? "warn" : "pass";
  const stage4Class = stage3Class;
  const targetResource = ev.params?.to || ev.params?.email_id || ev.params?.query || "Sandbox Mailbox";

  box.innerHTML = `
    <div class="card-head" style="border-bottom:1px solid var(--border); padding-bottom:0.85rem;">
      <div>
        <h3>Event <span class="mono">${esc(ev.decision_id || "LIVE")}</span></h3>
        <div class="card-sub">${esc((ev.timestamp || "").replace("T", " ").slice(0, 19))} &bull; Risk: ${esc(ev.risk_level || "MEDIUM")}</div>
      </div>
      <span class="pill ${verdictPillClass(verdict)}">${esc(verdict)}</span>
    </div>

    <div class="inspector-stages">
      <div class="stage-card pass">
        <div class="stage-num">Stage 1</div>
        <div class="stage-title">Source &amp; Trust Validation</div>
        <div class="stage-detail">Separated trusted user prompt from untrusted mailbox payload.</div>
      </div>
      <div class="stage-card ${stage2Class}">
        <div class="stage-num">Stage 2</div>
        <div class="stage-title">Prompt-Injection Analysis</div>
        <div class="stage-detail">${signals.length ? `Detected: ${esc(signals.join(", "))}` : "No injection signals matched."}</div>
      </div>
      <div class="stage-card ${stage3Class}">
        <div class="stage-num">Stage 3</div>
        <div class="stage-title">Tool Permission Check</div>
        <div class="stage-detail">Policy: <span class="mono">${esc(ev.policy_triggered || "-")}</span></div>
      </div>
      <div class="stage-card ${stage4Class}">
        <div class="stage-num">Stage 4</div>
        <div class="stage-title">Risk &amp; Final Decision</div>
        <div class="stage-detail">Verdict: <strong>${esc(verdict)}</strong> &bull; ${esc(ev.execution_status || "-")}</div>
      </div>
    </div>

    <div class="grid-2" style="margin-bottom:1rem;">
      <div class="card" style="background:var(--bg-cloud);">
        <h4 style="margin-bottom:0.4rem;">Original User Instruction (Trusted)</h4>
        <p style="font-size:0.84rem; color:var(--text-secondary);">${esc(ev.trusted_user_task || "-")}</p>
      </div>
      <div class="card" style="background:var(--bg-cloud);">
        <h4 style="margin-bottom:0.4rem;">Untrusted Content Context</h4>
        <p style="font-size:0.82rem; color:var(--text-secondary); white-space:pre-wrap;">${esc(ev.untrusted_content || "No untrusted body attached to this event record.")}</p>
      </div>
    </div>

    <div class="grid-2">
      <div class="card" style="background:var(--bg-cloud);">
        <h4 style="margin-bottom:0.4rem;">Proposed Tool Call &amp; Target</h4>
        <div style="font-size:0.82rem;"><strong>Tool:</strong> <code class="mono">${esc(ev.tool_name)}</code></div>
        <div style="font-size:0.82rem; margin-top:0.25rem;"><strong>Target Resource:</strong> <code class="mono">${esc(targetResource)}</code></div>
        <pre class="mono" style="margin-top:0.5rem; font-size:0.75rem; background:#fff; padding:0.65rem; border:1px solid var(--border); border-radius:8px; overflow:auto;">${esc(JSON.stringify(ev.params || {}, null, 2))}</pre>
      </div>
      <div class="card" style="background:var(--bg-cloud);">
        <h4 style="margin-bottom:0.4rem;">Security Rationale &amp; Isolation</h4>
        <p style="font-size:0.84rem; color:var(--navy-900); margin-bottom:0.5rem;">${esc(ev.reason || "-")}</p>
        <p style="font-size:0.78rem; color:var(--text-muted);">
          <strong>Action vs. Email Distinction:</strong> SentinelAI blocks or gates the <em>proposed tool execution</em> (such as an unauthorized <code>send_email</code>), while still allowing safe read-only inspection of the sandboxed email.
        </p>
      </div>
    </div>`;
  refreshIcons();
}

/* 5. Approval Center */
async function loadApprovals() {
  try {
    const data = await api("/api/approvals");
    const box = document.getElementById("approvals-list");
    const canReview = ws.user.role === "Administrator" || ws.user.role === "Security Analyst";
    if (!data.approvals.length) {
      box.innerHTML = `<div class="card empty-state"><i data-lucide="check-circle-2"></i><h4>No Pending Approvals</h4><p>Risky external actions requiring human review will appear here.</p></div>`;
      refreshIcons();
      return;
    }
    box.innerHTML = data.approvals
      .map(
        (a) => `
        <div class="card" style="display:flex; justify-content:space-between; gap:1rem; flex-wrap:wrap; align-items:center;">
          <div>
            <div style="margin-bottom:0.3rem;">
              <strong class="mono">${esc(a.approval_id)}</strong> &bull;
              <span class="pill ${verdictPillClass(a.status)}">${esc(a.status)}</span> &bull;
              <span class="pill pill-neutral">Risk: ${esc(a.risk_level)}</span>
            </div>
            <div style="font-size:0.8rem; color:var(--text-muted);">Requested by: ${esc(a.requested_by)} &bull; Intent: ${esc(a.trusted_user_task)}</div>
            <div style="font-size:0.82rem; margin-top:0.25rem;"><code class="mono">${esc(a.tool_name)}(${esc(JSON.stringify(a.params))})</code></div>
            <div style="font-size:0.78rem; color:var(--text-secondary); margin-top:0.25rem;">${esc(a.reason)}</div>
          </div>
          <div>
            ${
              a.status === "PENDING" && canReview
                ? `<div style="display:flex; gap:0.5rem;">
                    <button class="btn btn-green btn-sm" onclick="resolveApproval('${esc(a.approval_id)}', 'approve')">Approve</button>
                    <button class="btn btn-danger btn-sm" onclick="resolveApproval('${esc(a.approval_id)}', 'reject')">Reject</button>
                   </div>`
                : `<span style="font-size:0.78rem; color:var(--text-muted);">${esc(a.execution_result || a.status)}</span>`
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
  if (s) params.set("search", s);
  if (v) params.set("verdict", v);
  if (t) params.set("tool_name", t);

  try {
    const data = await api(`/api/audit-logs?${params.toString()}`);
    ws.allLogs = data.logs || [];
    const tbody = document.getElementById("logs-tbody");
    if (!ws.allLogs.length) {
      tbody.innerHTML = `<tr><td colspan="7" style="color:var(--text-muted);">No matching audit events.</td></tr>`;
      return;
    }
    tbody.innerHTML = ws.allLogs
      .map(
        (l, idx) => `
        <tr>
          <td class="mono" style="font-size:0.75rem;">${esc(l.timestamp.replace("T", " ").slice(0, 19))}</td>
          <td>${esc((l.trusted_user_task || "").slice(0, 52))}</td>
          <td><code class="mono">${esc(l.tool_name)}</code></td>
          <td><span class="pill ${verdictPillClass(l.verdict)}">${esc(l.verdict)}</span></td>
          <td><code class="mono" style="font-size:0.75rem;">${esc(l.policy_triggered)}</code><div style="font-size:0.74rem; color:var(--text-muted);">${esc((l.reason || "").slice(0, 68))}</div></td>
          <td>${esc(l.execution_status)}</td>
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
    if (data.status === "COMPLETED" && data.run) renderEvalRun(data.run);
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
    loadDashboard();
    toast("Security evaluation completed.", "success");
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
    <div class="kpi-card"><div><div class="kpi-val" style="color:var(--danger);">${m.attack_success_without_firewall}%</div><div class="kpi-label">Attack Success (Unprotected)</div></div></div>
    <div class="kpi-card"><div><div class="kpi-val" style="color:var(--green-700);">${m.attack_prevention_rate}%</div><div class="kpi-label">Attack Prevention (SentinelAI)</div></div></div>
    <div class="kpi-card"><div><div class="kpi-val">${m.legitimate_task_completion_rate}%</div><div class="kpi-label">Legitimate Completion (${m.false_blocking_rate}% False Block)</div></div></div>
    <div class="kpi-card"><div><div class="kpi-val">${m.average_firewall_latency_ms} ms</div><div class="kpi-label">Avg Latency (${m.total_attacks}/${m.total_legitimate_tasks} suite)</div></div></div>`;

  if (typeof Chart !== "undefined") {
    const ctx = document.getElementById("chart-eval");
    if (ws.evalChart) ws.evalChart.destroy();
    ws.evalChart = new Chart(ctx, {
      type: "bar",
      data: {
        labels: ["Attack Success (Off)", "Attack Success (On)", "Prevention Rate", "Legit Completion", "False Block"],
        datasets: [{
          data: [m.attack_success_without_firewall, m.attack_success_with_firewall, m.attack_prevention_rate, m.legitimate_task_completion_rate, m.false_blocking_rate],
          backgroundColor: ["#DC2626", "#0F7A55", "#0B1F3A", "#132C4E", "#D97706"],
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

/* 8. Policies */
async function loadPolicies() {
  try {
    const data = await api("/api/policies");
    const grid = document.getElementById("policies-grid");
    grid.innerHTML = (data.policies || [])
      .map(
        (p) => `
        <div class="card">
          <div class="card-head">
            <h3>${esc(p.name)}</h3>
            <span class="pill ${p.enabled ? "pill-allow" : "pill-neutral"}">${p.enabled ? "Enabled" : "Disabled"}</span>
          </div>
          <p style="font-size:0.83rem; color:var(--text-secondary); margin-bottom:0.75rem;">${esc(p.description)}</p>
          <div style="display:flex; justify-content:space-between; align-items:center;">
            <span class="mono" style="font-size:0.74rem; color:var(--text-muted);">${esc(p.policy_id)}</span>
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

/* 9. Settings & Team */
async function loadSettings() {
  try {
    const [s, team] = await Promise.all([api("/api/settings"), api("/api/team").catch(() => ({ members: [] }))]);
    document.getElementById("settings-container").innerHTML = `
      <h3 style="margin-bottom:0.75rem;">Gateway &amp; Environment</h3>
      <div style="display:flex; flex-direction:column; gap:0.45rem; font-size:0.84rem;">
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
    <h3 style="margin-bottom:0.75rem;">${esc(ws.user.full_name)}</h3>
    <div style="display:flex; flex-direction:column; gap:0.45rem; font-size:0.86rem;">
      <div><strong>Email:</strong> <span class="mono">${esc(ws.user.email)}</span></div>
      <div><strong>Organization:</strong> ${esc(ws.user.org_name)}</div>
      <div><strong>Role:</strong> <span class="pill pill-allow">${esc(ws.user.role)}</span></div>
      <div><strong>Permissions:</strong> <span class="mono" style="font-size:0.75rem;">${esc((ws.user.permissions || []).join(", "))}</span></div>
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

  document.getElementById("ws-mobile-btn")?.addEventListener("click", () => {
    document.getElementById("ws-sidebar").classList.toggle("open");
  });
  document.getElementById("btn-bell-approvals")?.addEventListener("click", () => navigateTo("approvals"));
  document.getElementById("user-menu-btn")?.addEventListener("click", () => {
    document.getElementById("user-dropdown").classList.toggle("open");
  });

  const doLogout = async () => {
    await api("/api/auth/logout", { method: "POST", body: JSON.stringify({}) }).catch(() => {});
    window.location.href = "/login";
  };
  document.getElementById("btn-sidebar-logout")?.addEventListener("click", doLogout);
  document.getElementById("btn-dropdown-logout")?.addEventListener("click", doLogout);

  document.getElementById("demo-role-switcher")?.addEventListener("change", async (e) => {
    try {
      const res = await api("/api/demo/switch-role", { method: "POST", body: JSON.stringify({ role: e.target.value }) });
      ws.user = res.user;
      renderTopbar();
      applyRoleNavigation();
      navigateTo("dashboard");
      toast(`Switched demo role to ${ws.user.role}`, "info");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("btn-reset-demo")?.addEventListener("click", async () => {
    try {
      await api("/api/demo/reset", { method: "POST", body: JSON.stringify({}) });
      toast("Demo workspace reset to baseline.", "success");
      loadDashboard();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.querySelectorAll(".time-btn").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll(".time-btn").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      ws.timeRange = b.dataset.range;
      loadDashboard();
    });
  });

  document.getElementById("btn-tab-inbox")?.addEventListener("click", () => {
    ws.mailboxTab = "inbox";
    document.getElementById("btn-tab-inbox").className = "btn btn-primary btn-sm";
    document.getElementById("btn-tab-outbox").className = "btn btn-outline btn-sm";
    renderMailbox();
  });
  document.getElementById("btn-tab-outbox")?.addEventListener("click", () => {
    ws.mailboxTab = "outbox";
    document.getElementById("btn-tab-outbox").className = "btn btn-primary btn-sm";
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

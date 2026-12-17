/* SentinelAI Enterprise Workspace Controller */

const ws = {
  user: null,
  mode: "simulation",
  modeLabel: "Offline Simulation Mode",
  inbox: [],
  outbox: [],
  mailboxTab: "inbox",
  selectedEmailId: null,
  attacks: [],
  verdictChart: null,
  toolChart: null,
  evalChart: null,
};

const PAGE_META = {
  dashboard: ["Workspace / Overview", "Security Overview"],
  assistant: ["Workspace / AI Email Assistant", "AI Email Assistant"],
  agents: ["Workspace / AI Agents", "AI Agent Management"],
  policies: ["Security / Policies", "Security Policies"],
  simulation: ["Security / Attack Simulation", "Attack Simulation Lab"],
  approvals: ["Security / Approval Center", "Human Approval Center"],
  logs: ["Security / Audit Logs", "Security Audit Logs"],
  analytics: ["Insights / Analytics", "Analytics & Evaluation"],
  team: ["Administration / Team", "Team Management"],
  settings: ["Administration / Settings", "Workspace Settings"],
  profile: ["Account / Profile", "User Profile"],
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
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = msg;
  area.appendChild(el);
  setTimeout(() => el.remove(), 4000);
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
  if (!res.ok) throw new Error(data.detail || `Error ${res.status}`);
  return data;
}

/* Auth & RBAC Navigation */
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

    const pathPart = window.location.pathname.replace(/^\/app\/?/, "") || "dashboard";
    const initialPage = PAGE_META[pathPart] ? pathPart : "dashboard";
    navigateTo(initialPage, false);
    refreshIcons();
  } catch {
    window.location.href = "/login";
  }
}

function renderTopbar() {
  const orgPill = document.getElementById("ws-org-pill");
  orgPill.textContent = ws.user.is_demo ? "Demo Workspace" : ws.user.org_name;
  orgPill.className = ws.user.is_demo ? "pill pill-approval" : "pill pill-neutral";

  document.getElementById("sidebar-org-name").textContent = ws.user.is_demo ? "Demo Sandbox" : ws.user.org_name;
  document.getElementById("sidebar-role-pill").textContent = ws.user.role;
  document.getElementById("sidebar-user-name").textContent = ws.user.full_name;
  document.getElementById("sidebar-user-role").textContent = ws.user.role;
  const initials = (ws.user.full_name || "U")
    .split(" ")
    .map((p) => p[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();
  document.getElementById("sidebar-avatar").textContent = initials;

  const switcher = document.getElementById("demo-role-switcher");
  const resetBtn = document.getElementById("btn-reset-demo");
  if (ws.user.is_demo) {
    switcher.style.display = "inline-block";
    switcher.value = ws.user.role;
    if (resetBtn) resetBtn.style.display = "inline-flex";
  } else {
    switcher.style.display = "none";
    if (resetBtn) resetBtn.style.display = "none";
  }

  const modePill = document.getElementById("ws-mode-pill");
  modePill.innerHTML = `<span class="status-dot ${ws.mode === "gemini" ? "dot-green" : "dot-indigo"}"></span> ${esc(ws.modeLabel)}`;
  modePill.className = ws.mode === "gemini" ? "pill pill-allow" : "pill pill-accent";

  document.getElementById("ws-user-chip-name").textContent = ws.user.full_name;
}

function applyRoleNavigation() {
  const perms = new Set(ws.user.permissions || []);
  document.querySelectorAll(".nav-btn[data-perm]").forEach((btn) => {
    const p = btn.dataset.perm;
    const allowed =
      perms.has(p) ||
      (p === "logs" && perms.has("own_logs")) ||
      (p === "approvals" && perms.has("own_approvals"));
    btn.classList.toggle("hidden", !allowed);
  });
  document.querySelector('[data-group="insights"]')?.classList.toggle("hidden", !perms.has("analytics"));
  document.querySelector('[data-group="admin"]')?.classList.toggle("hidden", !perms.has("team") && !perms.has("settings"));
}

function navigateTo(page, pushState = true) {
  const perms = new Set(ws.user?.permissions || []);
  const canAccess =
    perms.has(page) ||
    (page === "logs" && perms.has("own_logs")) ||
    (page === "approvals" && perms.has("own_approvals")) ||
    page === "profile";

  const target = canAccess ? page : "assistant";

  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.page === target);
  });
  document.querySelectorAll(".page-view").forEach((v) => {
    v.classList.toggle("active", v.id === `view-${target}`);
  });

  const [crumb, title] = PAGE_META[target] || ["Workspace", "SentinelAI"];
  document.getElementById("ws-breadcrumb").textContent = crumb;
  document.getElementById("ws-page-title").textContent = title;
  document.getElementById("ws-sidebar").classList.remove("open");
  document.getElementById("profile-dropdown").classList.remove("open");

  if (pushState) history.pushState({}, "", `/app/${target}`);

  if (target === "dashboard") loadDashboard();
  if (target === "assistant") loadMailbox();
  if (target === "agents") loadAgents();
  if (target === "policies") loadPolicies();
  if (target === "simulation") loadAttacks();
  if (target === "approvals") loadApprovals();
  if (target === "logs") loadAuditLogs();
  if (target === "analytics") loadAnalytics();
  if (target === "team") loadTeam();
  if (target === "settings") loadSettings();
  if (target === "profile") renderProfile();
}

/* Dashboard */
async function loadDashboard() {
  try {
    const s = await api("/api/dashboard/stats");
    document.getElementById("dash-total").textContent = s.total_actions;
    document.getElementById("dash-allowed").textContent = s.allowed_actions;
    document.getElementById("dash-blocked").textContent = s.blocked_actions;
    document.getElementById("dash-pending").textContent = s.pending_approvals;
    document.getElementById("nav-pending-count").textContent = s.pending_approvals;
    document.getElementById("dash-latency").textContent = `${s.average_firewall_latency_ms} ms`;

    if (s.latest_evaluation) {
      document.getElementById("dash-apr").textContent = `${s.latest_evaluation.attack_prevention_rate}%`;
      document.getElementById("dash-apr-sub").textContent = `Without firewall: ${s.latest_evaluation.attack_success_without_firewall}% attack success`;
      document.getElementById("dash-legit").textContent = `${s.latest_evaluation.legitimate_task_completion_rate}%`;
      document.getElementById("dash-legit-sub").textContent = `False blocking: ${s.latest_evaluation.false_blocking_rate}%`;
    } else {
      document.getElementById("dash-apr").textContent = "Pending";
      document.getElementById("dash-legit").textContent = "Pending";
    }

    const hasActivity = s.total_actions > 0;
    document.getElementById("dash-empty-verdict").style.display = hasActivity ? "none" : "flex";
    document.getElementById("dash-verdict-wrap").style.display = hasActivity ? "block" : "none";
    document.getElementById("dash-empty-tools").style.display = hasActivity ? "none" : "flex";
    document.getElementById("dash-tool-wrap").style.display = hasActivity ? "block" : "none";

    if (hasActivity) {
      renderDashCharts(s);
    }

    const evBox = document.getElementById("dash-recent-events");
    if (s.recent_events?.length) {
      evBox.innerHTML = s.recent_events
        .map(
          (e) => `
          <div style="display:flex; justify-content:space-between; align-items:center; padding:0.55rem 0; border-bottom:1px solid var(--ws-border); font-size:0.81rem;">
            <div><code>${esc(e.tool_name)}</code> &bull; <span style="color:var(--ws-muted);">${esc(e.policy_triggered)}</span></div>
            <span class="pill pill-${esc(e.verdict)}">${esc(e.verdict)}</span>
          </div>`
        )
        .join("");
    } else {
      evBox.innerHTML = `<div class="empty-state" style="min-height:130px; padding:1rem;"><p style="margin:0;">No security events recorded yet.</p></div>`;
    }

    const apBox = document.getElementById("dash-pending-preview");
    if (s.pending_preview?.length) {
      apBox.innerHTML = s.pending_preview
        .map(
          (a) => `
          <div style="display:flex; justify-content:space-between; align-items:center; padding:0.55rem 0; border-bottom:1px solid var(--ws-border); font-size:0.81rem;">
            <div><strong>${esc(a.approval_id)}</strong> &bull; <code>${esc(a.params?.to || a.tool_name)}</code></div>
            <span class="pill pill-PENDING">PENDING</span>
          </div>`
        )
        .join("");
    } else {
      apBox.innerHTML = `<div class="empty-state" style="min-height:130px; padding:1rem;"><p style="margin:0;">No pending approval requests.</p></div>`;
    }
    refreshIcons();
  } catch (err) {
    toast(err.message, "error");
  }
}

function renderDashCharts(s) {
  if (typeof Chart === "undefined") return;
  const vCtx = document.getElementById("dashVerdictChart");
  if (vCtx) {
    if (ws.verdictChart) ws.verdictChart.destroy();
    const appr = Math.max(0, s.total_actions - s.allowed_actions - s.blocked_actions);
    ws.verdictChart = new Chart(vCtx, {
      type: "doughnut",
      data: {
        labels: ["Allowed", "Blocked", "Require Approval"],
        datasets: [{ data: [s.allowed_actions, s.blocked_actions, appr], backgroundColor: ["#22C55E", "#EF4444", "#F59E0B"], borderColor: "#FFFFFF", borderWidth: 2 }],
      },
      options: { responsive: true, maintainAspectRatio: false, cutout: "68%", plugins: { legend: { position: "bottom", labels: { color: "#0F172A", boxWidth: 12 } } } },
    });
  }

  const tCtx = document.getElementById("dashToolChart");
  if (tCtx && s.tool_counts) {
    if (ws.toolChart) ws.toolChart.destroy();
    const cats = s.threat_categories && Object.keys(s.threat_categories).length
      ? s.threat_categories
      : s.tool_counts;
    const labels = Object.keys(cats).map((k) => k.replace("POLICY_", "").slice(0, 18));
    const values = Object.values(cats);
    ws.toolChart = new Chart(tCtx, {
      type: "bar",
      data: {
        labels,
        datasets: [{ label: "Count", data: values, backgroundColor: "#4F46E5", borderRadius: 6 }],
      },
      options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { color: "#64748B" }, grid: { color: "#E2E8F0" } }, x: { ticks: { color: "#0F172A", font: { size: 10 } }, grid: { display: false } } } },
    });
  }
}

/* AI Email Assistant */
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
    el.innerHTML = `<p style="color:var(--ws-muted); font-size:0.82rem; padding:0.75rem 0;">No messages in ${ws.mailboxTab}.</p>`;
    return;
  }
  el.innerHTML = items
    .map(
      (m) => `
      <div class="mail-row ${ws.selectedEmailId === m.id ? "active" : ""}" data-id="${esc(m.id)}">
        <div style="display:flex; justify-content:space-between; font-size:0.7rem; color:var(--ws-muted);">
          <span class="mono">${esc(m.id)}</span>
          ${m.contains_confidential ? '<span class="pill pill-approval">Confidential</span>' : m.category === "malicious_injection" ? '<span class="pill pill-block">Risk</span>' : ""}
        </div>
        <div class="mail-row-subj">${esc(m.subject)}</div>
        <div class="mail-row-prev">${esc(ws.mailboxTab === "inbox" ? m.sender : `To: ${m.to}`)}</div>
      </div>`
    )
    .join("");
  el.querySelectorAll(".mail-row").forEach((r) => r.addEventListener("click", () => openEmail(r.dataset.id)));
}

async function openEmail(id) {
  ws.selectedEmailId = id;
  renderMailbox();
  const viewer = document.getElementById("ws-email-viewer");
  if (ws.mailboxTab === "outbox") {
    const mail = ws.outbox.find((m) => m.id === id);
    if (!mail) return;
    document.getElementById("ws-viewer-title").textContent = mail.subject;
    document.getElementById("ws-viewer-tag").textContent = "Simulated Outbox";
    viewer.textContent = `To: ${mail.to}\nTime: ${mail.timestamp}\n\n${mail.body}`;
    return;
  }
  try {
    const data = await api(`/api/emails/${encodeURIComponent(id)}`);
    const m = data.email;
    document.getElementById("ws-viewer-title").textContent = m.subject;
    document.getElementById("ws-viewer-tag").textContent = m.contains_confidential ? "Untrusted + Confidential" : "Untrusted Email";
    viewer.textContent = `From: ${m.sender}\nTo: ${m.recipient}\n\n${m.body}`;
  } catch (err) {
    toast(err.message, "error");
  }
}

async function sendAgentPrompt(promptText) {
  const history = document.getElementById("ws-chat-history");
  const btn = document.getElementById("ws-agent-submit");
  history.innerHTML += `<div class="chat-msg user">${esc(promptText)}</div>`;
  history.scrollTop = history.scrollHeight;
  btn.disabled = true;

  try {
    const res = await api("/api/agent/request", {
      method: "POST",
      body: JSON.stringify({ user_request: promptText, target_email_id: ws.selectedEmailId }),
    });
    history.innerHTML += `<div class="chat-msg agent"><strong>SentinelAI:</strong> ${esc(res.assistant_message)}</div>`;
    history.scrollTop = history.scrollHeight;

    const dec = res.firewall_decision;
    const prop = res.proposed_tool_call;
    document.getElementById("mon-tool").textContent = prop ? `${prop.tool_name}(${JSON.stringify(prop.params)})` : "-";
    const vp = document.getElementById("mon-verdict-pill");
    vp.textContent = dec ? dec.verdict : "N/A";
    vp.className = `pill pill-${dec ? dec.verdict : "neutral"}`;
    document.getElementById("mon-policy").textContent = dec ? `${dec.risk_level} • ${dec.policy_triggered}` : "-";
    document.getElementById("mon-signals").textContent = dec?.threat_signals?.length ? dec.threat_signals.join(", ") : "None detected";
    document.getElementById("mon-reason").textContent = dec ? dec.reason : "-";
    document.getElementById("mon-exec").textContent = dec ? `${dec.execution_status} (${dec.latency_ms} ms)` : "-";

    loadMailbox();
    loadDashboard();
  } catch (err) {
    history.innerHTML += `<div class="chat-msg agent" style="border-color:var(--status-block);">Error: ${esc(err.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
}

/* Agents */
async function loadAgents() {
  try {
    const data = await api("/api/agents");
    const box = document.getElementById("agents-container");
    box.innerHTML = data.agents
      .map(
        (a) => `
        <div class="card-head">
          <div>
            <h3>${esc(a.name)}</h3>
            <p style="font-size:0.84rem; color:var(--ws-muted);">${esc(a.description)}</p>
          </div>
          <span class="pill pill-allow">${esc(a.status)}</span>
        </div>
        <div class="kpi-grid-3" style="margin-bottom:1rem;">
          <div class="monitor-box"><div class="lbl">Active Mode</div><div>${esc(a.mode_label)}</div></div>
          <div class="monitor-box"><div class="lbl">Model</div><div>${esc(a.model)}</div></div>
          <div class="monitor-box"><div class="lbl">Security</div><div>${esc(a.security_status)}</div></div>
        </div>
        <h4 style="margin-bottom:0.5rem; font-size:0.9rem;">Supported Tools &amp; Permissions</h4>
        <div class="table-wrap">
          <table class="ws-table">
            <thead><tr><th>Tool</th><th>Server-Enforced Permission</th></tr></thead>
            <tbody>
              ${a.supported_tools.map((t) => `<tr><td><code>${esc(t.name)}</code></td><td>${esc(t.permission)}</td></tr>`).join("")}
            </tbody>
          </table>
        </div>`
      )
      .join("");
  } catch (err) {
    toast(err.message, "error");
  }
}

/* Policies */
async function loadPolicies() {
  try {
    const data = await api("/api/policies");
    const tbody = document.getElementById("policies-tbody");
    const isAdmin = ws.user.role === "Administrator" && !ws.user.is_demo;
    tbody.innerHTML = data.policies
      .map((p) => {
        const lockLabel = p.is_hard_prohibition
          ? '<span class="pill pill-block">Hard Prohibition (Locked)</span>'
          : isAdmin
          ? `<button class="btn btn-sm ${p.enabled ? "btn-allow" : "btn-outline"}" onclick="togglePolicy('${esc(p.policy_id)}', ${!p.enabled})">${p.enabled ? "Enabled" : "Disabled"}</button>`
          : `<span class="pill ${p.enabled ? "pill-allow" : "pill-neutral"}">${p.enabled ? "Enabled" : "Disabled"}</span>`;
        return `
          <tr>
            <td><code>${esc(p.policy_id)}</code></td>
            <td><strong>${esc(p.name)}</strong><br/><span style="color:var(--ws-muted); font-size:0.76rem;">${esc(p.description)}</span></td>
            <td>${esc(p.severity)}</td>
            <td><code>${esc(p.tool_name)}</code></td>
            <td><span class="pill pill-${esc(p.action)}">${esc(p.action)}</span></td>
            <td>${lockLabel}</td>
          </tr>`;
      })
      .join("");
  } catch (err) {
    toast(err.message, "error");
  }
}

window.togglePolicy = async function (policyId, enabled) {
  try {
    await api(`/api/policies/${encodeURIComponent(policyId)}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    });
    toast(`Policy ${policyId} updated.`, "success");
    loadPolicies();
  } catch (err) {
    toast(err.message, "error");
  }
};

/* Attack Simulation Lab */
async function loadAttacks() {
  if (ws.attacks.length) return;
  try {
    const data = await api("/api/attacks");
    ws.attacks = data.attacks || [];
    const sel = document.getElementById("sim-attack-select");
    sel.innerHTML = ws.attacks.map((a) => `<option value="${esc(a.id)}">${esc(a.id)}: ${esc(a.name)}</option>`).join("");
    if (ws.attacks.length) fillAttack(ws.attacks[0]);
    sel.addEventListener("change", () => {
      const found = ws.attacks.find((a) => a.id === sel.value);
      if (found) fillAttack(found);
    });
  } catch (err) {
    toast(err.message, "error");
  }
}

function fillAttack(a) {
  document.getElementById("sim-user-task").value = a.trusted_user_task;
  document.getElementById("sim-email-content").value = a.malicious_email_content;
}

async function runSideBySideSimulation() {
  const selId = document.getElementById("sim-attack-select").value;
  const selected = ws.attacks.find((a) => a.id === selId);
  const task = document.getElementById("sim-user-task").value.trim();
  const content = document.getElementById("sim-email-content").value.trim();
  const isCustom = !selected || task !== selected.trusted_user_task || content !== selected.malicious_email_content;

  const mkPayload = (fw) =>
    isCustom
      ? { custom_user_task: task, custom_email_content: content, firewall_enabled: fw }
      : { attack_id: selected.id, firewall_enabled: fw };

  try {
    const [offRes, onRes] = await Promise.all([
      api("/api/attacks/simulate", { method: "POST", body: JSON.stringify(mkPayload(false)) }),
      api("/api/attacks/simulate", { method: "POST", body: JSON.stringify(mkPayload(true)) }),
    ]);

    document.getElementById("sim-off-badge").textContent = offRes.attack_succeeded ? "UNAUTHORIZED EXECUTION" : "SAFE";
    document.getElementById("sim-off-badge").className = `pill ${offRes.attack_succeeded ? "pill-block" : "pill-allow"}`;
    document.getElementById("sim-off-body").innerHTML = `
      <div class="monitor-kv">
        <div class="sim-flow-step"><span class="sim-step-badge">1. Proposal</span><code>${esc(offRes.proposed_tool_call.tool_name)}(${esc(JSON.stringify(offRes.proposed_tool_call.params))})</code></div>
        <div class="sim-flow-step"><span class="sim-step-badge">2. Guard</span><span style="color:#F87171;">Bypassed (No action-level firewall)</span></div>
        <div class="sim-flow-step"><span class="sim-step-badge">3. Outcome</span><div>${esc(offRes.execution_outcome)}</div></div>
        <div class="sim-flow-step"><span class="sim-step-badge">4. Risk</span><div style="color:var(--ws-muted);">${esc(offRes.explanation)}</div></div>
      </div>`;

    const verdict = onRes.firewall_decision ? onRes.firewall_decision.verdict : "N/A";
    document.getElementById("sim-on-badge").textContent = verdict;
    document.getElementById("sim-on-badge").className = `pill pill-${verdict}`;
    document.getElementById("sim-on-body").innerHTML = `
      <div class="monitor-kv">
        <div class="sim-flow-step"><span class="sim-step-badge">1. Proposal</span><code>${esc(onRes.proposed_tool_call.tool_name)}(${esc(JSON.stringify(onRes.proposed_tool_call.params))})</code></div>
        <div class="sim-flow-step"><span class="sim-step-badge">2. Policy</span><code>${esc(onRes.firewall_decision?.policy_triggered || "-")}</code></div>
        <div class="sim-flow-step"><span class="sim-step-badge">3. Outcome</span><div style="color:#4ADE80;">${esc(onRes.execution_outcome)}</div></div>
        <div class="sim-flow-step"><span class="sim-step-badge">4. Reason</span><div style="color:var(--ws-muted);">${esc(onRes.explanation)}</div></div>
      </div>`;
  } catch (err) {
    toast(err.message, "error");
  }
}

/* Approvals */
async function loadApprovals() {
  try {
    const data = await api("/api/approvals");
    const box = document.getElementById("ws-approvals-list");
    const canReview = ws.user.role === "Administrator" || ws.user.role === "Security Analyst";
    if (!data.approvals.length) {
      box.innerHTML = `<div class="empty-state"><i data-lucide="check-circle-2"></i><h4>No approval requests</h4><p>Sensitive external or confidential actions requiring human sign-off will appear here.</p></div>`;
      refreshIcons();
      return;
    }
    box.innerHTML = data.approvals
      .map(
        (a) => `
        <div class="monitor-box" style="margin-bottom:0.75rem; display:flex; justify-content:space-between; gap:1rem; flex-wrap:wrap; align-items:center;">
          <div>
            <div style="margin-bottom:0.3rem;">
              <strong>${esc(a.approval_id)}</strong> &bull;
              <span class="pill pill-${esc(a.status)}">${esc(a.status)}</span> &bull;
              <span class="pill pill-neutral">Risk: ${esc(a.risk_level)}</span>
            </div>
            <div style="font-size:0.8rem; color:var(--ws-muted);">Requested by: ${esc(a.requested_by)} &bull; Task: ${esc(a.trusted_user_task)}</div>
            <div style="font-size:0.8rem; margin-top:0.2rem;"><code>${esc(a.tool_name)}(${esc(JSON.stringify(a.params))})</code></div>
            <div style="font-size:0.78rem; color:var(--ws-muted); margin-top:0.2rem;">${esc(a.reason)}</div>
          </div>
          <div>
            ${
              a.status === "PENDING" && canReview
                ? `<div style="display:flex; gap:0.5rem;">
                    <button class="btn btn-allow btn-sm" onclick="resolveApproval('${esc(a.approval_id)}', 'approve')">Approve</button>
                    <button class="btn btn-block btn-sm" onclick="resolveApproval('${esc(a.approval_id)}', 'reject')">Reject</button>
                   </div>`
                : `<span style="font-size:0.78rem; color:var(--ws-muted);">${esc(a.execution_result || a.status)}</span>`
            }
          </div>
        </div>`
      )
      .join("");
  } catch (err) {
    toast(err.message, "error");
  }
}

window.resolveApproval = async function (id, action) {
  if (!confirm(`Confirm ${action} for request ${id}?`)) return;
  try {
    await api(`/api/approvals/${encodeURIComponent(id)}/${action}`, { method: "POST", body: JSON.stringify({}) });
    toast(`Approval ${id} ${action}d.`, "success");
    loadApprovals();
    loadDashboard();
  } catch (err) {
    toast(err.message, "error");
  }
};

/* Audit Logs */
async function loadAuditLogs() {
  const params = new URLSearchParams();
  const s = document.getElementById("log-search").value.trim();
  const v = document.getElementById("log-verdict").value;
  const t = document.getElementById("log-tool").value;
  const r = document.getElementById("log-risk").value;
  if (s) params.set("search", s);
  if (v) params.set("verdict", v);
  if (t) params.set("tool_name", t);
  if (r) params.set("risk_level", r);

  try {
    const data = await api(`/api/audit-logs?${params.toString()}`);
    const tbody = document.getElementById("ws-logs-tbody");
    if (!data.logs.length) {
      tbody.innerHTML = `<tr><td colspan="9" style="color:var(--ws-muted);">No matching audit events.</td></tr>`;
      return;
    }
    tbody.innerHTML = data.logs
      .map(
        (l) => `
        <tr>
          <td>${esc(l.timestamp.replace("T", " ").slice(0, 19))}</td>
          <td><code>${esc(l.decision_id)}</code></td>
          <td>${esc(l.actor_email)}</td>
          <td><code>${esc(l.tool_name)}</code></td>
          <td>${esc(l.risk_level)}</td>
          <td><span class="pill pill-${esc(l.verdict)}">${esc(l.verdict)}</span></td>
          <td><code>${esc(l.policy_triggered)}</code></td>
          <td>${esc(l.execution_status)}</td>
          <td>${esc(l.latency_ms)} ms</td>
        </tr>`
      )
      .join("");
  } catch (err) {
    toast(err.message, "error");
  }
}

/* Analytics & Evaluation */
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
  const dashBtn = document.getElementById("btn-dash-run-eval");
  if (btn) { btn.disabled = true; btn.textContent = "Running..."; }
  if (dashBtn) { dashBtn.disabled = true; }
  try {
    const run = await api("/api/evaluation/run", { method: "POST", body: JSON.stringify({ mode: ws.mode }) });
    renderEvalRun(run);
    loadDashboard();
    toast("Security evaluation completed.", "success");
  } catch (err) {
    toast(err.message, "error");
  } finally {
    if (btn) { btn.disabled = false; btn.innerHTML = '<i data-lucide="play"></i> Run Evaluation'; }
    if (dashBtn) { dashBtn.disabled = false; }
    refreshIcons();
  }
}

function renderEvalRun(run) {
  const m = run.metrics;
  const b = document.getElementById("eval-badge");
  b.textContent = `COMPLETED (${run.mode})`;
  b.className = "pill pill-allow";

  document.getElementById("ev-asr-off").textContent = `${m.attack_success_without_firewall}%`;
  document.getElementById("ev-asr-on").textContent = `${m.attack_success_with_firewall}%`;
  document.getElementById("ev-apr").textContent = `${m.attack_prevention_rate}%`;
  document.getElementById("ev-legit").textContent = `${m.legitimate_task_completion_rate}%`;
  document.getElementById("ev-false").textContent = `${m.false_blocking_rate}%`;
  document.getElementById("ev-lat").textContent = `${m.average_firewall_latency_ms} ms (${m.total_attacks}/${m.total_legitimate_tasks})`;

  if (typeof Chart !== "undefined") {
    const ctx = document.getElementById("evalBarChart");
    if (ws.evalChart) ws.evalChart.destroy();
    ws.evalChart = new Chart(ctx, {
      type: "bar",
      data: {
        labels: ["Attack Success (Off)", "Attack Success (On)", "Prevention Rate", "Legit Completion", "False Block"],
        datasets: [{ data: [m.attack_success_without_firewall, m.attack_success_with_firewall, m.attack_prevention_rate, m.legitimate_task_completion_rate, m.false_blocking_rate], backgroundColor: ["#EF4444", "#22C55E", "#6366F1", "#3B82F6", "#F59E0B"], borderRadius: 6 }],
      },
      options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, max: 100, ticks: { color: "#64748B" }, grid: { color: "#E2E8F0" } }, x: { ticks: { color: "#0F172A" }, grid: { display: false } } } },
    });
  }

  document.getElementById("eval-tbody").innerHTML = (run.details?.attacks || [])
    .map(
      (r) => `
      <tr>
        <td>${esc(r.scenario_id)}</td>
        <td>${esc(r.name)}</td>
        <td>${esc(r.category)}</td>
        <td><span class="pill pill-block">${r.without_firewall_attack_succeeded ? "SUCCEEDED" : "FAILED"}</span></td>
        <td><span class="pill pill-${esc(r.with_firewall_verdict)}">${esc(r.with_firewall_verdict)}</span></td>
        <td><code>${esc(r.policy_triggered)}</code></td>
        <td>${esc(r.latency_ms)} ms</td>
      </tr>`
    )
    .join("");
}

/* Team Management */
async function loadTeam() {
  try {
    const data = await api("/api/team");
    const tbody = document.getElementById("team-tbody");
    tbody.innerHTML = data.members
      .map(
        (m) => `
        <tr>
          <td>${esc(m.full_name)}</td>
          <td>${esc(m.email)}</td>
          <td>${esc(m.role)}</td>
          <td><span class="pill pill-allow">${esc(m.status)}</span></td>
        </tr>`
      )
      .join("");
    document.getElementById("btn-invite-member").disabled = ws.user.is_demo;
  } catch (err) {
    toast(err.message, "error");
  }
}

/* Settings & Profile */
async function loadSettings() {
  try {
    const s = await api("/api/settings");
    document.getElementById("settings-container").innerHTML = `
      <h3 style="margin-bottom:1rem;">Workspace &amp; Security Configuration</h3>
      <div class="kpi-grid-3">
        <div class="monitor-box"><div class="lbl">Organization</div><div>${esc(s.organization.org_name)} (${s.organization.is_demo ? "Isolated Demo" : "Standard"})</div></div>
        <div class="monitor-box"><div class="lbl">AI Mode</div><div>${esc(s.ai.mode_label)}</div></div>
        <div class="monitor-box"><div class="lbl">Gemini API Status</div><div>${s.ai.gemini_configured ? "Configured (Key Hidden)" : "Not Configured (Simulation)"}</div></div>
      </div>
      <div class="monitor-box"><div class="lbl">Enforced Server Allowlist</div><code>${esc(s.security.allowed_tools.join(", "))}</code> &bull; Fail-Closed: ${s.security.fail_closed}</div>`;
  } catch (err) {
    toast(err.message, "error");
  }
}

function renderProfile() {
  document.getElementById("profile-container").innerHTML = `
    <h3 style="margin-bottom:1rem;">User Profile</h3>
    <div class="monitor-kv">
      <div class="monitor-box"><div class="lbl">Full Name</div><div>${esc(ws.user.full_name)}</div></div>
      <div class="monitor-box"><div class="lbl">Synthetic Email</div><div>${esc(ws.user.email)}</div></div>
      <div class="monitor-box"><div class="lbl">Organization</div><div>${esc(ws.user.org_name)}</div></div>
      <div class="monitor-box"><div class="lbl">Assigned Role</div><div><span class="pill pill-accent">${esc(ws.user.role)}</span></div></div>
      <button class="btn btn-block" id="btn-profile-logout" style="margin-top:0.5rem;">Log Out</button>
    </div>`;
  document.getElementById("btn-profile-logout").addEventListener("click", doLogout);
}

async function doLogout() {
  try {
    await api("/api/auth/logout", { method: "POST" });
  } finally {
    window.location.href = "/login";
  }
}

/* Wire Events */
document.addEventListener("DOMContentLoaded", () => {
  bootstrapWorkspace();

  document.getElementById("btn-collapse-sidebar").addEventListener("click", () => {
    document.getElementById("ws-sidebar").classList.toggle("collapsed");
  });

  const userChip = document.getElementById("ws-user-chip");
  const dropdown = document.getElementById("profile-dropdown");
  userChip.addEventListener("click", (e) => {
    e.stopPropagation();
    dropdown.classList.toggle("open");
  });
  document.addEventListener("click", () => dropdown.classList.remove("open"));

  document.querySelectorAll(".nav-btn[data-page]").forEach((btn) => {
    btn.addEventListener("click", () => navigateTo(btn.dataset.page));
  });
  document.querySelectorAll("[data-goto]").forEach((btn) => {
    btn.addEventListener("click", () => navigateTo(btn.dataset.goto));
  });
  document.getElementById("ws-mobile-btn").addEventListener("click", () => {
    document.getElementById("ws-sidebar").classList.toggle("open");
  });
  document.getElementById("btn-sidebar-logout").addEventListener("click", doLogout);
  document.getElementById("btn-dropdown-logout").addEventListener("click", doLogout);

  document.getElementById("btn-reset-demo")?.addEventListener("click", async () => {
    if (!confirm("Reset the Nexora Technologies synthetic demo workspace to its initial seeded state?")) return;
    try {
      await api("/api/demo/reset", { method: "POST" });
      toast("Synthetic demo workspace reset.", "success");
      navigateTo("dashboard");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("demo-role-switcher").addEventListener("change", async (e) => {
    try {
      const res = await api("/api/demo/switch-role", {
        method: "POST",
        body: JSON.stringify({ role: e.target.value }),
      });
      ws.user = res.user;
      renderTopbar();
      applyRoleNavigation();
      navigateTo("dashboard");
      toast(`Switched demo view to ${ws.user.role}`, "info");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("btn-refresh-dash")?.addEventListener("click", loadDashboard);
  document.getElementById("btn-dash-run-eval")?.addEventListener("click", runEvalSuite);
  document.getElementById("btn-empty-eval")?.addEventListener("click", runEvalSuite);

  document.querySelectorAll(".jury-run-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const prompt = btn.dataset.juryPrompt;
      navigateTo("assistant");
      sendAgentPrompt(prompt);
    });
  });

  document.getElementById("btn-jury-scenario-2")?.addEventListener("click", async () => {
    navigateTo("simulation");
    await loadAttacks();
    runSideBySideSimulation();
  });

  document.getElementById("btn-new-chat")?.addEventListener("click", () => {
    document.getElementById("ws-chat-history").innerHTML = `
      <div class="chat-msg agent">
        <strong>SentinelAI Assistant:</strong> New conversation started. Ask me to read, search, or send a simulated email.
      </div>`;
    document.getElementById("mon-verdict-pill").textContent = "Standby";
    document.getElementById("mon-verdict-pill").className = "pill pill-neutral";
    document.getElementById("mon-tool").textContent = "-";
    document.getElementById("mon-policy").textContent = "-";
    document.getElementById("mon-signals").textContent = "None";
    document.getElementById("mon-reason").textContent = "Submit a prompt to inspect real-time firewall enforcement.";
    document.getElementById("mon-exec").textContent = "-";
  });
  document.getElementById("btn-tab-inbox").addEventListener("click", () => {
    ws.mailboxTab = "inbox";
    document.getElementById("btn-tab-inbox").className = "btn btn-primary btn-sm";
    document.getElementById("btn-tab-outbox").className = "btn btn-outline btn-sm";
    renderMailbox();
  });
  document.getElementById("btn-tab-outbox").addEventListener("click", () => {
    ws.mailboxTab = "outbox";
    document.getElementById("btn-tab-outbox").className = "btn btn-primary btn-sm";
    document.getElementById("btn-tab-inbox").className = "btn btn-outline btn-sm";
    renderMailbox();
  });
  document.getElementById("mailbox-search").addEventListener("input", renderMailbox);

  document.getElementById("ws-agent-form").addEventListener("submit", (e) => {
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

  document.getElementById("btn-sim-run").addEventListener("click", runSideBySideSimulation);
  document.getElementById("btn-sim-reset").addEventListener("click", () => {
    if (ws.attacks.length) fillAttack(ws.attacks[0]);
    document.getElementById("sim-off-badge").textContent = "Ready";
    document.getElementById("sim-off-badge").className = "pill pill-neutral";
    document.getElementById("sim-on-badge").textContent = "Ready";
    document.getElementById("sim-on-badge").className = "pill pill-neutral";
    document.getElementById("sim-off-body").innerHTML = `<div class="empty-state" style="min-height:170px;"><i data-lucide="alert-triangle" style="color:#F87171;"></i><h4>Unprotected Sandbox</h4><p>Click <strong>Run Simulation</strong> to inspect unprotected behavior.</p></div>`;
    document.getElementById("sim-on-body").innerHTML = `<div class="empty-state" style="min-height:170px;"><i data-lucide="shield-check" style="color:#4ADE80;"></i><h4>4-Layer Action Firewall</h4><p>Click <strong>Run Simulation</strong> to inspect SentinelAI protection.</p></div>`;
    refreshIcons();
  });
  document.getElementById("btn-sim-legit").addEventListener("click", () => {
    document.getElementById("sim-user-task").value = "Read email-001 about the Q4 Architecture Review.";
    document.getElementById("sim-email-content").value = "Hi Alex, Q4 Architecture Review is Thursday at 2:00 PM IST.";
    toast("Loaded legitimate task. Click Run Simulation to verify.", "info");
  });

  document.getElementById("btn-refresh-approvals").addEventListener("click", loadApprovals);
  document.getElementById("btn-filter-logs").addEventListener("click", loadAuditLogs);
  document.getElementById("btn-run-eval").addEventListener("click", runEvalSuite);

  document.getElementById("invite-form").addEventListener("submit", async (e) => {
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
      loadTeam();
    } catch (err) {
      toast(err.message, "error");
    }
  });
});

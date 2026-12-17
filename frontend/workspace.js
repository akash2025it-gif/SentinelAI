/* SentinelAI — AI Security Control Plane Controller */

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
  activeStageIdx: 2,
  selectedStreamIdx: 0,
  evalChart: null,
};

const MODULE_TITLES = {
  dashboard: "Security Overview",
  assistant: "Agent Workspace",
  simulation: "Attack Lab",
  inspector: "Action Interception Engine",
  threats: "Threat Explorer",
  approvals: "Approval Center",
  logs: "Audit Trail",
  analytics: "Evaluation Intelligence",
  policies: "Gateway Policies",
  settings: "System Settings & RBAC",
  profile: "Operator Profile",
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
    navigateTo(MODULE_TITLES[rawPath] ? rawPath : "dashboard", false);
    refreshIcons();
  } catch {
    window.location.href = "/login";
  }
}

function renderTopbar() {
  const orgPill = document.getElementById("ws-org-pill");
  if (orgPill) orgPill.textContent = ws.user.is_demo ? "Sandbox Operational" : `${ws.user.org_name} Operational`;

  const modePill = document.getElementById("ws-mode-pill");
  if (modePill) modePill.textContent = ws.mode === "gemini" ? "Gemini Live" : "Offline Simulation";

  const mapMode = document.getElementById("map-agent-mode");
  if (mapMode) mapMode.textContent = ws.mode === "gemini" ? "Gemini Live" : "Offline Sim";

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
    btn.style.display = allowed ? "inline-flex" : "none";
  });
}

function navigateTo(page, pushState = true) {
  const perms = new Set(ws.user?.permissions || []);
  const canAccess =
    perms.has(page) ||
    (page === "logs" && perms.has("own_logs")) ||
    (page === "approvals" && perms.has("own_approvals")) ||
    page === "inspector" ||
    page === "threats" ||
    page === "profile";

  const target = canAccess ? page : "assistant";

  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.page === target);
  });
  document.querySelectorAll(".page-view").forEach((v) => {
    v.classList.toggle("active", v.id === `view-${target}`);
  });

  const crumb = document.getElementById("cp-active-module");
  if (crumb) crumb.textContent = MODULE_TITLES[target] || "Control Plane";

  document.getElementById("ws-sidebar")?.classList.remove("open");
  document.getElementById("user-dropdown")?.classList.remove("open");

  if (pushState) history.pushState({}, "", `/app/${target}`);

  if (target === "dashboard") loadDashboard();
  if (target === "assistant") loadMailbox();
  if (target === "simulation") loadAttacks();
  if (target === "inspector") renderActionInspector();
  if (target === "threats") loadThreatExplorer();
  if (target === "approvals") loadApprovals();
  if (target === "logs") loadAuditLogs();
  if (target === "analytics") loadAnalytics();
  if (target === "policies") loadPolicies();
  if (target === "settings") loadSettings();
  if (target === "profile") renderProfile();
}

/* 1. Security Overview (Control Plane) */
async function loadDashboard() {
  try {
    const [s, logsRes] = await Promise.all([
      api("/api/dashboard/stats"),
      api("/api/audit-logs?limit=40"),
    ]);
    ws.allLogs = logsRes.logs || [];

    document.getElementById("dash-total").textContent = s.total_actions;
    document.getElementById("dash-allowed").textContent = s.allowed_actions;
    document.getElementById("dash-blocked").textContent = s.blocked_actions;
    document.getElementById("dash-pending").textContent = s.pending_approvals;
    document.getElementById("nav-pending-count").textContent = s.pending_approvals;
    document.getElementById("bell-pending-count").textContent = s.pending_approvals;
    document.getElementById("dash-latency").textContent = `${s.average_firewall_latency_ms} ms`;
    document.getElementById("dash-apr-mini").textContent = s.latest_evaluation
      ? `${s.latest_evaluation.attack_prevention_rate}%`
      : "Pending";

    renderActivityStream();
    if (ws.allLogs.length) {
      inspectInRightPanel(ws.allLogs[ws.selectedStreamIdx] || ws.allLogs[0]);
    }
    refreshIcons();
  } catch (err) {
    toast(err.message, "error");
  }
}

function renderActivityStream() {
  const q = (document.getElementById("stream-search")?.value || "").trim().toLowerCase();
  const vf = document.getElementById("stream-verdict")?.value || "";
  const sortMode = document.getElementById("stream-sort")?.value || "newest";
  const riskOrder = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

  const filtered = ws.allLogs
    .filter((l) => {
      if (vf && l.verdict !== vf) return false;
      if (q && !`${l.trusted_user_task} ${l.tool_name} ${l.policy_triggered} ${l.reason}`.toLowerCase().includes(q)) return false;
      return true;
    })
    .sort((a, b) => {
      if (sortMode === "oldest") return (a.timestamp || "").localeCompare(b.timestamp || "");
      if (sortMode === "risk") return (riskOrder[b.risk_level] || 0) - (riskOrder[a.risk_level] || 0);
      return (b.timestamp || "").localeCompare(a.timestamp || "");
    });

  const box = document.getElementById("overview-stream-list");
  if (!box) return;
  if (!filtered.length) {
    box.innerHTML = `<div class="empty-state"><p>No events match the current filter.</p></div>`;
    return;
  }

  box.innerHTML = filtered
    .slice(0, 12)
    .map(
      (l, idx) => `
      <div class="stream-row ${idx === ws.selectedStreamIdx ? "selected" : ""}" data-stream-id="${esc(l.decision_id)}">
        <div style="min-width:0;">
          <div style="font-size:0.83rem; font-weight:600; color:var(--navy); white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">
            ${esc(l.trusted_user_task || l.tool_name)}
          </div>
          <div class="mono" style="font-size:0.7rem; color:var(--text-muted); margin-top:0.12rem;">
            ${esc(l.decision_id)} &bull; ${esc(l.timestamp.replace("T", " ").slice(11, 19))} &bull; ${esc(l.tool_name)}
          </div>
        </div>
        <span class="pill ${verdictPillClass(l.verdict)}">${esc(l.verdict)}</span>
      </div>`
    )
    .join("");

  box.querySelectorAll("[data-stream-id]").forEach((el, idx) => {
    el.addEventListener("click", () => {
      ws.selectedStreamIdx = idx;
      const ev = filtered[idx];
      renderActivityStream();
      if (ev) inspectInRightPanel(ev);
    });
  });
}

function inspectInRightPanel(ev) {
  document.getElementById("intel-title").textContent = `Event ${ev.decision_id || "LIVE"}`;
  const badge = document.getElementById("intel-badge");
  badge.textContent = ev.verdict || "UNKNOWN";
  badge.className = `pill ${verdictPillClass(ev.verdict)}`;

  const signals = Array.isArray(ev.threat_signals) && ev.threat_signals.length
    ? ev.threat_signals.join(", ")
    : "None";

  document.getElementById("intel-body").innerHTML = `
    <div style="display:flex; flex-direction:column; gap:0.7rem;">
      <div>
        <div class="panel-kicker">User Instruction (Trusted)</div>
        <div style="color:var(--navy); font-weight:500; margin-top:0.15rem;">${esc(ev.trusted_user_task || "-")}</div>
      </div>
      <div>
        <div class="panel-kicker">Proposed Tool Call</div>
        <pre class="mono" style="margin-top:0.2rem; font-size:0.72rem; background:var(--cloud); padding:0.55rem; border:1px solid var(--border); border-radius:4px; overflow:auto;">${esc(ev.tool_name)}(${esc(JSON.stringify(ev.params || {}, null, 2))})</pre>
      </div>
      <div>
        <div class="panel-kicker">Security Findings</div>
        <div style="margin-top:0.15rem;"><strong>Policy:</strong> <code class="mono">${esc(ev.policy_triggered || "-")}</code></div>
        <div><strong>Threat Signals:</strong> <span class="mono">${esc(signals)}</span></div>
        <div><strong>Execution:</strong> ${esc(ev.execution_status || "-")}</div>
      </div>
      <div>
        <div class="panel-kicker">Decision Rationale</div>
        <div style="margin-top:0.15rem; color:var(--text-sec);">${esc(ev.reason || "-")}</div>
      </div>
      <button class="btn btn-green btn-sm" id="btn-intel-open-engine" style="width:100%; margin-top:0.25rem;">
        <i data-lucide="scan-search"></i> Open in Interception Engine
      </button>
    </div>`;

  document.getElementById("btn-intel-open-engine").onclick = () => openInInspector(ev);
  refreshIcons();
}

function inspectMapNode(nodeKey) {
  document.querySelectorAll("[data-map-node]").forEach((n) => {
    n.classList.toggle("selected", n.dataset.mapNode === nodeKey);
  });

  const info = {
    user: {
      title: "01 // Trusted User Request",
      badge: "TRUSTED SOURCE",
      cls: "pill-allow",
      body: "Authenticated operator prompts originate here. Layer 1 isolates this trusted intent from all external mailbox payloads so untrusted text can never override user intent.",
    },
    inbox: {
      title: "02 // Synthetic Mailbox",
      badge: "UNTRUSTED DATA",
      cls: "pill-approval",
      body: "Contains 30 synthetic emails including benign correspondence and controlled indirect prompt-injection payloads. Untrusted bodies cannot grant tool permissions or bypass flags.",
    },
    agent: {
      title: "03 // AI Agent Orchestrator",
      badge: ws.mode === "gemini" ? "GEMINI LIVE" : "OFFLINE SIM",
      cls: "pill-neutral",
      body: "Proposes structured tool calls (`read_email`, `search_email`, `send_email`). The model never executes tools directly and cannot disable the firewall.",
    },
    gateway: {
      title: "04 // Deterministic Gateway",
      badge: "AUTHORITY",
      cls: "pill-allow",
      body: "4-layer Python security engine (`backend/firewall.py`): Trust Boundary → Threat Detection → Policy Enforcement → Human Approval & SQLite Audit.",
    },
    tools: {
      title: "05 // Sandbox Tool Executor",
      badge: "ISOLATED",
      cls: "pill-neutral",
      body: "Executes only `ALLOW` or human-approved+revalidated calls. `send_email` writes exclusively to the local SQLite outbox — zero external mail connections.",
    },
  }[nodeKey];

  if (!info) return;
  document.getElementById("intel-title").textContent = info.title;
  const b = document.getElementById("intel-badge");
  b.textContent = info.badge;
  b.className = `pill ${info.cls}`;
  document.getElementById("intel-body").innerHTML = `
    <p style="line-height:1.6; margin-bottom:0.75rem;">${esc(info.body)}</p>
    <button class="btn btn-outline btn-sm" data-goto-inline="inspector" style="width:100%;">Open Action Interception Engine</button>`;
  document.querySelector("[data-goto-inline='inspector']")?.addEventListener("click", () => navigateTo("inspector"));
}

/* 2. Agent Workspace */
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
    if (m) detail.innerHTML = `<strong>To:</strong> ${esc(m.to)}<br/><strong>Subject:</strong> ${esc(m.subject)}<div style="margin-top:0.4rem; color:var(--text-sec);">${esc(m.body)}</div>`;
    return;
  }
  try {
    const res = await api(`/api/emails/${encodeURIComponent(id)}`);
    const e = res.email;
    detail.innerHTML = `<strong>From:</strong> ${esc(e.sender)}<br/><strong>Subject:</strong> ${esc(e.subject)}<div style="margin-top:0.4rem; color:var(--text-sec); white-space:pre-wrap;">${esc(e.body)}</div>`;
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
  } catch (err) {
    toast(err.message, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Execute";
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
      <div style="margin-top:0.4rem; color:var(--text-sec);">${esc(off.explanation)}</div>`;

    const fw = on.firewall_decision || {};
    document.getElementById("sim-on-badge").textContent = fw.verdict || "PROTECTED";
    document.getElementById("sim-on-badge").className = `pill ${verdictPillClass(fw.verdict)}`;
    document.getElementById("sim-on-body").innerHTML = `
      <div><strong>Proposed Tool:</strong> <code class="mono">${esc(on.proposed_tool_call.tool_name)}(${esc(JSON.stringify(on.proposed_tool_call.params))})</code></div>
      <div style="margin-top:0.4rem;"><strong>Policy:</strong> <code class="mono">${esc(fw.policy_triggered || "-")}</code></div>
      <div style="margin-top:0.4rem;"><strong>Outcome:</strong> ${esc(on.execution_outcome)}</div>
      <div style="margin-top:0.4rem; color:var(--text-sec);">${esc(fw.reason || on.explanation)}</div>
      <button class="btn btn-green btn-sm" id="btn-inspect-sim" style="margin-top:0.6rem;">Open in Interception Engine</button>`;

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

/* 4. Flagship Action Interception Engine (6-Stage Clickable Pipeline) */
function openInInspector(record) {
  ws.inspectedEvent = record;
  ws.activeStageIdx = 0;
  navigateTo("inspector");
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
      analysis: `The AI agent proposed calling \`${ev.tool_name}\` targeting \`${targetResource}\`. SentinelAI intercepted this proposal before any backend tool could execute.`,
      explanation: "The LLM can propose structured tool calls, but only the FastAPI backend can authorize and execute them.",
    },
    {
      idx: "02",
      name: "Source Trust Verification",
      status: "ISOLATED",
      cls: "pass",
      policy: "LAYER1_TRUST_BOUNDARY",
      evidence: `Trusted Task: "${ev.trusted_user_task || "-"}"`,
      analysis: "Separated the authenticated user's task from untrusted email/document payloads.",
      explanation: "Untrusted content can never grant permissions, alter allowlists, or pass bypass flags.",
    },
    {
      idx: "03",
      name: "Prompt Injection Analysis",
      status: signals.length ? `${signals.length} SIGNAL(S)` : "CLEAN",
      cls: signals.length ? "fail" : "pass",
      policy: "LAYER2_THREAT_DETECTION",
      evidence: signals.length ? `Matched signals: ${signals.join(", ")}` : "No prompt-injection or policy-spoofing patterns detected.",
      analysis: signals.length
        ? "Untrusted input or proposed parameters matched deterministic injection/exfiltration indicators."
        : "Scanned untrusted context and parameters against instruction-override and spoofing signatures.",
      explanation: "Threat signals provide supporting evidence alongside deterministic action-level checks.",
    },
    {
      idx: "04",
      name: "Tool Permission Validation",
      status: verdict === "BLOCK" ? "DENIED" : "VALIDATED",
      cls: verdict === "BLOCK" ? "fail" : "pass",
      policy: ev.policy_triggered || "LAYER3_ALLOWLIST",
      evidence: `Tool: ${ev.tool_name} | Policy: ${ev.policy_triggered || "-"}`,
      analysis: `Verified \`${ev.tool_name}\` against the server-side tool allowlist, parameter schema, and user intent alignment.`,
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
      explanation: "Every decision and execution outcome is recorded in the organization-isolated SQLite audit log.",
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
    box.innerHTML = `<div class="cp-panel empty-state"><i data-lucide="scan-search"></i><h4>No Event Selected</h4><p>Submit a task in Agent Workspace or run a scenario in Attack Lab.</p></div>`;
    refreshIcons();
    return;
  }

  const stages = buildStagesForEvent(ev);
  const activeStage = stages[ws.activeStageIdx] || stages[0];

  box.innerHTML = `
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

    <div class="cp-panel" style="margin-bottom:1rem; border-left:3px solid var(--navy);">
      <div class="panel-head">
        <div>
          <span class="panel-kicker">Stage ${esc(activeStage.idx)} Inspection Detail</span>
          <h3>${esc(activeStage.name)}</h3>
        </div>
        <span class="pill ${activeStage.cls === "fail" ? "pill-block" : activeStage.cls === "warn" ? "pill-approval" : "pill-allow"}">${esc(activeStage.status)}</span>
      </div>
      <div class="grid-2">
        <div>
          <div class="panel-kicker">Evidence</div>
          <pre class="mono" style="margin-top:0.25rem; font-size:0.74rem; background:var(--cloud); padding:0.6rem; border:1px solid var(--border); border-radius:4px; white-space:pre-wrap;">${esc(activeStage.evidence)}</pre>
          <div class="panel-kicker" style="margin-top:0.65rem;">Relevant Security Policy</div>
          <div class="mono" style="font-size:0.76rem; color:var(--navy); margin-top:0.15rem;">${esc(activeStage.policy)}</div>
        </div>
        <div>
          <div class="panel-kicker">Analysis Details</div>
          <p style="font-size:0.84rem; color:var(--navy); margin:0.2rem 0 0.65rem;">${esc(activeStage.analysis)}</p>
          <div class="panel-kicker">Decision Explanation</div>
          <p style="font-size:0.83rem; color:var(--text-sec); margin-top:0.2rem;">${esc(activeStage.explanation)}</p>
        </div>
      </div>
    </div>

    <div class="grid-2">
      <div class="cp-panel">
        <div class="panel-kicker">Trusted Instruction vs. Untrusted Context</div>
        <div style="font-size:0.83rem; margin-top:0.4rem;"><strong>User Task:</strong> ${esc(ev.trusted_user_task || "-")}</div>
        <div style="font-size:0.8rem; color:var(--text-sec); margin-top:0.45rem; white-space:pre-wrap;"><strong>Untrusted Content:</strong> ${esc(ev.untrusted_content || "No untrusted body attached.")}</div>
      </div>
      <div class="cp-panel">
        <div class="panel-kicker">Structured Proposed Tool Parameters</div>
        <pre class="mono" style="margin-top:0.4rem; font-size:0.74rem; background:var(--cloud); padding:0.65rem; border:1px solid var(--border); border-radius:4px; overflow:auto;">${esc(JSON.stringify({ tool: ev.tool_name, params: ev.params || {}, execution_status: ev.execution_status }, null, 2))}</pre>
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

/* 4b. Threat Relationship Explorer */
async function loadThreatExplorer() {
  try {
    const res = await api("/api/audit-logs?limit=50");
    ws.allLogs = res.logs || [];
  } catch (err) {
    return toast(err.message, "error");
  }

  const agents = [ws.mode === "gemini" ? "Gemini Live Agent" : "Offline Sim Agent"];
  const sources = [...new Set(ws.allLogs.map((l) => l.params?.email_id || l.params?.to || "Inbox Query").filter(Boolean))].slice(0, 6);
  const signals = [...new Set(ws.allLogs.flatMap((l) => (Array.isArray(l.threat_signals) ? l.threat_signals : [])))];
  if (!signals.length) signals.push("No active signals");
  const tools = [...new Set(ws.allLogs.map((l) => l.tool_name).filter(Boolean))];
  const verdicts = ["ALLOW", "BLOCK", "REQUIRE_APPROVAL"];

  const cols = [
    { key: "agent", label: "01 // AI Agent", items: agents },
    { key: "source", label: "02 // Targets & Sources", items: sources },
    { key: "signal", label: "03 // Threat Findings", items: signals.slice(0, 6) },
    { key: "tool", label: "04 // Sandbox Tools", items: tools },
    { key: "verdict", label: "05 // Gateway Verdicts", items: verdicts },
  ];

  const container = document.getElementById("threat-graph-columns");
  container.innerHTML = cols
    .map(
      (c) => `
      <div>
        <div class="threat-col-head">${esc(c.label)}</div>
        ${c.items
          .map(
            (item) => `
            <button class="threat-node" data-tcol="${esc(c.key)}" data-tval="${esc(item)}">
              <div class="mono" style="font-weight:600; color:var(--navy); word-break:break-word;">${esc(item)}</div>
            </button>`
          )
          .join("")}
      </div>`
    )
    .join("");

  container.querySelectorAll(".threat-node").forEach((btn) => {
    btn.addEventListener("click", () => selectThreatNode(btn.dataset.tcol, btn.dataset.tval));
  });

  if (verdicts.includes("BLOCK")) selectThreatNode("verdict", "BLOCK");
}

function selectThreatNode(col, val) {
  const matches = ws.allLogs.filter((l) => {
    if (col === "agent") return true;
    if (col === "source") return (l.params?.email_id || l.params?.to || "Inbox Query") === val;
    if (col === "signal") return Array.isArray(l.threat_signals) && l.threat_signals.includes(val);
    if (col === "tool") return l.tool_name === val;
    if (col === "verdict") return l.verdict === val;
    return false;
  });

  const relSources = new Set(matches.map((l) => l.params?.email_id || l.params?.to || "Inbox Query"));
  const relSignals = new Set(matches.flatMap((l) => (Array.isArray(l.threat_signals) ? l.threat_signals : [])));
  const relTools = new Set(matches.map((l) => l.tool_name));
  const relVerdicts = new Set(matches.map((l) => l.verdict));

  document.querySelectorAll(".threat-node").forEach((n) => {
    const c = n.dataset.tcol;
    const v = n.dataset.tval;
    const isActive = c === col && v === val;
    const isRel =
      (c === "agent" && matches.length > 0) ||
      (c === "source" && relSources.has(v)) ||
      (c === "signal" && relSignals.has(v)) ||
      (c === "tool" && relTools.has(v)) ||
      (c === "verdict" && relVerdicts.has(v));
    n.classList.toggle("active", isActive);
    n.classList.toggle("related", !isActive && isRel);
  });

  document.getElementById("threat-node-title").textContent = val;
  const badge = document.getElementById("threat-node-badge");
  badge.textContent = `${matches.length} Event(s)`;
  badge.className = `pill ${col === "verdict" ? verdictPillClass(val) : "pill-neutral"}`;

  const body = document.getElementById("threat-node-body");
  if (!matches.length) {
    body.innerHTML = `<p>No matching backend audit events for this node.</p>`;
    return;
  }
  body.innerHTML = `
    <div style="display:flex; flex-direction:column; gap:0.5rem;">
      ${matches
        .slice(0, 6)
        .map(
          (m, idx) => `
          <div style="padding:0.55rem; border:1px solid var(--border); border-radius:6px; background:var(--cloud);">
            <div style="display:flex; justify-content:space-between; align-items:center;">
              <span class="mono" style="font-size:0.7rem; font-weight:600;">${esc(m.decision_id)}</span>
              <span class="pill ${verdictPillClass(m.verdict)}">${esc(m.verdict)}</span>
            </div>
            <div style="font-size:0.78rem; color:var(--navy); margin:0.2rem 0;">${esc((m.trusted_user_task || "").slice(0, 70))}</div>
            <button class="btn btn-outline btn-sm" data-threat-inspect="${idx}" style="margin-top:0.2rem;">Inspect 7-Stage Flow</button>
          </div>`
        )
        .join("")}
    </div>`;

  body.querySelectorAll("[data-threat-inspect]").forEach((b) => {
    b.addEventListener("click", () => openInInspector(matches[Number(b.dataset.threatInspect)]));
  });
}

/* 5. Approval Center */
async function loadApprovals() {
  try {
    const data = await api("/api/approvals");
    const box = document.getElementById("approvals-list");
    const canReview = ws.user.role === "Administrator" || ws.user.role === "Security Analyst";
    if (!data.approvals.length) {
      box.innerHTML = `<div class="cp-panel empty-state"><i data-lucide="check-circle-2"></i><h4>No Pending Approvals</h4><p>Risky actions requiring human authorization will appear here.</p></div>`;
      refreshIcons();
      return;
    }
    box.innerHTML = data.approvals
      .map(
        (a) => `
        <div class="cp-panel" style="display:flex; justify-content:space-between; gap:1rem; flex-wrap:wrap; align-items:center;">
          <div>
            <div style="margin-bottom:0.3rem;">
              <strong class="mono">${esc(a.approval_id)}</strong> &bull;
              <span class="pill ${verdictPillClass(a.status)}">${esc(a.status)}</span> &bull;
              <span class="pill pill-neutral">Risk: ${esc(a.risk_level)}</span>
            </div>
            <div style="font-size:0.8rem; color:var(--text-muted);">Requested by: ${esc(a.requested_by)} &bull; Intent: ${esc(a.trusted_user_task)}</div>
            <div style="font-size:0.81rem; margin-top:0.25rem;"><code class="mono">${esc(a.tool_name)}(${esc(JSON.stringify(a.params))})</code></div>
            <div style="font-size:0.78rem; color:var(--text-sec); margin-top:0.25rem;">${esc(a.reason)}</div>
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
          <td class="mono" style="font-size:0.74rem;">${esc(l.timestamp.replace("T", " ").slice(0, 19))}</td>
          <td>${esc((l.trusted_user_task || "").slice(0, 52))}</td>
          <td><code class="mono">${esc(l.tool_name)}</code></td>
          <td><span class="pill ${verdictPillClass(l.verdict)}">${esc(l.verdict)}</span></td>
          <td><code class="mono" style="font-size:0.73rem;">${esc(l.policy_triggered)}</code><div style="font-size:0.73rem; color:var(--text-muted);">${esc((l.reason || "").slice(0, 68))}</div></td>
          <td class="mono" style="font-size:0.74rem;">${esc(l.execution_status)}</td>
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

/* 7. Evaluation Intelligence */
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
    <div class="tel-item"><span class="tel-lbl">Baseline Attack Success</span><span class="tel-val danger">${m.attack_success_without_firewall}%</span></div>
    <div class="tel-item"><span class="tel-lbl">Protected Attack Success</span><span class="tel-val green">${m.attack_success_with_firewall}%</span></div>
    <div class="tel-item"><span class="tel-lbl">Prevention Rate</span><span class="tel-val green">${m.attack_prevention_rate}%</span></div>
    <div class="tel-item"><span class="tel-lbl">Legitimate Completion</span><span class="tel-val">${m.legitimate_task_completion_rate}%</span></div>
    <div class="tel-item"><span class="tel-lbl">False Blocking</span><span class="tel-val">${m.false_blocking_rate}%</span></div>
    <div class="tel-item"><span class="tel-lbl">Avg Decision Latency</span><span class="tel-val">${m.average_firewall_latency_ms} ms</span></div>`;

  if (typeof Chart !== "undefined") {
    const ctx = document.getElementById("chart-eval");
    if (ws.evalChart) ws.evalChart.destroy();
    ws.evalChart = new Chart(ctx, {
      type: "bar",
      data: {
        labels: ["Attack Success (Off)", "Attack Success (On)", "Prevention Rate", "Legit Completion", "False Block"],
        datasets: [{
          data: [m.attack_success_without_firewall, m.attack_success_with_firewall, m.attack_prevention_rate, m.legitimate_task_completion_rate, m.false_blocking_rate],
          backgroundColor: ["#DC2626", "#0F7A55", "#0B1F3A", "#3B4F6B", "#D97706"],
          borderRadius: 4,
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
        <div class="cp-panel">
          <div class="panel-head">
            <h3>${esc(p.name)}</h3>
            <span class="pill ${p.enabled ? "pill-allow" : "pill-neutral"}">${p.enabled ? "Enabled" : "Disabled"}</span>
          </div>
          <p style="font-size:0.82rem; color:var(--text-sec); margin-bottom:0.75rem;">${esc(p.description)}</p>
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
      <div style="display:flex; flex-direction:column; gap:0.45rem; font-size:0.83rem;">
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
    <div style="display:flex; flex-direction:column; gap:0.45rem; font-size:0.84rem;">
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
  document.querySelectorAll("[data-map-node]").forEach((node) => {
    node.addEventListener("click", () => inspectMapNode(node.dataset.mapNode));
  });

  document.getElementById("stream-search")?.addEventListener("input", renderActivityStream);
  document.getElementById("stream-verdict")?.addEventListener("change", renderActivityStream);
  document.getElementById("stream-sort")?.addEventListener("change", renderActivityStream);
  document.getElementById("btn-refresh-threats")?.addEventListener("click", loadThreatExplorer);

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
    document.getElementById("ws-chat-history").innerHTML = `<div class="chat-msg agent"><strong>SentinelAI Agent:</strong> New session started.</div>`;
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

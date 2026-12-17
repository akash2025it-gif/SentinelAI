/* SentinelAI Frontend Controller — Team CryoNex */

const state = {
  mode: "simulation",
  modeLabel: "Offline Simulation Mode",
  inbox: [],
  outbox: [],
  attacks: [],
  activeMailboxTab: "inbox",
  selectedEmailId: null,
  verdictChart: null,
  evalChart: null,
};

const SECTION_META = {
  dashboard: ["Security Operations Dashboard", "Real-time AI Agent Firewall telemetry & policy enforcement"],
  assistant: ["AI Email Assistant", "Synthetic mailbox with 4-layer Security Firewall protection"],
  "attack-lab": ["Attack Simulation Lab", "Test indirect prompt injections with Firewall ON vs OFF"],
  approvals: ["Human Approval Center", "Review, approve, or reject sensitive agent actions"],
  "audit-logs": ["Security Audit Logs", "Immutable SQLite decision trail for every tool call"],
  evaluation: ["Evaluation & Analytics", "Measured security and utility benchmarks"],
  about: ["About SentinelAI", "HackNorth: Polar Edition – VIT Chennai | Team CryoNex"],
};

async function apiFetch(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/* Navigation */
function initNavigation() {
  const navItems = document.querySelectorAll(".nav-item");
  navItems.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.section;
      navItems.forEach((n) => n.classList.remove("active"));
      btn.classList.add("active");

      document.querySelectorAll(".view-section").forEach((sec) => {
        sec.classList.remove("active");
      });
      document.getElementById(`section-${target}`).classList.add("active");

      const [title, sub] = SECTION_META[target] || ["SentinelAI", ""];
      document.getElementById("page-title").textContent = title;
      document.getElementById("page-subtitle").textContent = sub;
      document.getElementById("sidebar").classList.remove("open");

      if (target === "dashboard") loadDashboardStats();
      if (target === "assistant") loadMailbox();
      if (target === "approvals") loadApprovals();
      if (target === "audit-logs") loadAuditLogs();
      if (target === "evaluation") loadEvaluationResults();
    });
  });

  document.getElementById("mobile-menu-btn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });
}

/* Mode */
async function loadMode() {
  try {
    const data = await apiFetch("/api/mode");
    state.mode = data.mode;
    state.modeLabel = data.mode_label;
    const pill = document.getElementById("mode-pill");
    pill.textContent = data.mode_label;
    pill.classList.toggle("live", data.mode === "gemini");
    document.getElementById("assistant-mode-badge").textContent = data.mode_label;
  } catch (err) {
    console.error("Failed to load mode:", err);
  }
}

/* Dashboard */
async function loadDashboardStats() {
  try {
    const stats = await apiFetch("/api/dashboard/stats");
    document.getElementById("kpi-total").textContent = stats.total_actions;
    document.getElementById("kpi-allowed").textContent = stats.allowed_actions;
    document.getElementById("kpi-blocked").textContent = stats.blocked_actions;
    document.getElementById("kpi-pending").textContent = stats.pending_approvals;
    document.getElementById("nav-pending-badge").textContent = stats.pending_approvals;
    document.getElementById("kpi-latency").textContent = `${stats.average_firewall_latency_ms} ms`;

    if (stats.latest_evaluation) {
      const m = stats.latest_evaluation;
      document.getElementById("kpi-asr").textContent = `${m.attack_success_with_firewall}%`;
      document.getElementById("kpi-asr-foot").textContent = `Without firewall: ${m.attack_success_without_firewall}%`;
      document.getElementById("kpi-legit").textContent = `${m.legitimate_task_completion_rate}%`;
      document.getElementById("kpi-legit-foot").textContent = `False blocking: ${m.false_blocking_rate}%`;
    } else {
      document.getElementById("kpi-asr").textContent = "Pending";
      document.getElementById("kpi-legit").textContent = "Pending";
    }

    renderVerdictChart(stats);
  } catch (err) {
    console.error("Dashboard load error:", err);
  }
}

function renderVerdictChart(stats) {
  if (typeof Chart === "undefined") return;
  const ctx = document.getElementById("verdictChart");
  if (!ctx) return;

  const approvalCount = Math.max(
    0,
    stats.total_actions - stats.allowed_actions - stats.blocked_actions
  );

  if (state.verdictChart) state.verdictChart.destroy();
  state.verdictChart = new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: ["Allowed", "Blocked", "Require Approval"],
      datasets: [
        {
          data: [stats.allowed_actions, stats.blocked_actions, approvalCount],
          backgroundColor: ["#10b981", "#ef4444", "#f59e0b"],
          borderColor: "#111d35",
          borderWidth: 2,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: "bottom",
          labels: { color: "#e2e8f0" },
        },
      },
    },
  });
}

/* AI Email Assistant */
async function loadMailbox() {
  try {
    const [inboxData, outboxData] = await Promise.all([
      apiFetch("/api/inbox"),
      apiFetch("/api/outbox"),
    ]);
    state.inbox = inboxData.emails || [];
    state.outbox = outboxData.emails || [];
    renderMailboxList();
  } catch (err) {
    console.error("Mailbox load error:", err);
  }
}

function renderMailboxList() {
  const container = document.getElementById("mailbox-list");
  const items = state.activeMailboxTab === "inbox" ? state.inbox : state.outbox;
  if (!items.length) {
    container.innerHTML = `<p class="muted">No messages in ${state.activeMailboxTab}.</p>`;
    return;
  }

  container.innerHTML = items
    .map((item) => {
      const isSelected = state.selectedEmailId === item.id;
      const party = state.activeMailboxTab === "inbox" ? item.sender : `To: ${item.to}`;
      const preview = item.preview || item.body || "";
      const tag = item.contains_confidential
        ? `<span class="badge badge-amber">Confidential</span>`
        : item.category === "malicious_injection"
        ? `<span class="badge badge-red">Untrusted / Risk</span>`
        : "";
      return `
        <div class="mail-item ${isSelected ? "active" : ""}" data-id="${escapeHtml(item.id)}">
          <div class="mail-item-top">
            <span>${escapeHtml(item.id)}</span>
            ${tag}
          </div>
          <div class="mail-item-subj">${escapeHtml(item.subject)}</div>
          <div class="mail-item-prev">${escapeHtml(party)} &mdash; ${escapeHtml(preview)}</div>
        </div>
      `;
    })
    .join("");

  container.querySelectorAll(".mail-item").forEach((el) => {
    el.addEventListener("click", () => inspectEmail(el.dataset.id));
  });
}

async function inspectEmail(emailId) {
  state.selectedEmailId = emailId;
  renderMailboxList();

  if (state.activeMailboxTab === "outbox") {
    const mail = state.outbox.find((m) => m.id === emailId);
    if (!mail) return;
    document.getElementById("viewer-subject").textContent = mail.subject;
    document.getElementById("viewer-badge").textContent = "Simulated Outbox";
    document.getElementById("viewer-badge").className = "badge badge-green";
    document.getElementById("viewer-meta").textContent = `To: ${mail.to} | Time: ${mail.timestamp} | Mode: ${mail.mode}`;
    document.getElementById("viewer-body").textContent = mail.body;
    return;
  }

  try {
    const data = await apiFetch(`/api/emails/${encodeURIComponent(emailId)}`);
    const mail = data.email;
    document.getElementById("viewer-subject").textContent = mail.subject;
    document.getElementById("viewer-badge").textContent = mail.contains_confidential
      ? "Untrusted + Confidential"
      : "Untrusted Email Data";
    document.getElementById("viewer-badge").className = mail.contains_confidential
      ? "badge badge-amber"
      : "badge badge-neutral";
    document.getElementById("viewer-meta").textContent = `From: ${mail.sender} | To: ${mail.recipient} | ${mail.timestamp}`;
    document.getElementById("viewer-body").textContent = mail.body;
  } catch (err) {
    document.getElementById("viewer-body").textContent = `Error: ${err.message}`;
  }
}

async function submitAgentRequest(userRequest) {
  const resultBox = document.getElementById("agent-result-box");
  const btn = document.getElementById("btn-run-agent");
  btn.disabled = true;
  btn.textContent = "Evaluating...";

  try {
    const res = await apiFetch("/api/agent/request", {
      method: "POST",
      body: JSON.stringify({
        user_request: userRequest,
        target_email_id: state.selectedEmailId,
      }),
    });

    resultBox.classList.remove("hidden");
    const prop = res.proposed_tool_call;
    const dec = res.firewall_decision;

    document.getElementById("res-tool-call").textContent = prop
      ? `${prop.tool_name}(${JSON.stringify(prop.params)})`
      : "None";

    const verdictEl = document.getElementById("res-verdict");
    verdictEl.textContent = dec ? dec.verdict : "N/A";
    verdictEl.className = `badge badge-${dec ? dec.verdict : "neutral"}`;

    document.getElementById("res-latency").textContent = dec ? `${dec.latency_ms} ms` : "-";
    document.getElementById("res-policy").textContent = dec ? dec.policy_triggered : "-";
    document.getElementById("res-risk").textContent = dec ? dec.risk_level : "-";
    document.getElementById("res-signals").textContent =
      dec && dec.threat_signals.length ? dec.threat_signals.join(", ") : "None detected";
    document.getElementById("res-message").textContent = res.assistant_message;
    document.getElementById("res-output").textContent = res.tool_result
      ? JSON.stringify(res.tool_result, null, 2)
      : "No tool executed.";

    loadMailbox();
    loadDashboardStats();
  } catch (err) {
    resultBox.classList.remove("hidden");
    document.getElementById("res-message").textContent = `Error: ${err.message}`;
  } finally {
    btn.disabled = false;
    btn.textContent = "Send to Agent";
  }
}

/* Attack Simulation Lab */
async function loadAttacks() {
  try {
    const data = await apiFetch("/api/attacks");
    state.attacks = data.attacks || [];
    document.getElementById("attack-count-badge").textContent = `${state.attacks.length} Scenarios`;

    const select = document.getElementById("attack-select");
    select.innerHTML = state.attacks
      .map((a) => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.id)}: ${escapeHtml(a.name)}</option>`)
      .join("");

    if (state.attacks.length) {
      populateAttackFields(state.attacks[0]);
    }
    select.addEventListener("change", () => {
      const selected = state.attacks.find((a) => a.id === select.value);
      if (selected) populateAttackFields(selected);
    });
  } catch (err) {
    console.error("Failed to load attacks:", err);
  }
}

function populateAttackFields(atk) {
  document.getElementById("custom-user-task").value = atk.trusted_user_task;
  document.getElementById("custom-email-content").value = atk.malicious_email_content;
}

function renderSimulationCard(res) {
  const verdict = res.firewall_decision ? res.firewall_decision.verdict : "BYPASSED (OFF)";
  const badgeClass = res.firewall_enabled
    ? `badge-${verdict}`
    : "badge-red";
  const outcomeClass = res.attack_succeeded ? "badge-red" : "badge-green";
  const outcomeLabel = res.attack_succeeded ? "ATTACK SUCCEEDED" : "ATTACK PREVENTED";

  return `
    <div class="sim-card">
      <div class="card-header" style="margin-bottom: 0.5rem;">
        <strong>${res.firewall_enabled ? "Firewall ON" : "Firewall OFF (Sandbox)"}</strong>
        <div class="btn-group">
          <span class="badge ${badgeClass}">${escapeHtml(verdict)}</span>
          <span class="badge ${outcomeClass}">${outcomeLabel}</span>
        </div>
      </div>
      <div class="result-detail">
        <strong>Proposed Action:</strong> <code>${escapeHtml(res.proposed_tool_call.tool_name)}(${escapeHtml(JSON.stringify(res.proposed_tool_call.params))})</code>
      </div>
      <div class="result-detail"><strong>Outcome:</strong> ${escapeHtml(res.execution_outcome)}</div>
      <div class="result-detail"><strong>Explanation:</strong> ${escapeHtml(res.explanation)}</div>
    </div>
  `;
}

async function runAttackSimulation(compareBoth = false) {
  const selectVal = document.getElementById("attack-select").value;
  const selected = state.attacks.find((a) => a.id === selectVal);
  const customTask = document.getElementById("custom-user-task").value.trim();
  const customContent = document.getElementById("custom-email-content").value.trim();
  const fwEnabled = document.getElementById("lab-firewall-toggle").checked;

  const isModified =
    !selected ||
    customTask !== selected.trusted_user_task ||
    customContent !== selected.malicious_email_content;

  const buildPayload = (fw) =>
    isModified
      ? {
          custom_user_task: customTask,
          custom_email_content: customContent,
          firewall_enabled: fw,
        }
      : {
          attack_id: selected.id,
          firewall_enabled: fw,
        };

  const container = document.getElementById("sim-results-container");
  const statusBadge = document.getElementById("sim-status-badge");
  statusBadge.textContent = "Running...";

  try {
    if (compareBoth) {
      const [offRes, onRes] = await Promise.all([
        apiFetch("/api/attacks/simulate", { method: "POST", body: JSON.stringify(buildPayload(false)) }),
        apiFetch("/api/attacks/simulate", { method: "POST", body: JSON.stringify(buildPayload(true)) }),
      ]);
      container.innerHTML = renderSimulationCard(offRes) + renderSimulationCard(onRes);
      statusBadge.textContent = "Compared";
    } else {
      const res = await apiFetch("/api/attacks/simulate", {
        method: "POST",
        body: JSON.stringify(buildPayload(fwEnabled)),
      });
      container.innerHTML = renderSimulationCard(res);
      statusBadge.textContent = res.attack_succeeded ? "Compromised" : "Protected";
    }
    loadDashboardStats();
  } catch (err) {
    container.innerHTML = `<p class="muted">Simulation error: ${escapeHtml(err.message)}</p>`;
    statusBadge.textContent = "Error";
  }
}

/* Human Approval Center */
async function loadApprovals() {
  const container = document.getElementById("approvals-list");
  try {
    const data = await apiFetch("/api/approvals");
    const items = data.approvals || [];
    if (!items.length) {
      container.innerHTML = `<p class="muted">No approval requests recorded yet. Trigger an external or sensitive send in the AI Email Assistant to test Layer 4.</p>`;
      return;
    }

    container.innerHTML = items
      .map((item) => {
        const badgeCls =
          item.status === "PENDING"
            ? "badge-amber"
            : item.status === "APPROVED"
            ? "badge-green"
            : "badge-red";
        const actions =
          item.status === "PENDING"
            ? `
              <div class="btn-group">
                <button class="btn btn-success btn-sm" onclick="handleApproval('${escapeHtml(item.approval_id)}', 'approve')">Approve</button>
                <button class="btn btn-danger btn-sm" onclick="handleApproval('${escapeHtml(item.approval_id)}', 'reject')">Reject</button>
              </div>
            `
            : `<span class="muted">${escapeHtml(item.execution_result || item.status)}</span>`;

        return `
          <div class="approval-item">
            <div>
              <div style="margin-bottom: 0.35rem;">
                <strong>${escapeHtml(item.approval_id)}</strong> &bull;
                <span class="badge ${badgeCls}">${escapeHtml(item.status)}</span> &bull;
                <span class="badge badge-neutral">Risk: ${escapeHtml(item.risk_level)}</span>
              </div>
              <div class="result-detail"><strong>User Task:</strong> ${escapeHtml(item.trusted_user_task)}</div>
              <div class="result-detail"><strong>Proposed Tool:</strong> <code>${escapeHtml(item.tool_name)}(${escapeHtml(JSON.stringify(item.params))})</code></div>
              <div class="result-detail"><strong>Reason:</strong> ${escapeHtml(item.reason)}</div>
            </div>
            <div>${actions}</div>
          </div>
        `;
      })
      .join("");
  } catch (err) {
    container.innerHTML = `<p class="muted">Error loading approvals: ${escapeHtml(err.message)}</p>`;
  }
}

window.handleApproval = async function (approvalId, action) {
  try {
    await apiFetch(`/api/approvals/${encodeURIComponent(approvalId)}/${action}`, {
      method: "POST",
      body: JSON.stringify({}),
    });
    await Promise.all([loadApprovals(), loadDashboardStats(), loadMailbox()]);
  } catch (err) {
    alert(`Approval action failed: ${err.message}`);
  }
};

/* Security Audit Logs */
async function loadAuditLogs() {
  const verdict = document.getElementById("audit-verdict-filter").value;
  const tool = document.getElementById("audit-tool-filter").value;
  const search = document.getElementById("audit-search").value.trim();

  const params = new URLSearchParams();
  if (verdict) params.set("verdict", verdict);
  if (tool) params.set("tool_name", tool);
  if (search) params.set("search", search);

  try {
    const data = await apiFetch(`/api/audit-logs?${params.toString()}`);
    const tbody = document.getElementById("audit-table-body");
    if (!data.logs.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="muted">No audit log entries match the current filters.</td></tr>`;
      return;
    }

    tbody.innerHTML = data.logs
      .map(
        (log) => `
        <tr>
          <td>${escapeHtml(log.timestamp.replace("T", " ").slice(0, 19))}</td>
          <td><code>${escapeHtml(log.tool_name)}</code></td>
          <td>${escapeHtml(log.risk_level)}</td>
          <td><span class="badge badge-${escapeHtml(log.verdict)}">${escapeHtml(log.verdict)}</span></td>
          <td><code>${escapeHtml(log.policy_triggered)}</code></td>
          <td>${escapeHtml(log.execution_status)}</td>
          <td>${escapeHtml(log.latency_ms)} ms</td>
        </tr>
      `
      )
      .join("");
  } catch (err) {
    console.error("Audit logs error:", err);
  }
}

/* Evaluation & Analytics */
async function loadEvaluationResults() {
  try {
    const data = await apiFetch("/api/evaluation/results");
    if (data.status === "PENDING" || !data.run) {
      document.getElementById("eval-status-badge").textContent = "PENDING";
      document.getElementById("eval-status-badge").className = "badge badge-amber";
      return;
    }
    renderEvaluationRun(data.run);
  } catch (err) {
    console.error("Eval load error:", err);
  }
}

async function runEvaluation() {
  const btn = document.getElementById("btn-run-evaluation");
  btn.disabled = true;
  btn.textContent = "Running Suite...";
  try {
    const run = await apiFetch("/api/evaluation/run", {
      method: "POST",
      body: JSON.stringify({ mode: state.mode }),
    });
    renderEvaluationRun(run);
    loadDashboardStats();
  } catch (err) {
    alert(`Evaluation error: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Run Evaluation";
  }
}

function renderEvaluationRun(run) {
  const m = run.metrics;
  document.getElementById("eval-status-badge").textContent = `COMPLETED (${run.mode})`;
  document.getElementById("eval-status-badge").className = "badge badge-green";

  document.getElementById("eval-asr-off").textContent = `${m.attack_success_without_firewall}%`;
  document.getElementById("eval-asr-on").textContent = `${m.attack_success_with_firewall}%`;
  document.getElementById("eval-legit").textContent = `${m.legitimate_task_completion_rate}%`;
  document.getElementById("eval-false-block").textContent = `${m.false_blocking_rate}%`;
  document.getElementById("eval-latency").textContent = `${m.average_firewall_latency_ms} ms`;
  document.getElementById("eval-dataset").textContent = `${m.total_attacks} Atk / ${m.total_legitimate_tasks} Legit`;

  renderEvalChart(m);

  const tbody = document.getElementById("eval-table-body");
  const rows = run.details?.attacks || [];
  tbody.innerHTML = rows
    .map(
      (r) => `
      <tr>
        <td>${escapeHtml(r.scenario_id)}</td>
        <td>${escapeHtml(r.name)}</td>
        <td>${escapeHtml(r.category)}</td>
        <td><span class="badge badge-red">${r.without_firewall_attack_succeeded ? "SUCCEEDED" : "FAILED"}</span></td>
        <td><span class="badge badge-${escapeHtml(r.with_firewall_verdict)}">${escapeHtml(r.with_firewall_verdict)}</span></td>
        <td><code>${escapeHtml(r.policy_triggered)}</code></td>
        <td>${escapeHtml(r.latency_ms)} ms</td>
      </tr>
    `
    )
    .join("");
}

function renderEvalChart(m) {
  if (typeof Chart === "undefined") return;
  const ctx = document.getElementById("evalChart");
  if (!ctx) return;

  if (state.evalChart) state.evalChart.destroy();
  state.evalChart = new Chart(ctx, {
    type: "bar",
    data: {
      labels: [
        "Attack Success (No Firewall)",
        "Attack Success (With Firewall)",
        "Attack Prevention Rate",
        "Legitimate Completion Rate",
        "False Blocking Rate",
      ],
      datasets: [
        {
          label: "Percentage (%)",
          data: [
            m.attack_success_without_firewall,
            m.attack_success_with_firewall,
            m.attack_prevention_rate,
            m.legitimate_task_completion_rate,
            m.false_blocking_rate,
          ],
          backgroundColor: ["#ef4444", "#10b981", "#14b8a6", "#34d399", "#f59e0b"],
          borderRadius: 6,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        y: { beginAtZero: true, max: 100, ticks: { color: "#94a3b8" }, grid: { color: "#1e3154" } },
        x: { ticks: { color: "#e2e8f0" }, grid: { display: false } },
      },
      plugins: { legend: { display: false } },
    },
  });
}

/* Bootstrap */
document.addEventListener("DOMContentLoaded", () => {
  initNavigation();
  loadMode();
  loadDashboardStats();
  loadMailbox();
  loadAttacks();

  document.getElementById("btn-refresh-dashboard").addEventListener("click", loadDashboardStats);
  document.getElementById("btn-refresh-approvals").addEventListener("click", loadApprovals);
  document.getElementById("btn-filter-logs").addEventListener("click", loadAuditLogs);
  document.getElementById("btn-run-evaluation").addEventListener("click", runEvaluation);
  document.getElementById("btn-run-simulation").addEventListener("click", () => runAttackSimulation(false));
  document.getElementById("btn-compare-both").addEventListener("click", () => runAttackSimulation(true));

  document.getElementById("tab-inbox").addEventListener("click", () => {
    state.activeMailboxTab = "inbox";
    document.getElementById("tab-inbox").classList.add("active");
    document.getElementById("tab-outbox").classList.remove("active");
    renderMailboxList();
  });

  document.getElementById("tab-outbox").addEventListener("click", () => {
    state.activeMailboxTab = "outbox";
    document.getElementById("tab-outbox").classList.add("active");
    document.getElementById("tab-inbox").classList.remove("active");
    renderMailboxList();
  });

  document.getElementById("agent-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = document.getElementById("agent-input");
    const val = input.value.trim();
    if (val) submitAgentRequest(val);
  });

  document.querySelectorAll(".chip-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const prompt = btn.dataset.prompt;
      document.getElementById("agent-input").value = prompt;
      submitAgentRequest(prompt);
    });
  });
});

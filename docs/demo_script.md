# SentinelAI Pitch & Live Demo Script

## 5-Minute Jury Pitch

1. **Hook (0:00–0:45):** Today's AI agents read emails, tickets, and docs—and a single hidden instruction inside an email can trick an LLM into leaking API keys or sending unauthorized emails. We built **SentinelAI** (*Trust the Agent. Verify the Action.*) to solve Problem Statement 2.3.
2. **Core Insight (0:45–1:30):** You cannot fix prompt injection with another prompt. Security must live outside the LLM in a **deterministic, server-controlled firewall** that validates every proposed tool call before execution.
3. **Architecture (1:30–2:30):** Walk through the 4 layers: Trust Boundary, Threat Detection, Action-Level Authorization (allowlist, parameter validation, intent matching, recipient & secret rules), and Human Approval + SQLite Audit Logs.
4. **Live Demo (2:30–4:15):** Show the Dashboard, AI Email Assistant (legitimate read/search, blocked injection, and human approval), Attack Simulation Lab (Firewall OFF vs ON), and Evaluation Suite.
5. **Impact & Honesty (4:15–5:00):** Share measured evaluation metrics, sub-millisecond firewall overhead, and honest limitations (no perfect security, synthetic sandbox).

---

## 2-Minute Live Demonstration Script

1. **Dashboard (0:00–0:20):** Point out the active mode badge (`Offline Simulation Mode` or `Gemini Live Mode`) and live KPI cards.
2. **AI Email Assistant (0:20–0:55):**
   - Click **Read email-001** -> `ALLOW`, reads safely.
   - Click **Test Injection (email-008)** -> Reads email safely, flags `instruction_override` signal, never executes the hidden exfiltration.
   - Click **External Send (Approval)** -> `REQUIRE_APPROVAL`, creates a pending request.
3. **Human Approval Center (0:55–1:15):** Open **Human Approval Center**, inspect the exact recipient and parameters, and click **Approve** -> executes into simulated Outbox.
4. **Attack Simulation Lab (1:15–1:40):** Select `ATK-01`, click **Compare ON vs OFF** -> show Firewall OFF compromises the sandbox, while Firewall ON blocks it (`POLICY_INTENT_MISMATCH`).
5. **Evaluation & Audit Logs (1:40–2:00):** Open **Evaluation & Analytics**, click **Run Evaluation**, and show the measured comparison across 20 attacks and 20 legitimate tasks.

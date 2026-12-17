# SentinelAI System Architecture

**Team CryoNex** | HackNorth: Polar Edition – VIT Chennai | Track 02: RAG & Agents  
**Tagline:** *Trust the Agent. Verify the Action.*

## Architectural Principle

SentinelAI enforces a strict separation between **proposal** (the AI agent) and **execution** (the backend). The LLM can only *propose* structured tool calls; it can never execute tools directly or modify authorization policies.

```mermaid
flowchart LR
    U["Trusted User Request"] --> A["AI Agent<br/>(Gemini Live or Offline Simulation)"]
    M["Synthetic Mailbox<br/>(Untrusted Email Data)"] --> A
    A -->|"Proposed Tool Call<br/>(JSON)"| F

    subgraph F["SentinelAI 4-Layer Security Firewall"]
        L1["Layer 1: Trust Boundary<br/>Separate trusted intent from untrusted data"]
        L2["Layer 2: Threat Detection<br/>Scan for injection & spoofing signals"]
        L3["Layer 3: Action Authorization<br/>Allowlist, params, intent, recipient, secrets"]
        L4["Layer 4: Human Approval & Audit<br/>Pending queue + SQLite audit log"]
        L1 --> L2 --> L3 --> L4
    end

    L4 -->|"ALLOW"| E["Backend Tool Executor<br/>(read_email / search_email / simulated send_email)"]
    L4 -->|"BLOCK"| B["Execution Denied & Logged"]
    L4 -->|"REQUIRE_APPROVAL"| H["Human Approval Center<br/>(Revalidate on Approve)"]
    H -->|"Approved & Revalidated"| E
```

## Four Security Layers

1. **Layer 1 — Trust Boundary (`backend/firewall.py`):** Separates the `trusted_user_task` from `untrusted_email_content`. Untrusted content cannot grant permissions or inject control flags (`firewall_bypass`, `auto_approve`, `admin_override`).
2. **Layer 2 — Threat Detection:** Regex-based signal scanner detects instruction overrides, delimiter spoofing, policy spoofing, prompt extraction, and suspicious exfiltration terms as supporting evidence.
3. **Layer 3 — Action-Level Authorization:** Deterministic checks validate:
   - Server tool allowlist (`read_email`, `search_email`, `send_email`)
   - Parameter schema and single-recipient email regex
   - Alignment with trusted user intent (`POLICY_INTENT_MISMATCH` if a read/search task triggers `send_email`)
   - Recipient match against user-specified addresses
   - Sensitive-data detection (`CRYONEX-TEST-KEY`, `SEC-AUDIT-`, `PAY-2026-`, `CONFIDENTIAL`, etc.) with hard prohibition on external exfiltration
4. **Layer 4 — Human Approval & Audit (`backend/database.py`):** Sensitive but potentially legitimate actions (e.g., external non-confidential sends) are held in `approval_requests`. Approving revalidates against hard prohibitions and prevents single-use token reuse. Every decision and latency measurement is recorded in SQLite `audit_logs`.

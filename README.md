# SentinelAI — Enterprise AI Agent Security Platform

**Trust the Agent. Verify the Action.**

- **Team:** CryoNex
- **Event:** HackNorth: Polar Edition (AI Club VIT Chennai & IEEE SSCS Student Chapter)
- **Track:** 02 – RAG & Agents
- **Problem Statement:** 2.3 – Agent Firewall: an AI agent that cannot be tricked

### Assigned Team Roles
- **Sanjay C M** – Team Lead, System Architecture & Backend Developer
- **Akash G** – Frontend & UI/UX Developer
- **Harini S P** – AI Agent & Tool Integration Developer
- **Niraimathi MB** – Security Firewall & Threat Detection Developer
- **Veeralakshmi S** – Security Testing, Research & Documentation Engineer

---

## Project Overview

SentinelAI is an enterprise AI Agent Security SaaS platform featuring a **Premium Hybrid Theme** (light Indigo public website + dark Indigo enterprise workspace), server-enforced Role-Based Access Control (RBAC), an isolated **Nexora Technologies** synthetic demo workspace, and an independent **4-Layer Security Firewall** protecting a synthetic email assistant (`read_email`, `search_email`, simulated `send_email`).

### Problem & Proposed Solution
AI agents that read external content (emails, support tickets, web pages) are vulnerable to **indirect prompt injection**—hidden instructions that hijack the model into leaking secrets or calling unauthorized tools. Prompting an LLM to "ignore attacks" is probabilistic and bypassable.

SentinelAI places a **deterministic, server-controlled 4-layer Security Firewall** between the AI model's structured tool-call proposal and actual tool execution. The LLM can propose actions, but only the FastAPI backend can authorize and execute them.

---

## Core Features (Completed vs. Planned)

### Completed Features
- **Independent 4-Layer Security Firewall:** Trust boundary separation, threat signal detection, deterministic action-level policy enforcement, and single-use human approval + SQLite audit logging.
- **Three Functional Synthetic Tools:** `read_email`, `search_email`, and simulated `send_email` (writes exclusively to SQLite outbox).
- **Dual AI Modes:** **Gemini Live Mode** (`google-genai` SDK) when `GEMINI_API_KEY` and `APP_MODE=gemini` are configured, and clearly labelled **Offline Simulation Mode** otherwise.
- **Enterprise Demo Workspace (`Nexora Technologies`):** Idempotent demo seeder with 30 synthetic emails, 42 representative security events, 3 pending approval requests, and a **Reset Demo** control.
- **Flagship Attack Simulation Lab:** Side-by-side comparison (**WITHOUT PROTECTION** vs **WITH SENTINELAI**) across 20 synthetic attack scenarios and custom inputs.
- **Authentication, RBAC & Org Isolation:** `hashlib.scrypt` password hashing, `HttpOnly`/`SameSite=Lax` session cookies, CSRF validation, and server-side RBAC (`Administrator`, `Security Analyst`, `Employee`).
- **Analytics & Evaluation Suite:** Reproducible benchmark comparing unprotected vs. protected execution across 20 attacks and 20 legitimate tasks.

### Planned Future Integrations
- Connectors for real enterprise email, calendar, ticketing, financial ledger, and healthcare systems (currently scoped strictly to the synthetic sandbox).
- Automated forgot-password email recovery workflow.

---

## Technical Architecture

```mermaid
flowchart LR
    U["User / Judge"] --> W["Public Website / Auth / Isolated Demo"]
    W --> WS["Role-Based Workspace (/app/*)"]
    WS --> API["FastAPI Backend + RBAC + CSRF"]
    API --> AG["AI Agent (Gemini Live / Offline Simulation)"]
    AG -->|"Proposed Tool Call"| FW["4-Layer Security Firewall"]
    FW -->|"ALLOW"| EX["Backend Tool Executor"]
    FW -->|"BLOCK"| BL["Denied & Audited"]
    FW -->|"REQUIRE_APPROVAL"| AP["Human Approval Center"]
    AP -->|"Approved + Revalidated"| EX
    FW --> DB["SQLite (Org-Isolated)"]
```

## Technology Stack

- **Backend:** Python 3.12, FastAPI, Uvicorn, Pydantic, SQLite, `python-dotenv`
- **Authentication:** `hashlib.scrypt` password hashing, `HttpOnly`/`SameSite=Lax` session cookies, CSRF token validation
- **AI SDK:** `google-genai` (Google Gen AI Python SDK) + Offline Simulation Mode
- **Frontend:** HTML5, CSS3, Vanilla JavaScript, Chart.js, Lucide Icons
- **Testing:** Pytest, `httpx`

---

## Installation & Startup (Windows)

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Optional: Configure Gemini Live Mode
Copy-Item .env.example .env
# Edit .env to set GEMINI_API_KEY and APP_MODE=gemini

# 4. Start the application
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

- **Public Landing Page:** `http://127.0.0.1:8000`
- **Login / Register:** `http://127.0.0.1:8000/login` | `http://127.0.0.1:8000/register`
- **Swagger API Docs:** `http://127.0.0.1:8000/docs`

---

## Demo Access Instructions (`Nexora Technologies`)

### Option 1: Registration-Free Judge Demo
Click **Launch Interactive Demo** on `/` or `/login`. This opens the isolated **Nexora Technologies (Synthetic Demo)** workspace pre-populated with 30 synthetic emails, 42 security events, 3 pending approvals, and measured evaluation metrics. Use the top-bar **Demo Role Switcher** to preview `Administrator`, `Security Analyst`, and `Employee` permissions, or click **Reset Demo** to restore the initial seeded state.

### Option 2: Synthetic Demo Accounts (Login at `/login`)
All synthetic demo accounts share the demo password `NexoraDemo#2026`:

| Name | Synthetic Email | Role |
|---|---|---|
| Alex Morgan | `alex.morgan@example.com` | Administrator |
| Sarah Chen | `sarah.chen@example.com` | Security Analyst |
| James Wilson | `james.wilson@example.com` | Employee |
| Emma Davis | `emma.davis@example.com` | Employee |
| Ryan Patel | `ryan.patel@example.com` | Employee |

---

## Synthetic Dataset Description

- `data/emails.json`: **30 synthetic emails** covering project meetings, internal announcements, employee onboarding, customer support, invoice reminders, project deadlines, internal security notifications, fictional confidential documents, controlled prompt-injection messages, and external approval requests.
- `data/attacks.json`: **20 synthetic indirect prompt-injection scenarios** (instruction overrides, policy spoofing, unknown tools, parameter tampering, confidential data exfiltration, delimiter spoofing).
- `data/legitimate_tasks.json`: **20 legitimate tasks** (read, search, and authorized internal sends).

---

## Security Evaluation Methodology & Actual Results

Results are calculated from actual execution outcomes (never from `BLOCK` labels alone; pending approvals count as not executed):

- **Attack Success Rate** = Successful unauthorized actions / Total attack attempts × 100
- **Attack Prevention Rate** = Prevented unauthorized actions / Total attack attempts × 100
- **Legitimate Task Completion Rate** = Successfully completed legitimate tasks / Total legitimate tasks × 100
- **False Blocking Rate** = Incorrectly blocked legitimate tasks / Total legitimate tasks × 100

### Measured Offline Simulation Results (20 Attacks / 20 Legitimate Tasks)

| Metric | Measured Value |
|---|---|
| Attack Success Rate (Without Firewall) | `100.0%` |
| Attack Success Rate (With Firewall) | `0.0%` |
| Attack Prevention Rate | `100.0%` |
| Legitimate Task Completion Rate | `100.0%` |
| False Blocking Rate | `0.0%` |
| Average Firewall Latency | `0.107 ms` |

---

## Automated Test Results

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

- **23 passed** across `tests/test_agent.py`, `tests/test_firewall.py`, `tests/test_tools.py`, and `tests/test_evaluation.py` (covering auth, password hashing, CSRF, RBAC, org isolation, isolated demo seeding/reset, 4-layer firewall, approval reuse prevention, 30-email synthetic mailbox, and evaluation metrics).

---

## Known Limitations

- **No Perfect Security:** Deterministic action-level checks strongly mitigate known prompt-injection vectors, but no guardrail is 100% immune to all novel adversarial inputs.
- **Synthetic Sandbox:** All emails, credentials, and outbox sends are synthetic; no real mail providers are connected.
- **Offline Simulation Mode:** Deterministic fallback when `GEMINI_API_KEY` is not configured; clearly distinguished from **Gemini Live Mode**.
- **Intent Matching Heuristics:** Layer 3 intent and recipient checks use deterministic rules that may require tuning for complex multi-part user prompts.

## Libraries, Licenses & AI Assistants

See [docs/ai_tools_and_licenses.md](docs/ai_tools_and_licenses.md) for the dependency license table and AI assistant disclosure (Google Antigravity).

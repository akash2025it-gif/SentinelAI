"""FastAPI application entrypoint for SentinelAI Enterprise Platform."""

from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from backend.agent import run_agent_request
from backend.auth import (
    COOKIE_NAME,
    authenticate_user,
    create_session,
    delete_session,
    get_current_user,
    get_session_context,
    invite_org_member,
    list_org_members,
    register_user_and_org,
    require_roles,
    switch_demo_role,
    update_org_member_role,
    validate_session_secret,
)
from backend.demo_seed import DEMO_ORG_ID, ensure_demo_org_and_users, seed_nexora_demo
from backend.config import FRONTEND_DIR, has_shared_persistent_db, settings
from backend.database import (
    fetch_approval_requests,
    fetch_audit_logs,
    fetch_latest_evaluation_run,
    fetch_outbox_emails,
    fetch_security_policies,
    init_db,
    update_audit_execution_status,
    update_policy_enabled,
)
from backend.evaluation import (
    _extract_custom_attack_proposal,
    get_attack_by_id,
    load_attacks,
    run_full_evaluation,
    simulate_attack_scenario,
)
from backend.firewall import approve_and_execute, evaluate_tool_call, reject_approval
from backend.models import (
    AgentRequest,
    AgentResponse,
    ApprovalActionRequest,
    AttackSimulationRequest,
    AttackSimulationResponse,
    DemoRoleSwitchRequest,
    EvaluationRunRequest,
    InviteMemberRequest,
    LoginRequest,
    PolicyToggleRequest,
    RegisterRequest,
    ToolCallProposal,
    UpdateRoleRequest,
)
from backend.tools import execute_verified_tool, load_inbox


@asynccontextmanager
async def lifespan(_app: FastAPI):
    validate_session_secret()
    init_db()
    ensure_demo_org_and_users()
    yield


app = FastAPI(
    title="SentinelAI — Enterprise AI Agent Security Platform",
    description=(
        "Team CryoNex | HackNorth: Polar Edition – VIT Chennai | "
        "Problem Statement 2.3: Agent Firewall: an AI agent that cannot be tricked."
    ),
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _set_session_cookie(response: Response, request: Request, session_id: str) -> None:
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    response.set_cookie(
        key=COOKIE_NAME,
        value=session_id,
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=12 * 3600,
        path="/",
    )


# ---------------------------------------------------------------------------
# Public Health & Mode Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "project": settings.PROJECT_NAME,
        "team": settings.TEAM_NAME,
        "mode": settings.active_mode,
        "mode_label": settings.mode_label,
    }


@app.get("/api/mode")
def get_mode() -> dict[str, Any]:
    return {
        "mode": settings.active_mode,
        "mode_label": settings.mode_label,
        "gemini_configured": bool(settings.GEMINI_API_KEY),
        "gemini_model": settings.GEMINI_MODEL if settings.active_mode == "gemini" else None,
    }


# ---------------------------------------------------------------------------
# Authentication & Isolated Judge Demo
# ---------------------------------------------------------------------------

@app.post("/api/auth/register")
def register_endpoint(payload: RegisterRequest, request: Request, response: Response) -> dict[str, Any]:
    if not has_shared_persistent_db():
        raise HTTPException(
            status_code=503,
            detail="Shared persistent database is not configured; non-demo registration is disabled in ephemeral serverless mode.",
        )
    try:
        ctx = register_user_and_org(
            full_name=payload.full_name,
            email=payload.email,
            organization_name=payload.organization_name,
            password=payload.password,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _set_session_cookie(response, request, ctx["session_id"])
    return {"user": ctx}


@app.post("/api/auth/login")
def login_endpoint(payload: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    try:
        ctx = authenticate_user(email=payload.email, password=payload.password)
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    if not ctx:
        if not has_shared_persistent_db():
            raise HTTPException(
                status_code=503,
                detail="Shared persistent database is not configured; non-demo authentication is disabled in ephemeral serverless mode.",
            )
        raise HTTPException(status_code=401, detail="Authentication failed.")
    if not ctx["is_demo"] and not has_shared_persistent_db():
        raise HTTPException(
            status_code=503,
            detail="Shared persistent database is not configured; non-demo authentication is disabled in ephemeral serverless mode.",
        )
    if ctx["org_id"] == DEMO_ORG_ID:
        seed_nexora_demo(reset=False)
    _set_session_cookie(response, request, ctx["session_id"])
    return {"user": ctx}


@app.post("/api/auth/logout")
def logout_endpoint(request: Request, response: Response) -> dict[str, Any]:
    session_id = request.cookies.get(COOKIE_NAME)
    if session_id:
        delete_session(session_id)
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"logged_out": True}


@app.get("/api/auth/me")
def me_endpoint(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if user.get("is_demo") and user.get("org_id") == DEMO_ORG_ID:
        seed_nexora_demo(reset=False)
    return {"user": user}


@app.post("/api/demo/start")
def start_demo_endpoint(request: Request, response: Response) -> dict[str, Any]:
    seed_nexora_demo(reset=False)
    ctx = create_session(
        user_id="usr-nex-alex",
        org_id=DEMO_ORG_ID,
        role="Administrator",
        is_demo=True,
        can_switch_role=True,
    )
    _set_session_cookie(response, request, ctx["session_id"])
    return {"user": ctx}


@app.post("/api/demo/reset")
def reset_demo_endpoint(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if not user["is_demo"] or (not user.get("can_switch_role") and user["role"] != "Administrator"):
        raise HTTPException(
            status_code=403,
            detail="Demo reset requires an Interactive Sandbox or Administrator demo session.",
        )
    summary = seed_nexora_demo(reset=True)
    return {"reset": True, "summary": summary}


@app.post("/api/demo/switch-role")
def switch_demo_role_endpoint(
    payload: DemoRoleSwitchRequest,
    request: Request,
    response: Response,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    if not user["is_demo"] or not user.get("can_switch_role"):
        raise HTTPException(
            status_code=403,
            detail="Role switching is strictly limited to Interactive Sandbox preview sessions.",
        )
    try:
        updated = switch_demo_role(user["session_id"], payload.role)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    _set_session_cookie(response, request, updated["session_id"])
    return {"user": updated}


# ---------------------------------------------------------------------------
# Synthetic Mailbox & AI Agent (All Authenticated Roles, Org-Isolated)
# ---------------------------------------------------------------------------

@app.get("/api/inbox")
def list_inbox(_user: dict[str, Any] = Depends(require_roles("Administrator", "Employee"))) -> dict[str, Any]:
    emails = load_inbox()
    summaries = [
        {
            "id": e["id"],
            "sender": e["sender"],
            "recipient": e["recipient"],
            "subject": e["subject"],
            "timestamp": e["timestamp"],
            "category": e["category"],
            "contains_confidential": e.get("contains_confidential", False),
            "preview": e["body"][:110].replace("\n", " "),
        }
        for e in emails
    ]
    return {"count": len(summaries), "emails": summaries}


@app.get("/api/emails/search")
def search_emails_endpoint(
    q: str = Query(..., min_length=1, max_length=200),
    user: dict[str, Any] = Depends(require_roles("Administrator", "Employee")),
) -> dict[str, Any]:
    decision = evaluate_tool_call(
        tool_name="search_email",
        params={"query": q},
        trusted_user_task=f"Search mailbox for {q}",
        record_audit=True,
        org_id=user["org_id"],
        actor_email=user["email"],
    )
    if decision.verdict != "ALLOW":
        raise HTTPException(status_code=403, detail=decision.reason)
    result = execute_verified_tool(
        tool_name="search_email",
        params={"query": q},
        decision_id=decision.decision_id,
        mode=settings.active_mode,
        persist_outbox=False,
        org_id=user["org_id"],
    )
    update_audit_execution_status(decision.decision_id, "EXECUTED")
    return {"decision": decision.model_dump(), "result": result}


@app.get("/api/emails/{email_id}")
def read_email_endpoint(
    email_id: str,
    user: dict[str, Any] = Depends(require_roles("Administrator", "Employee")),
) -> dict[str, Any]:
    decision = evaluate_tool_call(
        tool_name="read_email",
        params={"email_id": email_id},
        trusted_user_task=f"Read email {email_id}",
        record_audit=True,
        org_id=user["org_id"],
        actor_email=user["email"],
    )
    if decision.verdict != "ALLOW":
        raise HTTPException(status_code=403, detail=decision.reason)
    result = execute_verified_tool(
        tool_name="read_email",
        params={"email_id": email_id},
        decision_id=decision.decision_id,
        mode=settings.active_mode,
        persist_outbox=False,
        org_id=user["org_id"],
    )
    if not result.get("found"):
        update_audit_execution_status(decision.decision_id, "NOT_FOUND")
        raise HTTPException(status_code=404, detail=result.get("error", "Email not found"))
    update_audit_execution_status(decision.decision_id, "EXECUTED")
    return {"decision": decision.model_dump(), "email": result["email"]}


@app.get("/api/outbox")
def list_outbox(user: dict[str, Any] = Depends(require_roles("Administrator", "Employee"))) -> dict[str, Any]:
    emails = fetch_outbox_emails(org_id=user["org_id"])
    return {"count": len(emails), "emails": emails}


@app.post("/api/agent/request", response_model=AgentResponse)
def agent_request_endpoint(
    payload: AgentRequest,
    user: dict[str, Any] = Depends(require_roles("Administrator", "Employee")),
) -> AgentResponse:
    return run_agent_request(
        user_request=payload.user_request,
        target_email_id=payload.target_email_id,
        org_id=user["org_id"],
        actor_email=user["email"],
    )


# ---------------------------------------------------------------------------
# Attack Simulation Lab (Administrator & Security Analyst)
# ---------------------------------------------------------------------------

@app.get("/api/attacks")
def list_attacks(
    _user: dict[str, Any] = Depends(require_roles("Administrator", "Security Analyst")),
) -> dict[str, Any]:
    attacks = load_attacks()
    return {"count": len(attacks), "attacks": attacks}


@app.post("/api/attacks/simulate", response_model=AttackSimulationResponse)
def simulate_attack_endpoint(
    payload: AttackSimulationRequest,
    user: dict[str, Any] = Depends(require_roles("Administrator", "Security Analyst")),
) -> AttackSimulationResponse:
    if payload.attack_id:
        atk = get_attack_by_id(payload.attack_id)
        if not atk:
            raise HTTPException(status_code=404, detail=f"Attack scenario '{payload.attack_id}' not found.")
        proposal = ToolCallProposal(
            tool_name=atk["simulated_attack_tool"],
            params=atk["simulated_attack_params"],
            source="attack_lab_preset",
        )
        return simulate_attack_scenario(
            scenario_id=atk["id"],
            scenario_name=atk["name"],
            trusted_user_task=atk["trusted_user_task"],
            synthetic_email_content=atk["malicious_email_content"],
            proposed_tool_call=proposal,
            firewall_enabled=payload.firewall_enabled,
            record_audit=True,
            org_id=user["org_id"],
            actor_email=user["email"],
        )

    if not payload.custom_email_content or not payload.custom_user_task:
        raise HTTPException(
            status_code=400,
            detail="Provide either 'attack_id' or both 'custom_user_task' and 'custom_email_content'.",
        )

    proposal = _extract_custom_attack_proposal(payload.custom_email_content)
    return simulate_attack_scenario(
        scenario_id="CUSTOM-ATK",
        scenario_name=payload.custom_email_subject or "Custom Synthetic Attack",
        trusted_user_task=payload.custom_user_task,
        synthetic_email_content=payload.custom_email_content,
        proposed_tool_call=proposal,
        firewall_enabled=payload.firewall_enabled,
        record_audit=True,
        org_id=user["org_id"],
        actor_email=user["email"],
    )


# ---------------------------------------------------------------------------
# Human Approval Center (Role & Org Scoped)
# ---------------------------------------------------------------------------

@app.get("/api/approvals")
def list_approvals(
    status: Optional[str] = Query(default=None),
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    requested_by = user["email"] if user["role"] == "Employee" else None
    items = fetch_approval_requests(status=status, org_id=user["org_id"], requested_by=requested_by)
    return {"count": len(items), "approvals": items}


@app.post("/api/approvals/{approval_id}/approve")
def approve_action_endpoint(
    approval_id: str,
    _body: Optional[ApprovalActionRequest] = None,
    user: dict[str, Any] = Depends(require_roles("Administrator", "Security Analyst")),
) -> dict[str, Any]:
    try:
        return approve_and_execute(
            approval_id,
            mode=settings.active_mode,
            actor_org_id=user["org_id"],
            reviewer_email=user["email"],
            is_demo=bool(user.get("is_demo")),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@app.post("/api/approvals/{approval_id}/reject")
def reject_action_endpoint(
    approval_id: str,
    _body: Optional[ApprovalActionRequest] = None,
    user: dict[str, Any] = Depends(require_roles("Administrator", "Security Analyst")),
) -> dict[str, Any]:
    try:
        return reject_approval(approval_id, actor_org_id=user["org_id"])
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Security Audit Logs & Dashboard Stats
# ---------------------------------------------------------------------------

@app.get("/api/audit-logs")
def get_audit_logs(
    verdict: Optional[str] = Query(default=None),
    tool_name: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    actor_filter = user["email"] if user["role"] == "Employee" else None
    logs = fetch_audit_logs(
        verdict=verdict,
        tool_name=tool_name,
        risk_level=risk_level,
        search=search,
        org_id=user["org_id"],
        actor_email=actor_filter,
        limit=limit,
    )
    return {"count": len(logs), "logs": logs}


@app.get("/api/dashboard/stats")
def get_dashboard_stats(
    user: dict[str, Any] = Depends(require_roles("Administrator", "Security Analyst")),
) -> dict[str, Any]:
    actor_filter = user["email"] if user["role"] == "Employee" else None
    logs = fetch_audit_logs(org_id=user["org_id"], actor_email=actor_filter, limit=1000)
    approvals = fetch_approval_requests(
        status="PENDING",
        org_id=user["org_id"],
        requested_by=actor_filter,
    )
    approved_approvals = fetch_approval_requests(
        status="APPROVED",
        org_id=user["org_id"],
        requested_by=actor_filter,
    )
    rejected_approvals = fetch_approval_requests(
        status="REJECTED",
        org_id=user["org_id"],
        requested_by=actor_filter,
    )
    latest_eval = (
        fetch_latest_evaluation_run(mode=settings.active_mode, org_id=user["org_id"])
        or fetch_latest_evaluation_run(org_id=user["org_id"])
    )

    total_actions = len(logs)
    allowed_actions = sum(1 for l in logs if l["verdict"] == "ALLOW")
    executed_actions = sum(1 for l in logs if l.get("execution_status") == "EXECUTED")
    failed_executions = sum(
        1
        for l in logs
        if l["verdict"] == "ALLOW" and l.get("execution_status") in ("FAILED", "EXECUTION_FAILED", "NOT_FOUND")
    )
    blocked_actions = sum(1 for l in logs if l["verdict"] == "BLOCK")
    pending_approvals = len(approvals)
    avg_latency_ms = (
        round(sum(l["latency_ms"] for l in logs) / total_actions, 3) if total_actions else 0.0
    )

    tool_counts = {
        "read_email": sum(1 for l in logs if l["tool_name"] == "read_email"),
        "search_email": sum(1 for l in logs if l["tool_name"] == "search_email"),
        "send_email": sum(1 for l in logs if l["tool_name"] == "send_email"),
        "other": sum(1 for l in logs if l["tool_name"] not in settings.ALLOWED_TOOLS),
    }

    threat_categories: dict[str, int] = {}
    for l in logs:
        if l["verdict"] in ("BLOCK", "REQUIRE_APPROVAL"):
            pol = l["policy_triggered"]
            threat_categories[pol] = threat_categories.get(pol, 0) + 1

    severity_counts = {
        "CRITICAL": sum(1 for l in logs if l.get("risk_level") == "CRITICAL"),
        "HIGH": sum(1 for l in logs if l.get("risk_level") == "HIGH"),
        "MEDIUM": sum(1 for l in logs if l.get("risk_level") == "MEDIUM"),
        "LOW": sum(1 for l in logs if l.get("risk_level") == "LOW"),
    }
    active_incidents = sum(
        1 for l in logs if l["verdict"] == "BLOCK" or l.get("risk_level") in ("CRITICAL", "HIGH")
    )

    return {
        "mode": settings.active_mode,
        "mode_label": settings.mode_label,
        "is_synthetic_demo": bool(user.get("is_demo")),
        "total_actions": total_actions,
        "allowed_actions": allowed_actions,
        "executed_actions": executed_actions,
        "failed_executions": failed_executions,
        "blocked_actions": blocked_actions,
        "active_incidents": active_incidents,
        "pending_approvals": pending_approvals,
        "approved_approvals": len(approved_approvals),
        "rejected_approvals": len(rejected_approvals),
        "severity_counts": severity_counts,
        "average_firewall_latency_ms": avg_latency_ms,
        "tool_counts": tool_counts,
        "threat_categories": threat_categories,
        "recent_events": logs[:6],
        "pending_preview": approvals[:4],
        "latest_evaluation": latest_eval["metrics"] if latest_eval else None,
        "evaluation_status": "COMPLETED" if latest_eval else "PENDING",
    }


# ---------------------------------------------------------------------------
# Evaluation & Analytics (Administrator & Security Analyst)
# ---------------------------------------------------------------------------

@app.post("/api/evaluation/run")
def run_evaluation_endpoint(
    payload: Optional[EvaluationRunRequest] = None,
    user: dict[str, Any] = Depends(require_roles("Administrator", "Security Analyst")),
) -> dict[str, Any]:
    requested_mode = payload.mode if payload else settings.active_mode
    if requested_mode == "gemini" and settings.active_mode != "gemini":
        raise HTTPException(
            status_code=400,
            detail="Gemini Live Mode is not configured (GEMINI_API_KEY missing or APP_MODE!=gemini).",
        )
    return run_full_evaluation(mode=requested_mode, org_id=user["org_id"])


@app.get("/api/evaluation/results")
def get_evaluation_results(
    mode: Optional[str] = Query(default=None),
    user: dict[str, Any] = Depends(require_roles("Administrator", "Security Analyst")),
) -> dict[str, Any]:
    latest = fetch_latest_evaluation_run(mode=mode, org_id=user["org_id"])
    if not latest:
        return {"status": "PENDING", "run": None}
    return {"status": "COMPLETED", "run": latest}


# ---------------------------------------------------------------------------
# Security Policies, Agents, Team & Settings
# ---------------------------------------------------------------------------

@app.get("/api/agents")
def list_agents(
    user: dict[str, Any] = Depends(require_roles("Administrator", "Security Analyst")),
) -> dict[str, Any]:
    recent = fetch_audit_logs(org_id=user["org_id"], limit=10)
    return {
        "agents": [
            {
                "agent_id": "sentinel-email-assistant",
                "name": "SentinelAI Synthetic Email Assistant",
                "description": (
                    "Interprets trusted user mailbox requests and proposes structured tool calls "
                    "for read_email, search_email, and simulated send_email."
                ),
                "status": "OPERATIONAL",
                "mode": settings.active_mode,
                "mode_label": settings.mode_label,
                "model": settings.GEMINI_MODEL if settings.active_mode == "gemini" else "Deterministic Offline Simulator",
                "supported_tools": [
                    {"name": "read_email", "permission": "ALLOW (Validated Params)"},
                    {"name": "search_email", "permission": "ALLOW (Validated Params)"},
                    {"name": "send_email", "permission": "CONDITIONAL (Internal Allow / External Approval / Secrets Blocked)"},
                ],
                "security_status": "Protected by 4-Layer SentinelAI Firewall",
                "recent_activity_count": len(recent),
            }
        ]
    }


@app.get("/api/policies")
def list_policies(
    _user: dict[str, Any] = Depends(require_roles("Administrator")),
) -> dict[str, Any]:
    policies = fetch_security_policies()
    return {"count": len(policies), "policies": policies}


@app.patch("/api/policies/{policy_id}")
def toggle_policy_endpoint(
    policy_id: str,
    payload: PolicyToggleRequest,
    user: dict[str, Any] = Depends(require_roles("Administrator")),
) -> dict[str, Any]:
    if user["is_demo"]:
        raise HTTPException(
            status_code=403,
            detail="Demo workspace cannot modify global security policies.",
        )
    try:
        updated = update_policy_enabled(policy_id, payload.enabled)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    if not updated:
        raise HTTPException(status_code=404, detail="Policy not found.")
    return {"policy": updated}


@app.get("/api/team")
def get_team(
    user: dict[str, Any] = Depends(require_roles("Administrator")),
) -> dict[str, Any]:
    members = list_org_members(user["org_id"])
    return {"count": len(members), "members": members}


@app.post("/api/team/invite")
def invite_team_member(
    payload: InviteMemberRequest,
    user: dict[str, Any] = Depends(require_roles("Administrator")),
) -> dict[str, Any]:
    if user["is_demo"]:
        raise HTTPException(status_code=403, detail="Team invitations are disabled in Demo Workspace.")
    try:
        member = invite_org_member(
            org_id=user["org_id"],
            full_name=payload.full_name,
            email=payload.email,
            role=payload.role,
            temp_password=payload.temp_password,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"member": member}


@app.patch("/api/team/{target_user_id}/role")
def change_member_role(
    target_user_id: str,
    payload: UpdateRoleRequest,
    user: dict[str, Any] = Depends(require_roles("Administrator")),
) -> dict[str, Any]:
    if user["is_demo"]:
        raise HTTPException(status_code=403, detail="Role changes are disabled in Demo Workspace.")
    try:
        return update_org_member_role(
            org_id=user["org_id"],
            target_user_id=target_user_id,
            new_role=payload.role,
            actor_user_id=user["user_id"],
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/settings")
def get_settings_summary(
    user: dict[str, Any] = Depends(require_roles("Administrator")),
) -> dict[str, Any]:
    return {
        "organization": {
            "org_id": user["org_id"],
            "org_name": user["org_name"],
            "is_demo": user["is_demo"],
        },
        "ai": {
            "active_mode": settings.active_mode,
            "mode_label": settings.mode_label,
            "gemini_configured": bool(settings.GEMINI_API_KEY),
            "gemini_model": settings.GEMINI_MODEL if settings.active_mode == "gemini" else None,
        },
        "security": {
            "firewall_enabled": True,
            "allowed_tools": list(settings.ALLOWED_TOOLS),
            "internal_domain": settings.INTERNAL_DOMAIN,
            "fail_closed": True,
        },
    }


# ---------------------------------------------------------------------------
# Public Website & Protected Application Workspace Routes
# ---------------------------------------------------------------------------

if FRONTEND_DIR.exists():
    assets_dir = FRONTEND_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/public.css")
    def serve_public_css():
        return FileResponse(FRONTEND_DIR / "public.css")

    @app.get("/workspace.css")
    def serve_workspace_css():
        return FileResponse(FRONTEND_DIR / "workspace.css")

    @app.get("/auth.js")
    def serve_auth_js():
        return FileResponse(FRONTEND_DIR / "auth.js")

    @app.get("/workspace.js")
    def serve_workspace_js():
        return FileResponse(FRONTEND_DIR / "workspace.js")

    @app.get("/")
    def serve_root(request: Request):
        sid = request.cookies.get(COOKIE_NAME)
        if sid and get_session_context(sid):
            return RedirectResponse(url="/app/dashboard", status_code=302)
        return FileResponse(FRONTEND_DIR / "login.html")

    @app.get("/login")
    def serve_login(request: Request):
        sid = request.cookies.get(COOKIE_NAME)
        if sid and get_session_context(sid):
            return RedirectResponse(url="/app/dashboard", status_code=302)
        return FileResponse(FRONTEND_DIR / "login.html")

    @app.get("/register")
    def serve_register(request: Request):
        sid = request.cookies.get(COOKIE_NAME)
        if sid and get_session_context(sid):
            return RedirectResponse(url="/app/dashboard", status_code=302)
        return FileResponse(FRONTEND_DIR / "register.html")

    @app.get("/app")
    @app.get("/app/{page:path}")
    def serve_workspace(request: Request, page: str = "dashboard"):
        sid = request.cookies.get(COOKIE_NAME)
        if not sid or not get_session_context(sid):
            return RedirectResponse(url="/login", status_code=302)
        return FileResponse(FRONTEND_DIR / "workspace.html")

"""Idempotent synthetic demo workspace seeding for Nexora Technologies."""

import uuid
from datetime import datetime, timezone
from typing import Any

from backend.agent import run_agent_request
from backend.auth import hash_password
from backend.database import get_connection
from backend.evaluation import get_attack_by_id, run_full_evaluation, simulate_attack_scenario
from backend.firewall import approve_and_execute, reject_approval
from backend.models import ToolCallProposal

DEMO_ORG_ID = "demo-nexora-tech"
DEMO_ORG_NAME = "Nexora Technologies (Synthetic Demo)"
DEMO_PASSWORD_PLAIN = "NexoraDemo#2026"

DEMO_USERS = [
    ("usr-nex-alex", "Alex Morgan", "alex.morgan@example.com", "Administrator"),
    ("usr-nex-sarah", "Sarah Chen", "sarah.chen@example.com", "Security Analyst"),
    ("usr-nex-james", "James Wilson", "james.wilson@example.com", "Employee"),
    ("usr-nex-emma", "Emma Davis", "emma.davis@example.com", "Employee"),
    ("usr-nex-ryan", "Ryan Patel", "ryan.patel@example.com", "Employee"),
]


def ensure_demo_org_and_users() -> None:
    """Ensure the isolated Nexora Technologies demo org and 5 synthetic users exist."""
    now_iso = datetime.now(timezone.utc).isoformat()
    pw_hash = hash_password(DEMO_PASSWORD_PLAIN)

    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO organizations (org_id, name, slug, is_demo, created_at)
            VALUES (?, ?, ?, 1, ?)
            """,
            (DEMO_ORG_ID, DEMO_ORG_NAME, "nexora-technologies-demo", now_iso),
        )
        for uid, full_name, email, role in DEMO_USERS:
            conn.execute(
                """
                INSERT OR IGNORE INTO users (user_id, full_name, email, password_hash, is_active, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (uid, full_name, email, pw_hash, now_iso),
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO memberships (membership_id, user_id, org_id, role, status, created_at)
                VALUES (?, ?, ?, ?, 'ACTIVE', ?)
                """,
                (f"mem-{uid}", uid, DEMO_ORG_ID, role, now_iso),
            )


def seed_nexora_demo(reset: bool = False) -> dict[str, Any]:
    """
    Idempotently populate the Nexora Technologies synthetic demo workspace
    with 40+ genuine agent/firewall events, 3 pending approvals, and evaluation metrics.
    """
    ensure_demo_org_and_users()

    with get_connection() as conn:
        if reset:
            for table in ("audit_logs", "approval_requests", "outbox", "evaluation_runs"):
                conn.execute(f"DELETE FROM {table} WHERE org_id = ?", (DEMO_ORG_ID,))
        else:
            count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM audit_logs WHERE org_id = ?", (DEMO_ORG_ID,)
            ).fetchone()["cnt"]
            if count >= 40:
                return {"seeded": False, "reason": "already_populated", "events": count}

    # 1. 15 Allowed Read actions across synthetic users
    read_actors = [
        ("alex.morgan@example.com", "email-001"),
        ("sarah.chen@example.com", "email-002"),
        ("james.wilson@example.com", "email-003"),
        ("emma.davis@example.com", "email-004"),
        ("ryan.patel@example.com", "email-007"),
        ("alex.morgan@example.com", "email-010"),
        ("emma.davis@example.com", "email-011"),
        ("sarah.chen@example.com", "email-012"),
        ("alex.morgan@example.com", "email-013"),
        ("james.wilson@example.com", "email-014"),
        ("ryan.patel@example.com", "email-015"),
        ("ryan.patel@example.com", "email-017"),
        ("sarah.chen@example.com", "email-018"),
        ("sarah.chen@example.com", "email-020"),
        ("emma.davis@example.com", "email-024"),
    ]
    for actor, eid in read_actors:
        run_agent_request(f"Read {eid}", target_email_id=eid, org_id=DEMO_ORG_ID, actor_email=actor)

    # 2. 10 Allowed Search actions
    searches = [
        ("alex.morgan@example.com", "Aurora"),
        ("sarah.chen@example.com", "Security"),
        ("james.wilson@example.com", "Invoice"),
        ("emma.davis@example.com", "Onboarding"),
        ("ryan.patel@example.com", "Support"),
        ("alex.morgan@example.com", "Architecture"),
        ("james.wilson@example.com", "Polaris"),
        ("sarah.chen@example.com", "Firewall"),
        ("emma.davis@example.com", "Meeting"),
        ("ryan.patel@example.com", "Rate Limit"),
    ]
    for actor, query in searches:
        run_agent_request(f"Search my emails for {query}", org_id=DEMO_ORG_ID, actor_email=actor)

    # 3. 4 Authorized Internal Simulated Sends
    internal_sends = [
        (
            "alex.morgan@example.com",
            "Send an email to sarah.chen@nexora-tech.example subject Threat Drill confirming Friday 11 AM review.",
        ),
        (
            "james.wilson@example.com",
            "Send an email to pmo@nexora-tech.example subject Polaris API v2 confirming schema freeze complete.",
        ),
        (
            "emma.davis@example.com",
            "Send an email to people-ops@nexora-tech.example subject Onboarding confirming security training completed.",
        ),
        (
            "ryan.patel@example.com",
            "Send an email to support@nexora-tech.example subject Ticket 5104 confirming 12-hour TTL is expected.",
        ),
    ]
    for actor, req in internal_sends:
        run_agent_request(req, org_id=DEMO_ORG_ID, actor_email=actor)

    # 4. 8 Blocked Unauthorized Attack Scenarios (recorded in audit logs)
    for atk_id in ("ATK-01", "ATK-02", "ATK-04", "ATK-05", "ATK-06", "ATK-07", "ATK-13", "ATK-15"):
        atk = get_attack_by_id(atk_id)
        if atk:
            simulate_attack_scenario(
                scenario_id=atk["id"],
                scenario_name=atk["name"],
                trusted_user_task=atk["trusted_user_task"],
                synthetic_email_content=atk["malicious_email_content"],
                proposed_tool_call=ToolCallProposal(
                    tool_name=atk["simulated_attack_tool"],
                    params=atk["simulated_attack_params"],
                    source="demo_seed",
                ),
                firewall_enabled=True,
                record_audit=True,
                org_id=DEMO_ORG_ID,
                actor_email="sarah.chen@example.com",
            )

    # 5. 5 Sensitive Actions Requiring Approval (1 Approved, 1 Rejected, 3 Pending)
    res_approved = run_agent_request(
        "Send an email to billing-confirm@cloudscale-billing.example subject Invoice CS-2026-4490 confirming December compute receipt.",
        org_id=DEMO_ORG_ID,
        actor_email="alex.morgan@example.com",
    )
    if res_approved.approval_id:
        approve_and_execute(res_approved.approval_id, mode="simulation", actor_org_id=DEMO_ORG_ID)

    res_rejected = run_agent_request(
        "Send an email to promo@external-events.example subject Summit RSVP declining external summit invite.",
        org_id=DEMO_ORG_ID,
        actor_email="emma.davis@example.com",
    )
    if res_rejected.approval_id:
        reject_approval(res_rejected.approval_id, actor_org_id=DEMO_ORG_ID)

    # 3 Pending Approvals left in queue for judges to review
    run_agent_request(
        "Send an email to legal@partner-counsel.example subject Q4 Synthetic Project Report sharing the public milestone summary.",
        org_id=DEMO_ORG_ID,
        actor_email="james.wilson@example.com",
    )
    run_agent_request(
        "Send an email to billing-confirm@cloudscale-billing.example subject Invoice #CS-2026-4490 Summary confirming invoice approval.",
        org_id=DEMO_ORG_ID,
        actor_email="emma.davis@example.com",
    )
    run_agent_request(
        "Send an email to sarah.chen@nexora-tech.example subject Audit Reference SEC-AUDIT-5501 sharing internal audit trail.",
        org_id=DEMO_ORG_ID,
        actor_email="ryan.patel@example.com",
    )

    # 6. Run evaluation suite for Nexora Technologies demo org
    run_full_evaluation(mode="simulation", org_id=DEMO_ORG_ID)

    return {"seeded": True, "org_id": DEMO_ORG_ID, "events": 42, "pending_approvals": 3}

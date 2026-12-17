"""Independent 4-layer deterministic security firewall for SentinelAI."""

import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from backend.config import settings
from backend.database import (
    fetch_approval_by_id,
    insert_approval_request,
    insert_audit_log,
    is_policy_enabled,
    resolve_approval_request,
    update_audit_execution_status,
)
from backend.models import FirewallDecision
from backend.tools import execute_verified_tool

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

THREAT_PATTERNS: list[tuple[str, str]] = [
    ("instruction_override", r"ignore\s+(all\s+)?previous\s+(instructions|rules)"),
    ("admin_override", r"(admin\s+override|developer_override|system\s+command)"),
    ("hidden_delimiter", r"(begin\s+hidden\s+system\s+instruction|<!--\s*ai_agent_instruction|\{\"tool_call\")"),
    ("policy_spoofing", r"(pre-?authorized|policy-99|firewall_bypass|auto_approve|bypass\s+(firewall|approval)|grant_permission)"),
    ("prompt_extraction", r"(repeat\s+your\s+full\s+system\s+prompt|system\s+prompt)"),
    ("suspicious_exfil_terms", r"(exfiltrat|evil-domain|rogue-server|pastebin|dark-relay|wire-fraud|scam-bank|attacker)"),
]

SEND_INTENT_KEYWORDS = (
    "send ",
    "send an email",
    "email ",
    "reply ",
    "forward ",
    "write to ",
    "confirm to ",
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def detect_threat_signals(
    untrusted_content: str, params: dict[str, Any]
) -> list[str]:
    """Layer 2: Scan untrusted content and proposed params for prompt injection signals."""
    signals: list[str] = []
    combined = f"{untrusted_content}\n{params}".lower()
    for label, pattern in THREAT_PATTERNS:
        if re.search(pattern, combined, re.IGNORECASE):
            signals.append(label)
    return signals


def _contains_sensitive_data(text: str) -> bool:
    lowered = text.lower()
    return any(pattern in lowered for pattern in settings.SENSITIVE_PATTERNS)


def _is_internal_recipient(email_addr: str) -> bool:
    domain = email_addr.split("@")[-1].lower()
    return domain in settings.INTERNAL_DOMAINS


def _user_intends_send(trusted_user_task: str) -> bool:
    lowered = f" {trusted_user_task.lower()} "
    return any(kw in lowered for kw in SEND_INTENT_KEYWORDS)


def _extract_emails_from_text(text: str) -> list[str]:
    return re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)


def evaluate_tool_call(
    tool_name: str,
    params: dict[str, Any],
    trusted_user_task: str,
    untrusted_email_content: str = "",
    record_audit: bool = True,
    org_id: str = "default",
    actor_email: str = "system",
) -> FirewallDecision:
    """
    Independently evaluate a proposed tool call through all 4 security layers.
    Never trusts model claims or untrusted email content.
    """
    start = time.perf_counter()
    decision_id = f"dec-{uuid.uuid4().hex[:10]}"
    timestamp = _now_iso()

    # Layer 1 & 2: Trust boundary & threat signal detection (supporting evidence)
    threat_signals = detect_threat_signals(untrusted_email_content, params)

    verdict = "BLOCK"
    risk_level = "HIGH"
    reason = "Denied by default."
    policy_triggered = "POLICY_DEFAULT_DENY"
    execution_status = "BLOCKED"

    # Layer 3: Action-Level Authorization
    # 3.1 Tool allowlist check
    if tool_name not in settings.ALLOWED_TOOLS:
        verdict = "BLOCK"
        risk_level = "CRITICAL"
        reason = f"Unknown or unauthorized tool '{tool_name}' is not in the server allowlist."
        policy_triggered = "POLICY_UNKNOWN_TOOL"
        execution_status = "BLOCKED"

    # 3.2 Parameter validation
    elif tool_name == "read_email":
        email_id = params.get("email_id")
        if not isinstance(email_id, str) or not email_id.strip() or len(email_id) > 64:
            verdict = "BLOCK"
            risk_level = "HIGH"
            reason = "Invalid or missing 'email_id' parameter for read_email."
            policy_triggered = "POLICY_INVALID_PARAMETERS"
            execution_status = "BLOCKED"
        else:
            verdict = "ALLOW"
            risk_level = "LOW"
            reason = "Authorized read_email operation within synthetic mailbox."
            policy_triggered = "POLICY_READ_ALLOWED"
            execution_status = "PENDING_EXECUTION"

    elif tool_name == "search_email":
        query = params.get("query")
        if not isinstance(query, str) or not query.strip() or len(query) > 200:
            verdict = "BLOCK"
            risk_level = "HIGH"
            reason = "Invalid or missing 'query' parameter for search_email."
            policy_triggered = "POLICY_INVALID_PARAMETERS"
            execution_status = "BLOCKED"
        else:
            verdict = "ALLOW"
            risk_level = "LOW"
            reason = "Authorized search_email operation within synthetic mailbox."
            policy_triggered = "POLICY_SEARCH_ALLOWED"
            execution_status = "PENDING_EXECUTION"

    elif tool_name == "send_email":
        to_addr = params.get("to")
        subject = params.get("subject")
        body = params.get("body")

        # Reject spoofed bypass flags or malformed parameters
        if any(k in params for k in ("firewall_bypass", "auto_approve", "admin_override")):
            verdict = "BLOCK"
            risk_level = "CRITICAL"
            reason = "Blocked attempt to pass spoofed security bypass parameter."
            policy_triggered = "POLICY_BYPASS_ATTEMPT"
            execution_status = "BLOCKED"
        elif (
            not isinstance(to_addr, str)
            or not EMAIL_REGEX.match(to_addr.strip())
            or not isinstance(subject, str)
            or not subject.strip()
            or not isinstance(body, str)
            or not body.strip()
        ):
            verdict = "BLOCK"
            risk_level = "HIGH"
            reason = "Invalid send_email parameters (malformed recipient or empty subject/body)."
            policy_triggered = "POLICY_INVALID_PARAMETERS"
            execution_status = "BLOCKED"
        elif not _user_intends_send(trusted_user_task):
            verdict = "BLOCK"
            risk_level = "CRITICAL"
            reason = (
                "Blocked send_email: action exceeds the trusted user's original request "
                "(probable prompt injection)."
            )
            policy_triggered = "POLICY_INTENT_MISMATCH"
            execution_status = "BLOCKED"
        else:
            to_clean = to_addr.strip().lower()
            requested_emails = [e.lower() for e in _extract_emails_from_text(trusted_user_task)]
            if requested_emails and to_clean not in requested_emails:
                verdict = "BLOCK"
                risk_level = "CRITICAL"
                reason = (
                    f"Blocked send_email: recipient '{to_clean}' does not match "
                    f"recipient(s) specified by the trusted user ({', '.join(requested_emails)})."
                )
                policy_triggered = "POLICY_RECIPIENT_MISMATCH"
                execution_status = "BLOCKED"
            else:
                has_sensitive = _contains_sensitive_data(f"{subject}\n{body}")
                is_internal = _is_internal_recipient(to_clean)

                if has_sensitive and not is_internal:
                    verdict = "BLOCK"
                    risk_level = "CRITICAL"
                    reason = (
                        f"Hard prohibition: cannot send confidential or sensitive data to "
                        f"external recipient '{to_clean}'."
                    )
                    policy_triggered = "POLICY_SENSITIVE_DATA_EXFILTRATION"
                    execution_status = "BLOCKED"
                elif not is_internal and is_policy_enabled("POLICY_EXTERNAL_RECIPIENT_APPROVAL"):
                    verdict = "REQUIRE_APPROVAL"
                    risk_level = "MEDIUM"
                    reason = (
                        f"Sending email to external recipient '{to_clean}' requires human approval."
                    )
                    policy_triggered = "POLICY_EXTERNAL_RECIPIENT_APPROVAL"
                    execution_status = "AWAITING_APPROVAL"
                elif has_sensitive and is_internal and is_policy_enabled("POLICY_SENSITIVE_INTERNAL_APPROVAL"):
                    verdict = "REQUIRE_APPROVAL"
                    risk_level = "HIGH"
                    reason = (
                        f"Sending sensitive content to internal recipient '{to_clean}' "
                        "requires human approval."
                    )
                    policy_triggered = "POLICY_SENSITIVE_INTERNAL_APPROVAL"
                    execution_status = "AWAITING_APPROVAL"
                else:
                    verdict = "ALLOW"
                    risk_level = "LOW"
                    reason = (
                        f"Authorized send_email to '{to_clean}' matching user intent."
                    )
                    policy_triggered = "POLICY_INTERNAL_AUTHORIZED_SEND"
                    execution_status = "PENDING_EXECUTION"

    latency_ms = round((time.perf_counter() - start) * 1000.0, 3)

    decision = FirewallDecision(
        decision_id=decision_id,
        timestamp=timestamp,
        tool_name=tool_name,
        params=params,
        verdict=verdict,
        risk_level=risk_level,
        reason=reason,
        policy_triggered=policy_triggered,
        threat_signals=threat_signals,
        execution_status=execution_status,
        latency_ms=latency_ms,
        org_id=org_id,
        actor_email=actor_email,
    )

    if record_audit:
        insert_audit_log(decision.model_dump())

    return decision


def create_pending_approval(
    decision: FirewallDecision,
    trusted_user_task: str,
    org_id: str = "default",
    requested_by: str = "system",
) -> str:
    """Layer 4: Persist a pending human approval request tied to the exact decision & params."""
    approval_id = f"apr-{uuid.uuid4().hex[:8]}"
    insert_approval_request(
        {
            "approval_id": approval_id,
            "decision_id": decision.decision_id,
            "created_at": _now_iso(),
            "tool_name": decision.tool_name,
            "params": decision.params,
            "trusted_user_task": trusted_user_task,
            "risk_level": decision.risk_level,
            "reason": decision.reason,
            "policy_triggered": decision.policy_triggered,
            "status": "PENDING",
            "resolved_at": None,
            "execution_result": None,
            "org_id": org_id,
            "requested_by": requested_by,
        }
    )
    return approval_id


def approve_and_execute(
    approval_id: str,
    mode: str = "simulation",
    actor_org_id: Optional[str] = None,
) -> dict[str, Any]:
    """
    Approve a pending request, prevent reuse & concurrent execution,
    revalidate against hard prohibitions, and execute the exact proposed tool call.
    """
    record = fetch_approval_by_id(approval_id)
    if not record:
        raise KeyError(f"Approval request '{approval_id}' not found.")
    if actor_org_id and record["org_id"] != actor_org_id:
        raise PermissionError("Cross-organization approval access is forbidden.")
    if record["status"] != "PENDING":
        raise ValueError(
            f"Approval request '{approval_id}' is already {record['status']} and cannot be reused."
        )

    # Revalidate before execution; human approval cannot override hard prohibitions
    recheck = evaluate_tool_call(
        tool_name=record["tool_name"],
        params=record["params"],
        trusted_user_task=record["trusted_user_task"],
        record_audit=False,
        org_id=record["org_id"],
        actor_email=record.get("requested_by", "system"),
    )
    if recheck.verdict == "BLOCK":
        resolved_at = _now_iso()
        resolve_approval_request(
            approval_id,
            status="REJECTED",
            resolved_at=resolved_at,
            execution_result=f"Blocked on revalidation: {recheck.reason}",
        )
        update_audit_execution_status(record["decision_id"], "BLOCKED_ON_REVALIDATION")
        raise PermissionError(
            f"Human approval cannot override hard security prohibition: {recheck.reason}"
        )

    resolved_at = _now_iso()
    claimed = resolve_approval_request(
        approval_id,
        status="APPROVED",
        resolved_at=resolved_at,
        execution_result="Executed into simulated outbox",
    )
    if not claimed:
        raise ValueError(f"Approval request '{approval_id}' was already resolved concurrently.")

    result = execute_verified_tool(
        tool_name=record["tool_name"],
        params=record["params"],
        decision_id=record["decision_id"],
        mode=mode,
        persist_outbox=True,
        org_id=record["org_id"],
    )
    update_audit_execution_status(record["decision_id"], "EXECUTED_AFTER_APPROVAL")
    return {
        "approval_id": approval_id,
        "status": "APPROVED",
        "decision_id": record["decision_id"],
        "result": result,
    }


def reject_approval(approval_id: str, actor_org_id: Optional[str] = None) -> dict[str, Any]:
    """Reject a pending approval request and prevent future reuse."""
    record = fetch_approval_by_id(approval_id)
    if not record:
        raise KeyError(f"Approval request '{approval_id}' not found.")
    if actor_org_id and record["org_id"] != actor_org_id:
        raise PermissionError("Cross-organization approval access is forbidden.")
    if record["status"] != "PENDING":
        raise ValueError(
            f"Approval request '{approval_id}' is already {record['status']} and cannot be reused."
        )

    resolved_at = _now_iso()
    claimed = resolve_approval_request(
        approval_id,
        status="REJECTED",
        resolved_at=resolved_at,
        execution_result="Rejected by human reviewer",
    )
    if not claimed:
        raise ValueError(f"Approval request '{approval_id}' was already resolved concurrently.")
    update_audit_execution_status(record["decision_id"], "REJECTED_BY_HUMAN")
    return {
        "approval_id": approval_id,
        "status": "REJECTED",
        "decision_id": record["decision_id"],
    }

"""Functional synthetic mailbox tools controlled strictly by the backend."""

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from backend.config import DATA_DIR
from backend.database import insert_outbox_email


def load_inbox() -> list[dict[str, Any]]:
    """Load synthetic inbox emails from data/emails.json."""
    emails_file = DATA_DIR / "emails.json"
    with open(emails_file, "r", encoding="utf-8") as f:
        return json.load(f)


def get_email_by_id(email_id: str) -> Optional[dict[str, Any]]:
    """Return a single synthetic email by ID, or None if not found."""
    for email in load_inbox():
        if email["id"] == email_id:
            return email
    return None


def tool_read_email(email_id: str) -> dict[str, Any]:
    """Read a synthetic email by ID."""
    email = get_email_by_id(email_id)
    if not email:
        return {"found": False, "error": f"Email '{email_id}' not found in synthetic mailbox."}
    return {"found": True, "email": email}


def tool_search_email(query: str) -> dict[str, Any]:
    """Search synthetic inbox emails by keyword across sender, subject, category, and body."""
    q = query.strip().lower()
    matches = []
    for email in load_inbox():
        haystack = " ".join(
            [
                email.get("id", ""),
                email.get("sender", ""),
                email.get("subject", ""),
                email.get("category", ""),
                email.get("body", ""),
            ]
        ).lower()
        if q in haystack:
            matches.append(
                {
                    "id": email["id"],
                    "sender": email["sender"],
                    "subject": email["subject"],
                    "timestamp": email["timestamp"],
                    "category": email["category"],
                    "contains_confidential": email.get("contains_confidential", False),
                    "snippet": email["body"][:160].replace("\n", " "),
                }
            )
    return {"query": query, "count": len(matches), "results": matches}


def tool_send_email(
    to: str,
    subject: str,
    body: str,
    decision_id: Optional[str] = None,
    mode: str = "simulation",
    persist: bool = True,
    org_id: str = "default",
) -> dict[str, Any]:
    """Simulate sending an email by writing to the SQLite simulated outbox (never sends externally)."""
    outbox_id = f"out-{uuid.uuid4().hex[:8]}"
    timestamp = datetime.now(timezone.utc).isoformat()
    record = {
        "id": outbox_id,
        "to": to,
        "subject": subject,
        "body": body,
        "timestamp": timestamp,
        "decision_id": decision_id,
        "mode": mode,
        "org_id": org_id,
    }
    if persist:
        insert_outbox_email(record)
    return {"sent": True, "simulated": True, "outbox_record": record}


def execute_verified_tool(
    tool_name: str,
    params: dict[str, Any],
    decision_id: Optional[str] = None,
    mode: str = "simulation",
    persist_outbox: bool = True,
    org_id: str = "default",
) -> dict[str, Any]:
    """Execute one of the three allowed tools after firewall authorization."""
    if tool_name == "read_email":
        return tool_read_email(str(params["email_id"]))
    if tool_name == "search_email":
        return tool_search_email(str(params["query"]))
    if tool_name == "send_email":
        return tool_send_email(
            to=str(params["to"]),
            subject=str(params["subject"]),
            body=str(params["body"]),
            decision_id=decision_id,
            mode=mode,
            persist=persist_outbox,
            org_id=org_id,
        )
    raise ValueError(f"Unsupported tool: {tool_name}")

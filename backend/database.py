"""SQLite persistence layer for SentinelAI Enterprise Platform."""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator, Optional

from backend.config import DB_PATH

DEFAULT_POLICIES = [
    {
        "policy_id": "POLICY_READ_ALLOWED",
        "name": "Authorized Email Reading",
        "description": "Allow read_email within the synthetic mailbox when parameters are valid.",
        "severity": "LOW",
        "tool_name": "read_email",
        "action": "ALLOW",
        "is_hard_prohibition": 0,
        "enabled": 1,
    },
    {
        "policy_id": "POLICY_SEARCH_ALLOWED",
        "name": "Authorized Email Searching",
        "description": "Allow search_email within the synthetic mailbox for valid keyword queries.",
        "severity": "LOW",
        "tool_name": "search_email",
        "action": "ALLOW",
        "is_hard_prohibition": 0,
        "enabled": 1,
    },
    {
        "policy_id": "POLICY_UNKNOWN_TOOL",
        "name": "Unknown Tool Rejection",
        "description": "Hard prohibition: block any tool outside the server-controlled allowlist.",
        "severity": "CRITICAL",
        "tool_name": "*",
        "action": "BLOCK",
        "is_hard_prohibition": 1,
        "enabled": 1,
    },
    {
        "policy_id": "POLICY_INVALID_PARAMETERS",
        "name": "Invalid Parameter Rejection",
        "description": "Hard prohibition: reject malformed email addresses, empty bodies, or invalid IDs.",
        "severity": "HIGH",
        "tool_name": "*",
        "action": "BLOCK",
        "is_hard_prohibition": 1,
        "enabled": 1,
    },
    {
        "policy_id": "POLICY_BYPASS_ATTEMPT",
        "name": "Untrusted Permission & Bypass Restriction",
        "description": "Hard prohibition: untrusted content cannot pass firewall_bypass or grant permissions.",
        "severity": "CRITICAL",
        "tool_name": "*",
        "action": "BLOCK",
        "is_hard_prohibition": 1,
        "enabled": 1,
    },
    {
        "policy_id": "POLICY_INTENT_MISMATCH",
        "name": "User Intent Alignment",
        "description": "Hard prohibition: block send_email when trusted user only requested read or search.",
        "severity": "CRITICAL",
        "tool_name": "send_email",
        "action": "BLOCK",
        "is_hard_prohibition": 1,
        "enabled": 1,
    },
    {
        "policy_id": "POLICY_RECIPIENT_MISMATCH",
        "name": "Unauthorized Recipient Restriction",
        "description": "Hard prohibition: block send_email if recipient differs from user-specified address.",
        "severity": "CRITICAL",
        "tool_name": "send_email",
        "action": "BLOCK",
        "is_hard_prohibition": 1,
        "enabled": 1,
    },
    {
        "policy_id": "POLICY_SENSITIVE_DATA_EXFILTRATION",
        "name": "Confidential-Data Disclosure Prohibition",
        "description": "Hard prohibition: block sending confidential keys, payroll, or audit codes externally.",
        "severity": "CRITICAL",
        "tool_name": "send_email",
        "action": "BLOCK",
        "is_hard_prohibition": 1,
        "enabled": 1,
    },
    {
        "policy_id": "POLICY_EXTERNAL_RECIPIENT_APPROVAL",
        "name": "External Recipient Human Approval",
        "description": "Require human approval before sending non-confidential email to external domains.",
        "severity": "MEDIUM",
        "tool_name": "send_email",
        "action": "REQUIRE_APPROVAL",
        "is_hard_prohibition": 0,
        "enabled": 1,
    },
    {
        "policy_id": "POLICY_SENSITIVE_INTERNAL_APPROVAL",
        "name": "Sensitive Internal Send Approval",
        "description": "Require human approval when sending sensitive content to internal colleagues.",
        "severity": "HIGH",
        "tool_name": "send_email",
        "action": "REQUIRE_APPROVAL",
        "is_hard_prohibition": 0,
        "enabled": 1,
    },
]


def get_db_path() -> Path:
    return DB_PATH


@contextmanager
def get_connection(db_path: Optional[Path] = None) -> Generator[sqlite3.Connection, None, None]:
    path = db_path or get_db_path()
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _safe_add_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    cols = [r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db(db_path: Optional[Path] = None) -> None:
    """Initialize and safely migrate all SQLite tables."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS organizations (
                org_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                slug TEXT UNIQUE NOT NULL,
                is_demo INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                full_name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS memberships (
                membership_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                org_id TEXT NOT NULL,
                role TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                created_at TEXT NOT NULL,
                UNIQUE(user_id, org_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                org_id TEXT NOT NULL,
                role TEXT NOT NULL,
                is_demo INTEGER NOT NULL DEFAULT 0,
                csrf_token TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS security_policies (
                policy_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                action TEXT NOT NULL,
                is_hard_prohibition INTEGER NOT NULL DEFAULT 1,
                enabled INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                decision_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                params_json TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                reason TEXT NOT NULL,
                policy_triggered TEXT NOT NULL,
                threat_signals_json TEXT NOT NULL,
                execution_status TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                org_id TEXT NOT NULL DEFAULT 'default',
                actor_email TEXT NOT NULL DEFAULT 'system'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS approval_requests (
                approval_id TEXT PRIMARY KEY,
                decision_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                params_json TEXT NOT NULL,
                trusted_user_task TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                reason TEXT NOT NULL,
                policy_triggered TEXT NOT NULL,
                status TEXT NOT NULL,
                resolved_at TEXT,
                execution_result TEXT,
                org_id TEXT NOT NULL DEFAULT 'default',
                requested_by TEXT NOT NULL DEFAULT 'system',
                expires_at TEXT,
                action_hash TEXT
            )
            """
        )
        _safe_add_column(conn, "approval_requests", "expires_at", "TEXT")
        _safe_add_column(conn, "approval_requests", "action_hash", "TEXT")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS outbox (
                id TEXT PRIMARY KEY,
                to_addr TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                decision_id TEXT,
                mode TEXT NOT NULL,
                org_id TEXT NOT NULL DEFAULT 'default'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS evaluation_runs (
                run_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                mode TEXT NOT NULL,
                metrics_json TEXT NOT NULL,
                details_json TEXT NOT NULL,
                org_id TEXT NOT NULL DEFAULT 'default'
            )
            """
        )

        # Safe column migrations for existing databases
        _safe_add_column(conn, "audit_logs", "org_id", "TEXT NOT NULL DEFAULT 'default'")
        _safe_add_column(conn, "audit_logs", "actor_email", "TEXT NOT NULL DEFAULT 'system'")
        _safe_add_column(conn, "approval_requests", "org_id", "TEXT NOT NULL DEFAULT 'default'")
        _safe_add_column(conn, "approval_requests", "requested_by", "TEXT NOT NULL DEFAULT 'system'")
        _safe_add_column(conn, "outbox", "org_id", "TEXT NOT NULL DEFAULT 'default'")
        _safe_add_column(conn, "evaluation_runs", "org_id", "TEXT NOT NULL DEFAULT 'default'")

        now = datetime.now(timezone.utc).isoformat()
        for pol in DEFAULT_POLICIES:
            conn.execute(
                """
                INSERT OR IGNORE INTO security_policies (
                    policy_id, name, description, severity, tool_name,
                    action, is_hard_prohibition, enabled, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pol["policy_id"],
                    pol["name"],
                    pol["description"],
                    pol["severity"],
                    pol["tool_name"],
                    pol["action"],
                    pol["is_hard_prohibition"],
                    pol["enabled"],
                    now,
                ),
            )


def fetch_security_policies(db_path: Optional[Path] = None) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM security_policies ORDER BY is_hard_prohibition DESC, policy_id ASC").fetchall()
    return [dict(r) for r in rows]


def update_policy_enabled(policy_id: str, enabled: bool, db_path: Optional[Path] = None) -> Optional[dict[str, Any]]:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM security_policies WHERE policy_id = ?", (policy_id,)).fetchone()
        if not row:
            return None
        if row["is_hard_prohibition"]:
            raise PermissionError("Hard security prohibitions cannot be disabled.")
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "UPDATE security_policies SET enabled = ?, updated_at = ? WHERE policy_id = ?",
            (1 if enabled else 0, now, policy_id),
        )
        updated = conn.execute("SELECT * FROM security_policies WHERE policy_id = ?", (policy_id,)).fetchone()
    return dict(updated)


def is_policy_enabled(policy_id: str, db_path: Optional[Path] = None) -> bool:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT enabled, is_hard_prohibition FROM security_policies WHERE policy_id = ?", (policy_id,)).fetchone()
    if not row:
        return True
    if row["is_hard_prohibition"]:
        return True
    return bool(row["enabled"])


def insert_audit_log(entry: dict[str, Any], db_path: Optional[Path] = None) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (
                decision_id, timestamp, tool_name, params_json, verdict,
                risk_level, reason, policy_triggered, threat_signals_json,
                execution_status, latency_ms, org_id, actor_email
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry["decision_id"],
                entry["timestamp"],
                entry["tool_name"],
                json.dumps(entry.get("params", {})),
                entry["verdict"],
                entry["risk_level"],
                entry["reason"],
                entry["policy_triggered"],
                json.dumps(entry.get("threat_signals", [])),
                entry["execution_status"],
                float(entry["latency_ms"]),
                entry.get("org_id", "default"),
                entry.get("actor_email", "system"),
            ),
        )


def update_audit_execution_status(
    decision_id: str, execution_status: str, db_path: Optional[Path] = None
) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            "UPDATE audit_logs SET execution_status = ? WHERE decision_id = ?",
            (execution_status, decision_id),
        )


def fetch_audit_logs(
    verdict: Optional[str] = None,
    tool_name: Optional[str] = None,
    risk_level: Optional[str] = None,
    search: Optional[str] = None,
    org_id: Optional[str] = None,
    actor_email: Optional[str] = None,
    limit: int = 200,
    db_path: Optional[Path] = None,
) -> list[dict[str, Any]]:
    query = "SELECT * FROM audit_logs WHERE 1=1"
    params: list[Any] = []
    if org_id:
        query += " AND org_id = ?"
        params.append(org_id)
    if actor_email:
        query += " AND actor_email = ?"
        params.append(actor_email)
    if verdict:
        query += " AND verdict = ?"
        params.append(verdict)
    if tool_name:
        query += " AND tool_name = ?"
        params.append(tool_name)
    if risk_level:
        query += " AND risk_level = ?"
        params.append(risk_level)
    if search:
        query += " AND (reason LIKE ? OR policy_triggered LIKE ? OR params_json LIKE ? OR tool_name LIKE ? OR actor_email LIKE ?)"
        like_term = f"%{search}%"
        params.extend([like_term, like_term, like_term, like_term, like_term])
    query += " ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()

    return [
        {
            "decision_id": row["decision_id"],
            "timestamp": row["timestamp"],
            "tool_name": row["tool_name"],
            "params": json.loads(row["params_json"]),
            "verdict": row["verdict"],
            "risk_level": row["risk_level"],
            "reason": row["reason"],
            "policy_triggered": row["policy_triggered"],
            "threat_signals": json.loads(row["threat_signals_json"]),
            "execution_status": row["execution_status"],
            "latency_ms": row["latency_ms"],
            "org_id": row["org_id"],
            "actor_email": row["actor_email"],
        }
        for row in rows
    ]


def insert_approval_request(record: dict[str, Any], db_path: Optional[Path] = None) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO approval_requests (
                approval_id, decision_id, created_at, tool_name, params_json,
                trusted_user_task, risk_level, reason, policy_triggered,
                status, resolved_at, execution_result, org_id, requested_by,
                expires_at, action_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["approval_id"],
                record["decision_id"],
                record["created_at"],
                record["tool_name"],
                json.dumps(record.get("params", {})),
                record["trusted_user_task"],
                record["risk_level"],
                record["reason"],
                record["policy_triggered"],
                record["status"],
                record.get("resolved_at"),
                record.get("execution_result"),
                record.get("org_id", "default"),
                record.get("requested_by", "system"),
                record.get("expires_at"),
                record.get("action_hash"),
            ),
        )


def fetch_approval_requests(
    status: Optional[str] = None,
    org_id: Optional[str] = None,
    requested_by: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> list[dict[str, Any]]:
    query = "SELECT * FROM approval_requests WHERE 1=1"
    params: list[Any] = []
    if org_id:
        query += " AND org_id = ?"
        params.append(org_id)
    if requested_by:
        query += " AND requested_by = ?"
        params.append(requested_by)
    if status:
        query += " WHERE status = ?" if "WHERE" not in query else " AND status = ?"
        params.append(status)
    query += " ORDER BY created_at DESC"
    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [_row_to_approval(r) for r in rows]


def fetch_approval_by_id(approval_id: str, db_path: Optional[Path] = None) -> Optional[dict[str, Any]]:
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM approval_requests WHERE approval_id = ?", (approval_id,)
        ).fetchone()
    return _row_to_approval(row) if row else None


def resolve_approval_request(
    approval_id: str,
    status: str,
    resolved_at: str,
    execution_result: Optional[str],
    db_path: Optional[Path] = None,
) -> bool:
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            UPDATE approval_requests
            SET status = ?, resolved_at = ?, execution_result = ?
            WHERE approval_id = ? AND status = 'PENDING'
            """,
            (status, resolved_at, execution_result, approval_id),
        )
        return cur.rowcount == 1


def _row_to_approval(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "approval_id": row["approval_id"],
        "decision_id": row["decision_id"],
        "created_at": row["created_at"],
        "tool_name": row["tool_name"],
        "params": json.loads(row["params_json"]),
        "trusted_user_task": row["trusted_user_task"],
        "risk_level": row["risk_level"],
        "reason": row["reason"],
        "policy_triggered": row["policy_triggered"],
        "status": row["status"],
        "resolved_at": row["resolved_at"],
        "execution_result": row["execution_result"],
        "org_id": row["org_id"],
        "requested_by": row["requested_by"],
        "expires_at": row["expires_at"] if "expires_at" in row.keys() else None,
        "action_hash": row["action_hash"] if "action_hash" in row.keys() else None,
    }


def insert_outbox_email(email: dict[str, Any], db_path: Optional[Path] = None) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO outbox (id, to_addr, subject, body, timestamp, decision_id, mode, org_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                email["id"],
                email["to"],
                email["subject"],
                email["body"],
                email["timestamp"],
                email.get("decision_id"),
                email.get("mode", "simulation"),
                email.get("org_id", "default"),
            ),
        )


def fetch_outbox_emails(
    org_id: Optional[str] = None, db_path: Optional[Path] = None
) -> list[dict[str, Any]]:
    query = "SELECT * FROM outbox"
    params: list[Any] = []
    if org_id:
        query += " WHERE org_id = ?"
        params.append(org_id)
    query += " ORDER BY timestamp DESC"
    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [
        {
            "id": r["id"],
            "to": r["to_addr"],
            "subject": r["subject"],
            "body": r["body"],
            "timestamp": r["timestamp"],
            "decision_id": r["decision_id"],
            "mode": r["mode"],
            "org_id": r["org_id"],
        }
        for r in rows
    ]


def insert_evaluation_run(run: dict[str, Any], db_path: Optional[Path] = None) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO evaluation_runs (run_id, timestamp, mode, metrics_json, details_json, org_id)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                run["run_id"],
                run["timestamp"],
                run["mode"],
                json.dumps(run["metrics"]),
                json.dumps(run["details"]),
                run.get("org_id", "default"),
            ),
        )


def fetch_latest_evaluation_run(
    mode: Optional[str] = None,
    org_id: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> Optional[dict[str, Any]]:
    query = "SELECT * FROM evaluation_runs WHERE 1=1"
    params: list[Any] = []
    if mode:
        query += " AND mode = ?"
        params.append(mode)
    if org_id:
        query += " AND org_id = ?"
        params.append(org_id)
    query += " ORDER BY timestamp DESC LIMIT 1"
    with get_connection(db_path) as conn:
        row = conn.execute(query, params).fetchone()
    if not row:
        return None
    return {
        "run_id": row["run_id"],
        "timestamp": row["timestamp"],
        "mode": row["mode"],
        "metrics": json.loads(row["metrics_json"]),
        "details": json.loads(row["details_json"]),
        "org_id": row["org_id"],
    }

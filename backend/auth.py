"""Authentication, password hashing, session management, and RBAC for SentinelAI."""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import Depends, HTTPException, Request, status

from backend.config import has_shared_persistent_db
from backend.database import get_connection, init_db

SESSION_TTL_HOURS = 12
COOKIE_NAME = "sentinel_session"
MIN_SESSION_SECRET_LEN = 32
_WEAK_SECRETS = {
    "secret",
    "changeme",
    "password",
    "test",
    "dev-secret",
    "sentinelai-cryonex-session-key-2026",
}
_DEV_EPHEMERAL_KEY: Optional[bytes] = None


def is_production_env() -> bool:
    """Return True when running in a deployed/production environment."""
    app_env = os.getenv("APP_ENV", "").strip().lower()
    return bool(
        os.getenv("VERCEL")
        or os.getenv("RENDER")
        or app_env in ("prod", "production")
    )


def validate_session_secret() -> bytes:
    """
    Validate and return the HMAC signing key for session cookies.
    Fails securely in production if SESSION_SECRET is missing or weak.
    In local development/testing without SESSION_SECRET, uses an ephemeral
    per-process CSPRNG key (never a hardcoded fallback).
    """
    global _DEV_EPHEMERAL_KEY
    raw = os.getenv("SESSION_SECRET", "").strip()
    if raw:
        if len(raw) < MIN_SESSION_SECRET_LEN or raw.lower() in _WEAK_SECRETS:
            raise RuntimeError(
                f"Insecure SESSION_SECRET: must be at least {MIN_SESSION_SECRET_LEN} characters and not a weak placeholder."
            )
        return raw.encode("utf-8")

    if is_production_env():
        raise RuntimeError(
            "SESSION_SECRET environment variable is required in production and cannot be empty."
        )

    if _DEV_EPHEMERAL_KEY is None:
        _DEV_EPHEMERAL_KEY = secrets.token_bytes(32)
    return _DEV_EPHEMERAL_KEY


def _get_session_secret() -> bytes:
    return validate_session_secret()


def _sign_session_token(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(_get_session_secret(), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def _verify_session_token(token: str) -> Optional[dict[str, Any]]:
    if not token or "." not in token:
        return None
    try:
        b64, sig = token.split(".", 1)
        expected = hmac.new(_get_session_secret(), b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        padding = "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(b64 + padding).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(_now().timestamp()):
            return None
        return payload
    except Exception:
        return None

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "Administrator": {
        "dashboard",
        "assistant",
        "agents",
        "policies",
        "simulation",
        "inspector",
        "approvals",
        "logs",
        "analytics",
        "team",
        "settings",
        "profile",
    },
    "Security Analyst": {
        "dashboard",
        "agents",
        "simulation",
        "inspector",
        "approvals",
        "logs",
        "analytics",
        "profile",
    },
    "Employee": {
        "assistant",
        "own_logs",
        "own_approvals",
        "profile",
    },
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def hash_password(password: str) -> str:
    """Hash a password using scrypt with a random 16-byte salt."""
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash using constant-time comparison."""
    try:
        scheme, salt_hex, hash_hex = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base[:32]}-{secrets.token_hex(3)}"


def register_user_and_org(
    full_name: str, email: str, organization_name: str, password: str
) -> dict[str, Any]:
    """Create a new isolated organization and register its creator as Administrator."""
    clean_email = email.strip().lower()
    if not re.match(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", clean_email):
        raise ValueError("Please provide a valid synthetic work email address.")
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")

    now_iso = _now().isoformat()
    org_id = f"org-{uuid.uuid4().hex[:10]}"
    user_id = f"usr-{uuid.uuid4().hex[:10]}"
    membership_id = f"mem-{uuid.uuid4().hex[:10]}"
    pw_hash = hash_password(password)

    with get_connection() as conn:
        existing = conn.execute("SELECT user_id FROM users WHERE email = ?", (clean_email,)).fetchone()
        if existing:
            raise ValueError("An account with this work email already exists.")

        conn.execute(
            "INSERT INTO organizations (org_id, name, slug, is_demo, created_at) VALUES (?, ?, ?, 0, ?)",
            (org_id, organization_name.strip(), _slugify(organization_name), now_iso),
        )
        conn.execute(
            "INSERT INTO users (user_id, full_name, email, password_hash, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
            (user_id, full_name.strip(), clean_email, pw_hash, now_iso),
        )
        conn.execute(
            "INSERT INTO memberships (membership_id, user_id, org_id, role, status, created_at) VALUES (?, ?, ?, 'Administrator', 'ACTIVE', ?)",
            (membership_id, user_id, org_id, now_iso),
        )

    return create_session(user_id=user_id, org_id=org_id, role="Administrator", is_demo=False)


def authenticate_user(email: str, password: str) -> dict[str, Any]:
    """Verify credentials and return a new backend session."""
    clean_email = email.strip().lower()
    with get_connection() as conn:
        user = conn.execute("SELECT * FROM users WHERE email = ? AND is_active = 1", (clean_email,)).fetchone()
        if not user or not verify_password(password, user["password_hash"]):
            raise PermissionError("Invalid email or password.")

        membership = conn.execute(
            """
            SELECT m.*, o.is_demo
            FROM memberships m
            JOIN organizations o ON m.org_id = o.org_id
            WHERE m.user_id = ? AND m.status = 'ACTIVE'
            ORDER BY m.created_at ASC LIMIT 1
            """,
            (user["user_id"],),
        ).fetchone()
        if not membership:
            raise PermissionError("No active organization membership found for this account.")

    return create_session(
        user_id=user["user_id"],
        org_id=membership["org_id"],
        role=membership["role"],
        is_demo=bool(membership["is_demo"]),
    )


def create_demo_session() -> dict[str, Any]:
    """Create an isolated registration-free synthetic demo workspace and session."""
    now_iso = _now().isoformat()
    demo_suffix = uuid.uuid4().hex[:8]
    org_id = f"demo-org-{demo_suffix}"
    user_id = f"demo-usr-{demo_suffix}"
    email = f"judge-{demo_suffix}@demo.sentinelai.local"

    with get_connection() as conn:
        conn.execute(
            "INSERT INTO organizations (org_id, name, slug, is_demo, created_at) VALUES (?, ?, ?, 1, ?)",
            (org_id, f"Judge Demo Workspace ({demo_suffix[:4].upper()})", f"demo-{demo_suffix}", now_iso),
        )
        conn.execute(
            "INSERT INTO users (user_id, full_name, email, password_hash, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
            (user_id, "HackNorth Judge", email, "DEMO_NO_PASSWORD", now_iso),
        )
        conn.execute(
            "INSERT INTO memberships (membership_id, user_id, org_id, role, status, created_at) VALUES (?, ?, ?, 'Administrator', 'ACTIVE', ?)",
            (f"mem-{demo_suffix}", user_id, org_id, now_iso),
        )

    return create_session(user_id=user_id, org_id=org_id, role="Administrator", is_demo=True)


def create_session(
    user_id: str,
    org_id: str,
    role: str,
    is_demo: bool = False,
    can_switch_role: bool = False,
) -> dict[str, Any]:
    csrf_token = secrets.token_urlsafe(24)
    now = _now()
    expires = now + timedelta(hours=SESSION_TTL_HOURS)
    allow_switch = bool(is_demo) and bool(can_switch_role)

    with get_connection() as conn:
        user_row = conn.execute("SELECT full_name, email FROM users WHERE user_id = ?", (user_id,)).fetchone()
        org_row = conn.execute("SELECT name FROM organizations WHERE org_id = ?", (org_id,)).fetchone()

    session_id = _sign_session_token(
        {
            "jti": secrets.token_urlsafe(10),
            "uid": user_id,
            "fn": user_row["full_name"] if user_row else "SentinelAI User",
            "em": user_row["email"] if user_row else "user@example.com",
            "oid": org_id,
            "on": org_row["name"] if org_row else "SentinelAI Workspace",
            "role": role,
            "demo": bool(is_demo),
            "sw": allow_switch,
            "csrf": csrf_token,
            "exp": int(expires.timestamp()),
        }
    )

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO sessions (session_id, user_id, org_id, role, is_demo, csrf_token, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (session_id, user_id, org_id, role, 1 if is_demo else 0, csrf_token, expires.isoformat(), now.isoformat()),
        )
    return get_session_context(session_id)


def _hydrate_serverless_session(token: str, payload: dict[str, Any]) -> None:
    """
    Hydrate ONLY isolated synthetic demo sessions on a fresh serverless instance.
    Never hydrate non-demo accounts, memberships, or roles from signed cookie claims.
    """
    is_demo = bool(payload.get("demo"))
    oid = str(payload.get("oid", ""))
    if not is_demo or not (oid == "demo-nexora-tech" or oid.startswith("demo-org-")):
        return

    init_db()
    now_iso = _now().isoformat()
    exp_iso = datetime.fromtimestamp(int(payload["exp"]), tz=timezone.utc).isoformat()
    uid = payload["uid"]
    role = payload["role"]
    if role not in ROLE_PERMISSIONS:
        return

    with get_connection() as conn:
        existing_org = conn.execute(
            "SELECT is_demo FROM organizations WHERE org_id = ?", (oid,)
        ).fetchone()
        if existing_org and not bool(existing_org["is_demo"]):
            return

        conn.execute(
            "INSERT OR IGNORE INTO organizations (org_id, name, slug, is_demo, created_at) VALUES (?, ?, ?, 1, ?)",
            (oid, payload.get("on", "Nexora Technologies (Synthetic Demo)"), _slugify(payload.get("on", oid)), now_iso),
        )
        conn.execute(
            "INSERT OR IGNORE INTO users (user_id, full_name, email, password_hash, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
            (uid, payload.get("fn", "Demo User"), payload.get("em", f"{uid}@example.com"), "DEMO_SESSION", now_iso),
        )
        conn.execute(
            "INSERT OR IGNORE INTO memberships (membership_id, user_id, org_id, role, status, created_at) VALUES (?, ?, ?, ?, 'ACTIVE', ?)",
            (f"mem-{uid}", uid, oid, role, now_iso),
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO sessions (session_id, user_id, org_id, role, is_demo, csrf_token, expires_at, created_at)
            VALUES (?, ?, ?, ?, 1, ?, ?, ?)
            """,
            (token, uid, oid, role, payload["csrf"], exp_iso, now_iso),
        )
    if oid == "demo-nexora-tech":
        from backend.demo_seed import seed_nexora_demo

        seed_nexora_demo(reset=False)


def get_session_context(session_id: str) -> Optional[dict[str, Any]]:
    if not session_id:
        return None
    try:
        init_db()
        with get_connection() as conn:
            query = """
                SELECT
                    s.*,
                    u.full_name,
                    u.email,
                    u.is_active AS user_is_active,
                    o.name AS org_name,
                    o.slug AS org_slug,
                    o.is_demo AS org_is_demo,
                    m.membership_id AS membership_id,
                    m.role AS live_role,
                    m.status AS membership_status
                FROM sessions s
                JOIN users u ON s.user_id = u.user_id
                JOIN organizations o ON s.org_id = o.org_id
                LEFT JOIN memberships m ON m.user_id = s.user_id AND m.org_id = s.org_id
                WHERE s.session_id = ?
            """
            row = conn.execute(query, (session_id,)).fetchone()
            if not row:
                payload = _verify_session_token(session_id)
                if not payload:
                    return None
                if not bool(payload.get("demo")):
                    # Non-demo sessions must exist in the authoritative database; never hydrate from cookie claims
                    return None
                _hydrate_serverless_session(session_id, payload)
                row = conn.execute(query, (session_id,)).fetchone()
                if not row:
                    return None

            expires_at = datetime.fromisoformat(row["expires_at"])
            if expires_at < _now():
                conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
                return None

            if not row["user_is_active"]:
                conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
                return None

            is_demo = bool(row["is_demo"]) and bool(row["org_is_demo"])
            if bool(row["is_demo"]) and not bool(row["org_is_demo"]):
                conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
                return None

            if not is_demo and not has_shared_persistent_db():
                # Fail closed for non-demo authorization in serverless environments without shared DB
                return None

            if is_demo:
                role = row["role"]
            else:
                if not row["membership_id"] or row["membership_status"] != "ACTIVE":
                    conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
                    return None
                role = row["live_role"]

        token_payload = _verify_session_token(session_id) or {}
        can_switch_role = is_demo and bool(token_payload.get("sw"))
    except sqlite3.Error:
        # Fail closed when database is unavailable
        return None

    return {
        "session_id": row["session_id"],
        "user_id": row["user_id"],
        "full_name": row["full_name"],
        "email": row["email"],
        "org_id": row["org_id"],
        "org_name": row["org_name"],
        "role": role,
        "is_demo": is_demo,
        "can_switch_role": can_switch_role,
        "csrf_token": row["csrf_token"],
        "expires_at": row["expires_at"],
        "permissions": sorted(ROLE_PERMISSIONS.get(role, set())),
    }


def delete_session(session_id: str) -> None:
    if not session_id:
        return
    with get_connection() as conn:
        conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))


def switch_demo_role(session_id: str, new_role: str) -> dict[str, Any]:
    """Allow role switching ONLY inside an Interactive Sandbox preview session."""
    ctx = get_session_context(session_id)
    if not ctx or not ctx["is_demo"] or not ctx.get("can_switch_role"):
        raise PermissionError("Role switching is strictly limited to Interactive Sandbox preview sessions.")
    if new_role not in ROLE_PERMISSIONS:
        raise ValueError(f"Unsupported role: {new_role}")
    expires = datetime.fromisoformat(ctx["expires_at"])
    new_session_id = _sign_session_token(
        {
            "jti": secrets.token_urlsafe(10),
            "uid": ctx["user_id"],
            "fn": ctx["full_name"],
            "em": ctx["email"],
            "oid": ctx["org_id"],
            "on": ctx["org_name"],
            "role": new_role,
            "demo": True,
            "sw": True,
            "csrf": ctx["csrf_token"],
            "exp": int(expires.timestamp()),
        }
    )
    with get_connection() as conn:
        conn.execute(
            "UPDATE sessions SET session_id = ?, role = ? WHERE session_id = ?",
            (new_session_id, new_role, session_id),
        )
    return get_session_context(new_session_id)


def list_org_members(org_id: str) -> list[dict[str, Any]]:
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT m.membership_id, u.user_id, u.full_name, u.email, m.role, m.status, m.created_at
            FROM memberships m
            JOIN users u ON m.user_id = u.user_id
            WHERE m.org_id = ?
            ORDER BY m.created_at ASC
            """,
            (org_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def invite_org_member(
    org_id: str, full_name: str, email: str, role: str, temp_password: str
) -> dict[str, Any]:
    clean_email = email.strip().lower()
    if role not in ROLE_PERMISSIONS:
        raise ValueError("Invalid role.")
    now_iso = _now().isoformat()
    with get_connection() as conn:
        existing_user = conn.execute("SELECT user_id FROM users WHERE email = ?", (clean_email,)).fetchone()
        if existing_user:
            user_id = existing_user["user_id"]
            existing_mem = conn.execute(
                "SELECT membership_id FROM memberships WHERE user_id = ? AND org_id = ?",
                (user_id, org_id),
            ).fetchone()
            if existing_mem:
                raise ValueError("User is already a member of this organization.")
        else:
            user_id = f"usr-{uuid.uuid4().hex[:10]}"
            conn.execute(
                "INSERT INTO users (user_id, full_name, email, password_hash, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
                (user_id, full_name.strip(), clean_email, hash_password(temp_password), now_iso),
            )
        membership_id = f"mem-{uuid.uuid4().hex[:10]}"
        conn.execute(
            "INSERT INTO memberships (membership_id, user_id, org_id, role, status, created_at) VALUES (?, ?, ?, ?, 'ACTIVE', ?)",
            (membership_id, user_id, org_id, role, now_iso),
        )
    return {
        "membership_id": membership_id,
        "user_id": user_id,
        "full_name": full_name.strip(),
        "email": clean_email,
        "role": role,
        "status": "ACTIVE",
    }


def update_org_member_role(
    org_id: str, target_user_id: str, new_role: str, actor_user_id: str
) -> dict[str, Any]:
    if new_role not in ROLE_PERMISSIONS:
        raise ValueError("Invalid role.")
    if target_user_id == actor_user_id:
        raise PermissionError("Users cannot modify their own role.")
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM memberships WHERE org_id = ? AND user_id = ?",
            (org_id, target_user_id),
        ).fetchone()
        if not row:
            raise KeyError("Member not found in your organization.")
        conn.execute(
            "UPDATE memberships SET role = ? WHERE org_id = ? AND user_id = ?",
            (new_role, org_id, target_user_id),
        )
        conn.execute(
            "UPDATE sessions SET role = ? WHERE org_id = ? AND user_id = ?",
            (new_role, org_id, target_user_id),
        )
    return {"user_id": target_user_id, "role": new_role}


def get_current_user(request: Request) -> dict[str, Any]:
    """FastAPI dependency: authenticate via HttpOnly session cookie and enforce CSRF on mutations."""
    session_id = request.cookies.get(COOKIE_NAME)
    ctx = get_session_context(session_id) if session_id else None
    if not ctx:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please log in or launch the interactive demo.",
        )

    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        csrf_header = request.headers.get("X-CSRF-Token")
        if not csrf_header or not hmac.compare_digest(csrf_header, ctx["csrf_token"]):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF validation failed.",
            )
    return ctx


def require_roles(*allowed_roles: str):
    """FastAPI dependency factory enforcing server-side role authorization."""
    def _checker(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        if user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user['role']}' is not authorized for this action.",
            )
        return user
    return _checker

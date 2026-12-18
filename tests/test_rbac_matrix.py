"""Comprehensive RBAC permission matrix tests across Administrator, Security Analyst, and Employee."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.main import app


def _login_demo(email: str) -> tuple[TestClient, dict]:
    client = TestClient(app)
    res = client.post("/api/auth/login", json={"email": email, "password": "NexoraDemo#2026"})
    assert res.status_code == 200
    return client, res.json()["user"]


@pytest.mark.parametrize(
    "email,expected_role,expected_matrix",
    [
        (
            "alex.morgan@example.com",
            "Administrator",
            {
                ("GET", "/api/team"): 200,
                ("GET", "/api/settings"): 200,
                ("GET", "/api/policies"): 200,
                ("GET", "/api/dashboard/stats"): 200,
                ("GET", "/api/agents"): 200,
                ("GET", "/api/attacks"): 200,
                ("GET", "/api/evaluation/results"): 200,
                ("GET", "/api/audit-logs"): 200,
                ("GET", "/api/approvals"): 200,
                ("GET", "/api/inbox"): 200,
                ("GET", "/api/outbox"): 200,
                ("POST", "/api/agent/request"): 200,
                ("POST", "/api/demo/reset"): 200,
            },
        ),
        (
            "sarah.chen@example.com",
            "Security Analyst",
            {
                ("GET", "/api/team"): 403,
                ("GET", "/api/settings"): 403,
                ("GET", "/api/policies"): 403,
                ("GET", "/api/dashboard/stats"): 200,
                ("GET", "/api/agents"): 200,
                ("GET", "/api/attacks"): 200,
                ("GET", "/api/evaluation/results"): 200,
                ("GET", "/api/audit-logs"): 200,
                ("GET", "/api/approvals"): 200,
                ("GET", "/api/inbox"): 403,
                ("GET", "/api/outbox"): 403,
                ("POST", "/api/agent/request"): 403,
                ("POST", "/api/demo/reset"): 403,
            },
        ),
        (
            "james.wilson@example.com",
            "Employee",
            {
                ("GET", "/api/team"): 403,
                ("GET", "/api/settings"): 403,
                ("GET", "/api/policies"): 403,
                ("GET", "/api/dashboard/stats"): 403,
                ("GET", "/api/agents"): 403,
                ("GET", "/api/attacks"): 403,
                ("GET", "/api/evaluation/results"): 403,
                ("GET", "/api/audit-logs"): 200,
                ("GET", "/api/approvals"): 200,
                ("GET", "/api/inbox"): 200,
                ("GET", "/api/outbox"): 200,
                ("POST", "/api/agent/request"): 200,
                ("POST", "/api/demo/reset"): 403,
            },
        ),
    ],
)
def test_strict_role_api_permission_matrix(monkeypatch, email, expected_role, expected_matrix):
    monkeypatch.setenv("SESSION_SECRET", "a-very-strong-random-production-secret-key-2026-xyz")
    with TestClient(app) as client:
        res = client.post("/api/auth/login", json={"email": email, "password": "NexoraDemo#2026"})
        assert res.status_code == 200
        user = res.json()["user"]
        assert user["role"] == expected_role
        headers = {"X-CSRF-Token": user["csrf_token"]}

        for (method, path), expected_status in expected_matrix.items():
            if method == "GET":
                resp = client.get(path)
            elif path == "/api/agent/request":
                resp = client.post(path, headers=headers, json={"user_request": "Hello"})
            else:
                resp = client.post(path, headers=headers, json={})
            assert resp.status_code == expected_status, (
                f"Role {expected_role} on {method} {path}: expected {expected_status}, got {resp.status_code}"
            )


def test_unauthenticated_requests_return_401():
    client = TestClient(app)
    for path in (
        "/api/auth/me",
        "/api/team",
        "/api/settings",
        "/api/policies",
        "/api/dashboard/stats",
        "/api/agents",
        "/api/attacks",
        "/api/evaluation/results",
        "/api/audit-logs",
        "/api/approvals",
        "/api/inbox",
        "/api/outbox",
    ):
        assert client.get(path).status_code == 401


def test_frontend_route_guards_and_access_denied_view():
    html = Path("frontend/workspace.html").read_text(encoding="utf-8")
    js = Path("frontend/workspace.js").read_text(encoding="utf-8")
    assert 'id="view-access-denied"' in html
    assert 'data-goto="settings" data-perm="settings"' in html
    assert 'data-page="inspector" data-perm="inspector"' in html
    assert "function hasPagePermission(page)" in js
    assert "view-access-denied" in js

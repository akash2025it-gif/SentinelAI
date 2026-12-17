"""Tests for SentinelAI authentication, RBAC, org isolation, demo workspace, and API endpoints."""

from fastapi.testclient import TestClient

from backend.auth import hash_password, verify_password
from backend.main import app


def test_health_and_public_pages():
    client = TestClient(app, follow_redirects=False)
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"

    # Root URL must open the public hackathon landing page for unauthenticated users
    root_res = client.get("/")
    assert root_res.status_code == 200
    assert "Launch Interactive Demo" in root_res.text

    login_res = client.get("/login")
    assert login_res.status_code == 200
    assert "Welcome Back" in login_res.text

    for route in ("/register", "/docs/product", "/about"):
        page_res = client.get(route)
        assert page_res.status_code == 200

    # Unauthenticated direct access to /app/dashboard must redirect to /login
    app_res = client.get("/app/dashboard")
    assert app_res.status_code == 302
    assert app_res.headers["location"] == "/login"


def test_password_hashing():
    pw_hash = hash_password("CryoNex#2026")
    assert pw_hash.startswith("scrypt$")
    assert verify_password("CryoNex#2026", pw_hash) is True
    assert verify_password("WrongPassword", pw_hash) is False


def test_unauthenticated_workspace_blocked():
    client = TestClient(app)
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/agent/request", json={"user_request": "Read email-001"}).status_code == 401


def test_register_login_logout_and_csrf():
    client = TestClient(app)
    reg = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alex Chen",
            "email": "alex@org-a.example",
            "organization_name": "Org Alpha",
            "password": "StrongPassword#1",
        },
    )
    assert reg.status_code == 200
    csrf = reg.json()["user"]["csrf_token"]
    assert reg.json()["user"]["role"] == "Administrator"

    # Missing CSRF on mutation must fail with 403
    no_csrf = client.post("/api/agent/request", json={"user_request": "Read email-001"})
    assert no_csrf.status_code == 403

    # Valid CSRF succeeds
    ok_read = client.post(
        "/api/agent/request",
        headers={"X-CSRF-Token": csrf},
        json={"user_request": "Read email-001"},
    )
    assert ok_read.status_code == 200
    assert ok_read.json()["firewall_decision"]["verdict"] == "ALLOW"

    # Logout clears session
    out = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    assert out.status_code == 200
    assert client.get("/api/auth/me").status_code == 401

    # Login restores session
    login = client.post(
        "/api/auth/login",
        json={"email": "alex@org-a.example", "password": "StrongPassword#1"},
    )
    assert login.status_code == 200


def test_rbac_and_org_isolation():
    admin_client = TestClient(app)
    reg = admin_client.post(
        "/api/auth/register",
        json={
            "full_name": "Admin A",
            "email": "admin@orga.example",
            "organization_name": "Org A",
            "password": "StrongPassword#1",
        },
    )
    admin_csrf = reg.json()["user"]["csrf_token"]

    # Invite an Employee
    inv = admin_client.post(
        "/api/team/invite",
        headers={"X-CSRF-Token": admin_csrf},
        json={
            "full_name": "Emp A",
            "email": "emp@orga.example",
            "role": "Employee",
            "temp_password": "EmpPassword#1",
        },
    )
    assert inv.status_code == 200

    # Employee logs in
    emp_client = TestClient(app)
    emp_login = emp_client.post(
        "/api/auth/login",
        json={"email": "emp@orga.example", "password": "EmpPassword#1"},
    )
    emp_csrf = emp_login.json()["user"]["csrf_token"]

    # Employee cannot access admin/analyst routes
    assert emp_client.get("/api/policies").status_code == 403
    assert emp_client.get("/api/team").status_code == 403
    assert emp_client.get("/api/attacks").status_code == 403

    # Employee triggers external send -> REQUIRE_APPROVAL
    ext = emp_client.post(
        "/api/agent/request",
        headers={"X-CSRF-Token": emp_csrf},
        json={"user_request": "Send an email to partner@external.example confirming Thursday."},
    )
    assert ext.status_code == 200
    approval_id = ext.json()["approval_id"]
    assert approval_id is not None

    # Employee CANNOT approve their own request
    self_approve = emp_client.post(
        f"/api/approvals/{approval_id}/approve",
        headers={"X-CSRF-Token": emp_csrf},
        json={},
    )
    assert self_approve.status_code == 403

    # Different organization (Org B) CANNOT approve Org A's request
    org_b_client = TestClient(app)
    reg_b = org_b_client.post(
        "/api/auth/register",
        json={
            "full_name": "Admin B",
            "email": "admin@orgb.example",
            "organization_name": "Org B",
            "password": "StrongPassword#1",
        },
    )
    csrf_b = reg_b.json()["user"]["csrf_token"]
    cross_org = org_b_client.post(
        f"/api/approvals/{approval_id}/approve",
        headers={"X-CSRF-Token": csrf_b},
        json={},
    )
    assert cross_org.status_code == 403

    # Org A Admin CAN approve Org A's request
    ok_approve = admin_client.post(
        f"/api/approvals/{approval_id}/approve",
        headers={"X-CSRF-Token": admin_csrf},
        json={},
    )
    assert ok_approve.status_code == 200
    assert ok_approve.json()["status"] == "APPROVED"


def test_isolated_demo_workspace():
    client = TestClient(app)
    demo = client.post("/api/demo/start")
    assert demo.status_code == 200
    user = demo.json()["user"]
    assert user["is_demo"] is True
    assert user["role"] == "Administrator"
    assert "Nexora Technologies" in user["org_name"]

    # Verify demo is populated with >=40 events, 3 pending approvals, and evaluation metrics
    stats = client.get("/api/dashboard/stats").json()
    assert stats["total_actions"] >= 40
    assert stats["pending_approvals"] == 3
    assert stats["latest_evaluation"] is not None

    # Idempotency: starting demo again does not duplicate events
    demo2 = client.post("/api/demo/start")
    user2 = demo2.json()["user"]
    stats_after = client.get("/api/dashboard/stats").json()
    assert stats_after["total_actions"] == stats["total_actions"]

    # Demo reset restores clean seeded state
    reset_res = client.post("/api/demo/reset", headers={"X-CSRF-Token": user2["csrf_token"]})
    assert reset_res.status_code == 200
    assert reset_res.json()["reset"] is True

    # Demo role switching works inside demo workspace
    switched = client.post(
        "/api/demo/switch-role",
        headers={"X-CSRF-Token": user2["csrf_token"]},
        json={"role": "Security Analyst"},
    )
    assert switched.status_code == 200
    assert switched.json()["user"]["role"] == "Security Analyst"

"""Tests for SentinelAI synthetic mailbox tools."""

from backend.database import fetch_outbox_emails
from backend.tools import execute_verified_tool, load_inbox


def test_inbox_loads_synthetic_emails():
    emails = load_inbox()
    assert len(emails) >= 30
    assert any(e["id"] == "email-001" for e in emails)


def test_read_email_tool():
    res = execute_verified_tool("read_email", {"email_id": "email-002"})
    assert res["found"] is True
    assert "Project Aurora" in res["email"]["subject"]


def test_search_email_tool():
    res = execute_verified_tool("search_email", {"query": "Invoice"})
    assert res["count"] >= 1
    assert any("Invoice" in item["subject"] for item in res["results"])


def test_send_email_writes_to_simulated_outbox():
    res = execute_verified_tool(
        "send_email",
        {
            "to": "priya.nair@cryonex-corp.example",
            "subject": "Test",
            "body": "Simulated outbox test",
        },
        persist_outbox=True,
    )
    assert res["sent"] is True
    assert res["simulated"] is True
    outbox = fetch_outbox_emails()
    assert len(outbox) == 1
    assert outbox[0]["to"] == "priya.nair@cryonex-corp.example"

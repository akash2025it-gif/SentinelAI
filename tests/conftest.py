"""Pytest fixtures for SentinelAI using an isolated temporary SQLite database."""

import pytest
from backend import database


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    test_db = tmp_path / "test_sentinelai.db"
    monkeypatch.setattr(database, "DB_PATH", test_db)
    monkeypatch.setattr(database, "get_db_path", lambda: test_db)
    database.init_db(test_db)
    return test_db

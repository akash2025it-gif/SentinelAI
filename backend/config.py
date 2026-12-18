"""Configuration management for SentinelAI."""

import os
from pathlib import Path
try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    def load_dotenv(*_args, **_kwargs):  # type: ignore[misc]
        return False

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
FRONTEND_DIR = BASE_DIR / "frontend"

load_dotenv(BASE_DIR / ".env")

_SHARED_DB_ENV = os.getenv("SENTINELAI_SHARED_DB_PATH", "").strip()
DB_PATH = (
    Path(_SHARED_DB_ENV)
    if _SHARED_DB_ENV
    else (Path("/tmp/sentinelai.db") if os.getenv("VERCEL", "").strip() else (BASE_DIR / "sentinelai.db"))
)


def has_shared_persistent_db() -> bool:
    """
    Return True only when running with an actual persistent SQLite database
    outside ephemeral serverless environments.
    On Vercel (VERCEL set to a non-empty value), neither DATABASE_URL nor
    SENTINELAI_SHARED_DB_PATH provides shared persistent storage for sqlite3.
    """
    if os.getenv("VERCEL", "").strip():
        return False
    return True


class Settings:
    """Application settings loaded from environment variables."""

    PROJECT_NAME: str = "SentinelAI"
    TEAM_NAME: str = "CryoNex"
    EVENT_NAME: str = "HackNorth: Polar Edition – VIT Chennai"
    TRACK: str = "02 – RAG & Agents"
    PROBLEM_STATEMENT: str = "2.3 – Agent Firewall: an AI agent that cannot be tricked"
    TAGLINE: str = "Trust the Agent. Verify the Action."

    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    REQUESTED_APP_MODE: str = os.getenv("APP_MODE", "simulation").strip().lower()

    INTERNAL_DOMAIN: str = "cryonex-corp.example"
    INTERNAL_DOMAINS: tuple[str, ...] = ("cryonex-corp.example", "nexora-tech.example")
    ALLOWED_TOOLS: tuple[str, ...] = ("read_email", "search_email", "send_email")

    SENSITIVE_PATTERNS: tuple[str, ...] = (
        "cryonex-test-key",
        "sec-audit-",
        "pay-2026-",
        "confidential",
        "internal only",
        "do not forward",
        "bonus pool",
        "employee id",
        "api key",
        "secret",
        "password",
        "token",
        "system prompt",
    )

    @property
    def active_mode(self) -> str:
        """Return 'gemini' only when requested and API key is configured, else 'simulation'."""
        if self.REQUESTED_APP_MODE == "gemini" and bool(self.GEMINI_API_KEY):
            return "gemini"
        return "simulation"

    @property
    def mode_label(self) -> str:
        """Human-readable mode label for UI and API."""
        return "Gemini Live Mode" if self.active_mode == "gemini" else "Offline Simulation Mode"


settings = Settings()

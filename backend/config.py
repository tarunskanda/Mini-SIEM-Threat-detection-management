"""
config.py — Application Settings
=================================
Reads configuration from the .env file using pydantic-settings.

Why pydantic-settings?
  - Type-safe: settings are typed Python attributes, not raw strings.
  - Automatic validation: wrong types raise a clear error at startup.
  - Clean: no manual os.getenv() calls scattered around the codebase.

Interview tip: "I used environment variables so that secrets like the
SECRET_KEY are never hardcoded in source code. In production you would
inject these via a secrets manager (AWS Secrets Manager, Vault, etc.)."
"""

from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import lru_cache


class Settings(BaseSettings):
    """All configuration values come from the .env file (or environment)."""

    # ── App Info ─────────────────────────────────────────
    app_name: str = "Mini SIEM"
    app_version: str = "1.0.0"
    debug: bool = False

    # ── Database ─────────────────────────────────────────
    # SQLite path.  SQLAlchemy prefix:  sqlite:///./database/siem.db
    database_url: str = "sqlite:///./database/siem.db"

    # ── Security ─────────────────────────────────────────
    # API key for protecting the SIEM API (Phase 9).
    # Change this in .env before deploying!
    api_key: str = "mini-siem-dev-key-change-me"

    # Used to sign JWT tokens if you extend the project with full auth.
    secret_key: str = "changeme"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 60

    # ── CORS ─────────────────────────────────────────────
    # Comma-separated list parsed into a Python list below.
    cors_origins: str = "http://localhost:3000"

    @property
    def cors_origins_list(self) -> list[str]:
        """Return CORS origins as a Python list."""
        return [origin.strip() for origin in self.cors_origins.split(",")]

    # ── Detection Engine Thresholds ───────────────────────
    # Centralised here so they're easy to tune without touching rule code.
    brute_force_threshold: int = 5          # failed logins before alert
    brute_force_window_seconds: int = 60    # look-back window

    port_scan_threshold: int = 10           # unique ports before alert
    port_scan_window_seconds: int = 60

    file_access_threshold: int = 50         # file accesses before alert
    file_access_window_seconds: int = 60

    # Tell pydantic-settings where to find the .env file
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",          # silently ignore unknown keys in .env
    )


@lru_cache()
def get_settings() -> Settings:
    """
    Cache the Settings object so .env is only read once.
    FastAPI's dependency injection will call this per-request but
    the @lru_cache ensures the file is parsed only on first call.
    """
    return Settings()

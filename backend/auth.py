"""
backend/auth.py — API Key Authentication (Phase 9)
===================================================
Provides a simple but realistic API key authentication system.

How it works:
  1. The analyst sets API_KEY in .env (or the default dev key is used).
  2. All protected endpoints use `Depends(require_api_key)`.
  3. Clients send the key as:
       - Header:      X-API-Key: <key>
       - Query param: ?api_key=<key>
  4. The health endpoint and docs are intentionally left public.

Why API key instead of JWT?
  "For this portfolio project, API key authentication is simple to explain
  in an interview and provides a realistic security layer. In production,
  you'd use JWT (RS256) with an IdP like Auth0 or Keycloak, add RBAC roles
  (analyst vs admin), and log every authentication event."

Interview tip on hashing:
  "API keys should be stored as bcrypt hashes in the database, not
  plaintext. For simplicity, this demo checks an env-var key directly.
  The architecture is identical — swap the string comparison for a
  bcrypt.checkpw() call."
"""

import hmac
import hashlib
import logging
from fastapi import Depends, HTTPException, Security, status
from fastapi.security import APIKeyHeader, APIKeyQuery

from backend.config import get_settings

logger = logging.getLogger("mini-siem.auth")

# ── API Key extraction strategies ─────────────────────────────────────────────
_header = APIKeyHeader(name="X-API-Key", auto_error=False)
_query  = APIKeyQuery(name="api_key",    auto_error=False)


def _constant_time_equal(a: str, b: str) -> bool:
    """
    Compare two strings in constant time to prevent timing attacks.

    Interview tip:
      "A naive '==' comparison leaks timing information — the attacker can
       measure how long the comparison takes and deduce how many characters
       of their guess are correct. hmac.compare_digest fixes this by always
       comparing every byte."
    """
    return hmac.compare_digest(
        hashlib.sha256(a.encode()).digest(),
        hashlib.sha256(b.encode()).digest(),
    )


async def require_api_key(
    header_key: str | None = Security(_header),
    query_key:  str | None = Security(_query),
) -> str:
    """
    FastAPI dependency — validates the API key.
    Raises 401 if key is missing or wrong.
    """
    settings   = get_settings()
    provided   = header_key or query_key

    if not provided:
        logger.warning("Auth failed: no API key provided")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key required. Send it as 'X-API-Key' header or '?api_key=' query param.",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    if not _constant_time_equal(provided, settings.api_key):
        logger.warning("Auth failed: invalid API key (first 4 chars: %s...)", provided[:4])
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid API key.",
        )

    logger.debug("Auth OK")
    return provided


# ── Optional auth (used for endpoints that work with OR without a key) ────────
async def optional_api_key(
    header_key: str | None = Security(_header),
    query_key:  str | None = Security(_query),
) -> bool:
    """Returns True if valid key provided, False if no key, raises 403 on wrong key."""
    settings = get_settings()
    provided = header_key or query_key
    if not provided:
        return False
    if not _constant_time_equal(provided, settings.api_key):
        raise HTTPException(status_code=403, detail="Invalid API key.")
    return True

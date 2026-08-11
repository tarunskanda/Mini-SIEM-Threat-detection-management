"""
main.py — FastAPI Application Entry Point
==========================================
This is the top-level FastAPI application.

Responsibilities:
  1. Create the FastAPI app instance.
  2. Configure CORS middleware so the React frontend can call the API.
  3. Add security headers middleware.
  4. Register all route modules (added in later phases).
  5. Create database tables on startup.
  6. Provide a /health endpoint for liveness checks.

Why FastAPI?
  - Automatic interactive docs at /docs (Swagger UI) and /redoc.
  - Built-in Pydantic validation — invalid requests are rejected before
    they touch the database.
  - Async support for high-concurrency workloads.
  - Type hints everywhere → self-documenting code.

How to run:
  cd mini-siem
  uvicorn backend.main:app --reload --port 8000
"""

from fastapi import FastAPI, Request, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import logging
import time
from collections import defaultdict

from backend.config import get_settings
from backend.auth import require_api_key
from backend.routes import events as events_router
from backend.routes import alerts as alerts_router
from backend.routes import blocked_ips as blocked_ips_router
from backend.routes import dashboard as dashboard_router
from backend.database import create_tables

# ── Logging ───────────────────────────────────────────────────────────────────
# Configure Python's built-in logger.  In production you'd send these to a
# centralised log aggregator (the very thing our SIEM collects!).
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("mini-siem")

settings = get_settings()

# ── App Instance ──────────────────────────────────────────────────────────────
app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Mini SIEM + Threat Protection Platform — "
        "an educational cybersecurity portfolio project."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
)

# ── CORS Middleware ───────────────────────────────────────────────────────────
# Cross-Origin Resource Sharing: browsers block JS from calling a different
# origin (e.g., localhost:3000 → localhost:8000) unless the server explicitly
# allows it via these headers.
#
# Interview tip:
#   "CORS is a browser security feature, not a server-side firewall.
#    A non-browser client (like curl or Postman) ignores CORS entirely.
#    So CORS protects users from malicious websites, not from attackers."
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# ── Security Headers Middleware ───────────────────────────────────────────────
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"]  = "nosniff"
    response.headers["X-Frame-Options"]         = "DENY"
    response.headers["X-XSS-Protection"]        = "1; mode=block"
    response.headers["Referrer-Policy"]         = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"]           = "no-store"
    return response


# ── Rate Limiting Middleware (Phase 9) ───────────────────────────────────────────
# Simple in-memory rate limiter: max 200 requests per minute per IP.
# Interview tip:
#   "In production I'd use Redis + a sliding window algorithm for rate
#    limiting that works across multiple server instances. Redis INCR +
#    EXPIRE gives you an atomic, distributed counter."

_rate_limit_store: dict[str, list[float]] = defaultdict(list)
RATE_LIMIT_REQUESTS = 200
RATE_LIMIT_WINDOW   = 60  # seconds

@app.middleware("http")
async def rate_limit(request: Request, call_next):
    client_ip = request.client.host if request.client else "unknown"
    now       = time.time()
    window_start = now - RATE_LIMIT_WINDOW

    # Remove timestamps outside the window
    _rate_limit_store[client_ip] = [
        t for t in _rate_limit_store[client_ip] if t > window_start
    ]

    if len(_rate_limit_store[client_ip]) >= RATE_LIMIT_REQUESTS:
        logger.warning("Rate limit exceeded for %s", client_ip)
        return JSONResponse(
            status_code=429,
            content={"detail": "Too many requests. Please slow down."},
            headers={"Retry-After": "60"},
        )

    _rate_limit_store[client_ip].append(now)
    return await call_next(request)

# ── Startup Event ─────────────────────────────────────────────────────────────
@app.on_event("startup")
async def on_startup():
    """
    Runs once when the server starts.
    Creates database tables if they don't exist (idempotent).
    """
    logger.info("Starting %s v%s", settings.app_name, settings.app_version)
    logger.info("Database: %s", settings.database_url)
    logger.info("API Key auth: ENABLED (key starts with '%s...')", settings.api_key[:8])
    logger.info("Rate limit: %d req/%ds per IP", RATE_LIMIT_REQUESTS, RATE_LIMIT_WINDOW)
    create_tables()
    logger.info("Database tables created / verified")

# ── Routes ────────────────────────────────────────────────────────────────────
# ── Phase 2: Events & Log Ingestion ──────────────────────────────────────────
app.include_router(events_router.router, prefix="", tags=["Events"])

# ── Phase 3: Alerts ──────────────────────────────────────────────────────
app.include_router(alerts_router.router, prefix="", tags=["Alerts"])

# ── Phase 5: Blocked IPs ────────────────────────────────────────────────
app.include_router(blocked_ips_router.router, prefix="", tags=["Blocked IPs"])

# ── Phase 6: Dashboard ───────────────────────────────────────────────────
app.include_router(dashboard_router.router, prefix="", tags=["Dashboard"])

# ── Core Endpoints ────────────────────────────────────────────────────────────

@app.get("/", tags=["Root"])
async def root():
    """Welcome endpoint — confirms the API is running."""
    return {
        "message": f"Welcome to {settings.app_name}",
        "version": settings.app_version,
        "docs":    "/docs",
    }


@app.get("/health", tags=["Health"])
async def health_check():
    """
    Liveness probe.
    Container orchestrators (Docker, Kubernetes) call this endpoint to check
    if the process is alive and ready to serve traffic.
    """
    from backend.database import get_db
    from sqlalchemy import text
    db_ok = False
    try:
        db = next(get_db())
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        pass
    return {
        "status":       "ok" if db_ok else "degraded",
        "service":      settings.app_name,
        "version":      settings.app_version,
        "database":     "ok" if db_ok else "error",
        "auth":         "api_key",
        "rate_limiting": f"{RATE_LIMIT_REQUESTS} req/{RATE_LIMIT_WINDOW}s",
    }


@app.get("/auth/verify", tags=["Auth"])
async def verify_auth(api_key: str = Depends(require_api_key)):
    """
    Verify that your API key is valid.
    Returns 200 OK if the key is accepted, 401/403 otherwise.

    Usage:
      curl -H "X-API-Key: mini-siem-dev-key-change-me" http://localhost:8000/auth/verify
    """
    return {"authenticated": True, "message": "API key is valid."}


# ── Global Exception Handler ──────────────────────────────────────────────────
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """
    Catch-all for unhandled exceptions.

    Security note: We return a generic message to the client and log the
    full traceback server-side.  Never expose stack traces to API consumers
    — they reveal internal structure useful to attackers.
    """
    logger.exception("Unhandled exception on %s %s", request.method, request.url)
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal server error occurred."},
    )

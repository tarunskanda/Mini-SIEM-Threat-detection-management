"""
database.py — Database Connection & Session Management
=======================================================
Sets up SQLAlchemy for SQLite.

Key concepts (great for interviews):
  - Engine: the "dial" that connects Python to the database file.
  - SessionLocal: a factory that creates new database sessions.
  - Base: the parent class all ORM models inherit from.
  - get_db(): a FastAPI dependency that yields a session per request
    and guarantees it is closed (even on error) via the finally block.
  - check_same_thread=False is required for SQLite + FastAPI because
    FastAPI runs requests across multiple threads.

Data flow:
  FastAPI route → get_db() → SessionLocal() → ORM query → SQLite file
"""

import os
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from backend.config import get_settings

settings = get_settings()

# ── 1. Ensure the database directory exists ──────────────────────────────────
# SQLite will not create missing parent directories automatically.
db_path = settings.database_url.replace("sqlite:///", "")
os.makedirs(os.path.dirname(db_path) if os.path.dirname(db_path) else ".", exist_ok=True)

# ── 2. Create the SQLAlchemy Engine ─────────────────────────────────────────
#
# connect_args={"check_same_thread": False}
#   SQLite's default behaviour rejects connections from threads other than
#   the one that created the connection. FastAPI is async/multi-threaded,
#   so we disable this check. Safe here because SQLAlchemy manages access.
engine = create_engine(
    settings.database_url,
    connect_args={"check_same_thread": False},
    echo=settings.debug,   # When debug=True, SQLAlchemy prints every SQL query
)

# ── 3. Enable WAL mode for better concurrent read performance ─────────────────
# WAL (Write-Ahead Logging) allows readers not to block writers in SQLite.
@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA foreign_keys=ON")   # enforce FK constraints
    cursor.close()

# ── 4. Session Factory ────────────────────────────────────────────────────────
# autocommit=False → we control when to commit (explicit transactions).
# autoflush=False  → we control when ORM state is flushed to the DB.
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# ── 5. Declarative Base ───────────────────────────────────────────────────────
# All ORM models (models.py) will inherit from this Base.
class Base(DeclarativeBase):
    pass

# ── 6. FastAPI Dependency ─────────────────────────────────────────────────────
def get_db():
    """
    Yield a database session for the duration of a single HTTP request.

    Usage in a route:
        @app.get("/events")
        def list_events(db: Session = Depends(get_db)):
            ...

    The try/finally guarantees the session is always closed,
    preventing connection leaks even if the route raises an exception.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def create_tables():
    """
    Create all database tables defined by ORM models.
    Called once at application startup in main.py.

    SQLAlchemy compares the models against the existing schema and only
    creates tables that don't exist yet (idempotent).
    """
    # Import models here to ensure they are registered with Base before
    # create_all() is called.
    from backend import models  # noqa: F401
    Base.metadata.create_all(bind=engine)

"""
routes/events.py — Event Ingestion & Retrieval API
=====================================================
Endpoints:

  POST /logs              → Ingest one or more raw log lines (or pre-parsed events)
  POST /logs/raw          → Ingest a block of text (newline-separated log lines)
  GET  /events            → List stored events (with filtering & pagination)
  GET  /events/{id}       → Fetch a single event by ID
  GET  /events/stats      → Basic counts per event type

Why two ingestion endpoints?
  - POST /logs         accepts a JSON body — used by the attack simulator (Phase 8)
                       and any application that already has structured data.
  - POST /logs/raw     accepts plain text — useful for pasting raw log files or
                       piping output from scripts directly into the API.

Data flow:
  raw log line
      │
      ▼
  parse_log_line()        ← parser.py
      │
      ▼
  EventCreate schema      ← Pydantic validation (rejects bad IPs, missing fields)
      │
      ▼
  Event ORM model         ← SQLAlchemy writes to SQLite
      │
      ▼
  detection_engine.run()  ← (Phase 3 — called but no-ops until then)
"""

import logging
import json
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from sqlalchemy import func, desc

from backend.database import get_db
from backend import models
from backend.schemas import EventCreate, EventResponse
from backend.parser import parse_log_line, parse_log_batch, ParseError
from backend.detection_engine import run_detection
from backend.protection import is_ip_blocked

logger = logging.getLogger("mini-siem.events")

router = APIRouter()


# ── Helper: dict → Event ORM object ──────────────────────────────────────────

def _dict_to_event(data: dict) -> models.Event:
    """Convert a parsed event dict into an Event ORM object."""
    return models.Event(
        timestamp      = data["timestamp"],
        event_type     = data["event_type"],
        username       = data.get("username"),
        source_ip      = data.get("source_ip"),
        destination_ip = data.get("destination_ip"),
        port           = data.get("port"),
        process_name   = data.get("process_name"),
        details        = data.get("details"),
        raw_log        = data.get("raw_log"),
    )


# ── POST /logs — Ingest a single structured event ────────────────────────────

@router.post(
    "/logs",
    response_model=EventResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a single pre-parsed log event",
    description=(
        "Accept a fully structured event (already parsed). "
        "Used by the attack simulator and programmatic clients."
    ),
)
def ingest_event(event_in: EventCreate, db: Session = Depends(get_db)):
    """
    Store a single structured security event.

    The caller is responsible for providing all fields — this endpoint
    does NOT run the parser. For raw log lines use POST /logs/raw.

    The event is stored and then passed to the detection engine (Phase 3).
    """
    db_event = models.Event(**event_in.model_dump())
    db.add(db_event)
    db.commit()
    db.refresh(db_event)

    logger.info(
        "Ingested event #%d type=%s ip=%s",
        db_event.id, db_event.event_type, db_event.source_ip,
    )

    # Detection engine hook (Phase 3 — currently a no-op placeholder)
    _run_detection(db, db_event)

    return db_event


# ── POST /logs/raw — Ingest raw log text ─────────────────────────────────────

from pydantic import BaseModel

class RawLogsPayload(BaseModel):
    """Request body for POST /logs/raw."""
    logs: str   # newline-separated raw log lines


class BatchIngestResponse(BaseModel):
    """Response body for POST /logs/raw."""
    total_lines:  int
    parsed_ok:    int
    failed:       int
    event_ids:    list[int]
    errors:       list[dict]


@router.post(
    "/logs/raw",
    response_model=BatchIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest raw log text (newline-separated)",
    description=(
        "Parse and store one or more raw log lines in a single request. "
        "Lines that fail to parse are reported in the errors list."
    ),
)
def ingest_raw_logs(payload: RawLogsPayload, db: Session = Depends(get_db)):
    """
    Accept a block of raw log text, parse every line, and bulk-insert
    all successfully parsed events.

    Example body:
    {
      "logs": "2026-08-11 10:10:21 LOGIN_FAILED user=admin ip=192.168.1.20\\n2026-08-11 10:10:24 LOGIN_FAILED user=admin ip=192.168.1.20"
    }
    """
    lines = [l for l in payload.logs.splitlines() if l.strip()]

    if not lines:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No log lines provided.",
        )

    if len(lines) > 10_000:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Maximum 10,000 lines per request.",
        )

    successes, errors = parse_log_batch(lines)

    # Bulk insert
    db_events = [_dict_to_event(ev) for ev in successes]
    db.add_all(db_events)
    db.commit()

    # Refresh to get IDs
    for ev in db_events:
        db.refresh(ev)

    event_ids = [ev.id for ev in db_events]

    logger.info(
        "Batch ingest: %d lines, %d stored, %d failed",
        len(lines), len(successes), len(errors),
    )

    # Run detection on each new event (Phase 3)
    for ev in db_events:
        _run_detection(db, ev)

    return BatchIngestResponse(
        total_lines = len(lines),
        parsed_ok   = len(successes),
        failed      = len(errors),
        event_ids   = event_ids,
        errors      = errors,
    )


# ── GET /events — List events ─────────────────────────────────────────────────

@router.get(
    "/events",
    response_model=list[EventResponse],
    summary="List security events",
    description="Retrieve stored events with optional filtering and pagination.",
)
def list_events(
    event_type: Optional[str] = Query(None, description="Filter by event type, e.g. LOGIN_FAILED"),
    source_ip:  Optional[str] = Query(None, description="Filter by source IP"),
    username:   Optional[str] = Query(None, description="Filter by username"),
    since:      Optional[datetime] = Query(None, description="Only events after this UTC datetime"),
    limit:      int = Query(100, ge=1, le=1000, description="Max events to return"),
    offset:     int = Query(0,   ge=0,          description="Pagination offset"),
    db:         Session = Depends(get_db),
):
    """
    Return a paginated list of events, newest first.

    Filtering examples:
      GET /events?event_type=LOGIN_FAILED
      GET /events?source_ip=192.168.1.20
      GET /events?event_type=LOGIN_FAILED&source_ip=192.168.1.20
      GET /events?since=2026-08-11T10:00:00
    """
    query = db.query(models.Event)

    if event_type:
        query = query.filter(models.Event.event_type == event_type.upper())
    if source_ip:
        query = query.filter(models.Event.source_ip == source_ip)
    if username:
        query = query.filter(models.Event.username == username)
    if since:
        # Ensure timezone-aware comparison
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        query = query.filter(models.Event.timestamp >= since)

    events = (
        query
        .order_by(desc(models.Event.timestamp))
        .offset(offset)
        .limit(limit)
        .all()
    )
    return events


# ── GET /events/{id} — Single event detail ────────────────────────────────────

@router.get(
    "/events/{event_id}",
    response_model=EventResponse,
    summary="Get a single event by ID",
)
def get_event(event_id: int, db: Session = Depends(get_db)):
    event = db.query(models.Event).filter(models.Event.id == event_id).first()
    if not event:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Event {event_id} not found.",
        )
    return event


# ── GET /events/stats/summary — counts per event type ────────────────────────

class EventTypeStat(BaseModel):
    event_type: str
    count: int

@router.get(
    "/events/stats/summary",
    response_model=list[EventTypeStat],
    summary="Count events grouped by type",
)
def event_stats(db: Session = Depends(get_db)):
    """
    Returns the count of each event type in the database.
    Useful for the dashboard 'Event Types' chart.
    """
    rows = (
        db.query(models.Event.event_type, func.count(models.Event.id).label("count"))
        .group_by(models.Event.event_type)
        .order_by(desc("count"))
        .all()
    )
    return [{"event_type": r[0], "count": r[1]} for r in rows]


# ── Detection engine + blocked IP check (Phases 3 & 5) ────────────────────────────

def _run_detection(db: Session, event: models.Event):
    """Run detection rules and flag events from blocked IPs."""
    # Check if source IP is blocked
    if event.source_ip and is_ip_blocked(db, event.source_ip):
        # Tag the event details so the dashboard can show a TRAFFIC BLOCKED banner
        try:
            details = json.loads(event.details) if event.details else {}
        except Exception:
            details = {}
        details["blocked_ip"] = True
        details["block_warning"] = "TRAFFIC BLOCKED: IP is on the threat block list."
        event.details = json.dumps(details)
        db.add(event)
        db.commit()
        logger.warning("Event #%d from BLOCKED IP %s", event.id, event.source_ip)

    # Run all detection rules
    triggered = run_detection(db, event)
    if triggered:
        logger.info("Event #%d triggered rules: %s", event.id, triggered)

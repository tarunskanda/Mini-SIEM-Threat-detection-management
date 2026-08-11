"""
routes/dashboard.py — Dashboard Statistics API
================================================
Provides all the aggregate data the React frontend needs to render
the main dashboard in a single API call.

GET /dashboard/stats → Full dashboard summary

Returns:
  - Event counts (total, by type, over time)
  - Alert counts (by severity, by status)
  - Top attacking IPs
  - Recent alerts
  - Blocked IP count
  - Activity timeline (events per hour for the last 24h)

Design note:
  "Rather than the frontend making 6 separate API calls to build the
   dashboard, I aggregate everything server-side in one endpoint. This
   reduces network round trips and keeps the frontend simple."
"""

import logging
from datetime import datetime, timezone, timedelta
from sqlalchemy.orm import Session
from sqlalchemy import func, desc, text
from fastapi import APIRouter, Depends
from pydantic import BaseModel

from backend.database import get_db
from backend import models
from backend.models import SeverityLevel, AlertStatus, BlockedIPStatus

logger = logging.getLogger("mini-siem.dashboard")

router = APIRouter()


# ── Response Schemas ──────────────────────────────────────────────────────────

class TopIP(BaseModel):
    ip_address:  str
    alert_count: int

class AlertTypeStat(BaseModel):
    alert_type: str
    count:      int

class TimelineBucket(BaseModel):
    hour:        str   # "2026-08-11T10:00"
    event_count: int

class RecentAlert(BaseModel):
    id:         int
    alert_type: str
    severity:   str
    source_ip:  str | None
    username:   str | None
    status:     str
    timestamp:  datetime

class DashboardStats(BaseModel):
    # Event stats
    total_events:        int
    events_last_24h:     int
    events_by_type:      list[dict]

    # Alert stats
    total_alerts:        int
    open_alerts:         int
    investigating_alerts: int
    resolved_alerts:     int
    critical_alerts:     int
    high_alerts:         int
    medium_alerts:       int
    low_alerts:          int

    # Protection
    blocked_ips_count:   int

    # Top attacking IPs (by alert count)
    top_suspicious_ips:  list[TopIP]

    # Alert breakdown by type
    alerts_by_type:      list[AlertTypeStat]

    # Recent alerts for the feed
    recent_alerts:       list[RecentAlert]

    # Hourly event timeline (last 24h)
    timeline:            list[TimelineBucket]


# ── GET /dashboard/stats ──────────────────────────────────────────────────────

@router.get(
    "/dashboard/stats",
    response_model=DashboardStats,
    summary="Full dashboard statistics",
    description="All aggregate data needed to render the SIEM dashboard.",
)
def get_dashboard_stats(db: Session = Depends(get_db)):
    now   = datetime.now(timezone.utc)
    day_ago = now - timedelta(hours=24)

    # ── Event counts ──────────────────────────────────────────────────────────
    total_events = db.query(func.count(models.Event.id)).scalar() or 0

    events_last_24h = (
        db.query(func.count(models.Event.id))
        .filter(models.Event.received_at >= day_ago)
        .scalar() or 0
    )

    # Events grouped by type
    type_rows = (
        db.query(models.Event.event_type, func.count(models.Event.id).label("c"))
        .group_by(models.Event.event_type)
        .order_by(desc("c"))
        .all()
    )
    events_by_type = [{"event_type": r[0], "count": r[1]} for r in type_rows]

    # ── Alert counts ──────────────────────────────────────────────────────────
    def alert_count(**filters):
        q = db.query(func.count(models.Alert.id))
        for col, val in filters.items():
            q = q.filter(getattr(models.Alert, col) == val)
        return q.scalar() or 0

    total_alerts        = alert_count()
    open_alerts         = alert_count(status=AlertStatus.OPEN)
    investigating_alerts = alert_count(status=AlertStatus.INVESTIGATING)
    resolved_alerts     = alert_count(status=AlertStatus.RESOLVED)
    critical_alerts     = alert_count(severity=SeverityLevel.CRITICAL)
    high_alerts         = alert_count(severity=SeverityLevel.HIGH)
    medium_alerts       = alert_count(severity=SeverityLevel.MEDIUM)
    low_alerts          = alert_count(severity=SeverityLevel.LOW)

    # ── Blocked IPs ───────────────────────────────────────────────────────────
    blocked_ips_count = (
        db.query(func.count(models.BlockedIP.id))
        .filter(models.BlockedIP.status == BlockedIPStatus.ACTIVE)
        .scalar() or 0
    )

    # ── Top suspicious IPs (by number of alerts) ──────────────────────────────
    top_ip_rows = (
        db.query(
            models.Alert.source_ip,
            func.count(models.Alert.id).label("alert_count"),
        )
        .filter(models.Alert.source_ip != None)  # noqa: E711
        .group_by(models.Alert.source_ip)
        .order_by(desc("alert_count"))
        .limit(10)
        .all()
    )
    top_suspicious_ips = [
        TopIP(ip_address=r[0], alert_count=r[1]) for r in top_ip_rows
    ]

    # ── Alerts by type ────────────────────────────────────────────────────────
    alert_type_rows = (
        db.query(
            models.Alert.alert_type,
            func.count(models.Alert.id).label("count"),
        )
        .group_by(models.Alert.alert_type)
        .order_by(desc("count"))
        .all()
    )
    alerts_by_type = [
        AlertTypeStat(alert_type=r[0], count=r[1]) for r in alert_type_rows
    ]

    # ── Recent alerts (last 10) ───────────────────────────────────────────────
    recent_rows = (
        db.query(models.Alert)
        .order_by(desc(models.Alert.timestamp))
        .limit(10)
        .all()
    )
    recent_alerts = [
        RecentAlert(
            id         = a.id,
            alert_type = a.alert_type,
            severity   = a.severity.value,
            source_ip  = a.source_ip,
            username   = a.username,
            status     = a.status.value,
            timestamp  = a.timestamp,
        )
        for a in recent_rows
    ]

    # ── Hourly event timeline (last 24h) ──────────────────────────────────────
    # SQLite doesn't have a native date_trunc — we use strftime to bucket by hour.
    timeline_rows = (
        db.query(
            func.strftime("%Y-%m-%dT%H:00", models.Event.received_at).label("hour"),
            func.count(models.Event.id).label("count"),
        )
        .filter(models.Event.received_at >= day_ago)
        .group_by("hour")
        .order_by("hour")
        .all()
    )
    timeline = [
        TimelineBucket(hour=r[0], event_count=r[1]) for r in timeline_rows
    ]

    return DashboardStats(
        total_events         = total_events,
        events_last_24h      = events_last_24h,
        events_by_type       = events_by_type,
        total_alerts         = total_alerts,
        open_alerts          = open_alerts,
        investigating_alerts = investigating_alerts,
        resolved_alerts      = resolved_alerts,
        critical_alerts      = critical_alerts,
        high_alerts          = high_alerts,
        medium_alerts        = medium_alerts,
        low_alerts           = low_alerts,
        blocked_ips_count    = blocked_ips_count,
        top_suspicious_ips   = top_suspicious_ips,
        alerts_by_type       = alerts_by_type,
        recent_alerts        = recent_alerts,
        timeline             = timeline,
    )

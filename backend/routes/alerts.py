"""
routes/alerts.py — Alert Management API
==========================================
Endpoints:

  GET    /alerts              → List alerts (filter by severity, status, IP)
  GET    /alerts/{id}         → Get single alert detail
  PATCH  /alerts/{id}/status  → Update status (OPEN → INVESTIGATING → RESOLVED)
  POST   /alerts/{id}/block   → Block the alert's source IP (delegates to protection.py Phase 5)
  GET    /alerts/stats/counts → Count alerts by severity + status
"""

import logging
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from pydantic import BaseModel

from backend.database import get_db
from backend import models
from backend.models import AlertStatus, SeverityLevel
from backend.schemas import AlertResponse, AlertStatusUpdate

logger = logging.getLogger("mini-siem.alerts")

router = APIRouter()


# ── GET /alerts ────────────────────────────────────────────────────────────────

@router.get(
    "/alerts",
    response_model=list[AlertResponse],
    summary="List security alerts",
)
def list_alerts(
    severity:   Optional[SeverityLevel] = Query(None, description="Filter by severity"),
    status_f:   Optional[AlertStatus]   = Query(None, alias="status", description="Filter by status"),
    source_ip:  Optional[str]           = Query(None, description="Filter by source IP"),
    alert_type: Optional[str]           = Query(None, description="Filter by alert type"),
    limit:      int = Query(100, ge=1, le=500),
    offset:     int = Query(0,   ge=0),
    db:         Session = Depends(get_db),
):
    query = db.query(models.Alert)
    if severity:
        query = query.filter(models.Alert.severity == severity)
    if status_f:
        query = query.filter(models.Alert.status == status_f)
    if source_ip:
        query = query.filter(models.Alert.source_ip == source_ip)
    if alert_type:
        query = query.filter(models.Alert.alert_type.ilike(f"%{alert_type}%"))

    return (
        query
        .order_by(desc(models.Alert.timestamp))
        .offset(offset)
        .limit(limit)
        .all()
    )


# ── GET /alerts/{id} ──────────────────────────────────────────────────────────

@router.get(
    "/alerts/{alert_id}",
    response_model=AlertResponse,
    summary="Get alert details",
)
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")
    return alert


# ── PATCH /alerts/{id}/status ─────────────────────────────────────────────────

@router.patch(
    "/alerts/{alert_id}/status",
    response_model=AlertResponse,
    summary="Update alert status",
    description=(
        "Move an alert through the investigation lifecycle: "
        "OPEN → INVESTIGATING → RESOLVED"
    ),
)
def update_alert_status(
    alert_id:  int,
    body:      AlertStatusUpdate,
    db:        Session = Depends(get_db),
):
    """
    Update an alert's status and optionally add analyst notes.

    Interview tip:
      "The alert lifecycle models a real SOC workflow. An alert starts OPEN,
       an analyst picks it up and sets it to INVESTIGATING (so colleagues
       know it's being handled), then marks it RESOLVED after confirming
       it's a true positive or false positive."
    """
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")

    alert.status = body.status
    if body.notes:
        alert.notes = body.notes
    if body.status == AlertStatus.RESOLVED:
        alert.resolved_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(alert)

    logger.info(
        "Alert #%d status updated to %s by analyst",
        alert.id, alert.status.value,
    )
    return alert


# ── POST /alerts/{id}/block ────────────────────────────────────────────────────

@router.post(
    "/alerts/{alert_id}/block",
    summary="Block the source IP of this alert",
    description="Creates a BlockedIP entry for the alert's source IP.",
)
def block_alert_ip(
    alert_id: int,
    db:       Session = Depends(get_db),
):
    """
    One-click block: look up the alert, then block its source IP.
    Delegates to the blocked_ips table (full protection module in Phase 5).
    """
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")
    if not alert.source_ip:
        raise HTTPException(status_code=400, detail="Alert has no source IP to block.")

    # Check if already blocked
    existing = (
        db.query(models.BlockedIP)
        .filter(
            models.BlockedIP.ip_address == alert.source_ip,
            models.BlockedIP.status     == models.BlockedIPStatus.ACTIVE,
        )
        .first()
    )
    if existing:
        return {
            "message":    f"{alert.source_ip} is already blocked.",
            "blocked_ip": alert.source_ip,
            "already_blocked": True,
        }

    blocked = models.BlockedIP(
        ip_address = alert.source_ip,
        reason     = f"Blocked via Alert #{alert_id}: {alert.alert_type}",
        status     = models.BlockedIPStatus.ACTIVE,
    )
    db.add(blocked)

    # Auto-mark the alert as investigating
    if alert.status == AlertStatus.OPEN:
        alert.status = AlertStatus.INVESTIGATING

    db.commit()

    logger.warning("IP BLOCKED: %s (from alert #%d)", alert.source_ip, alert_id)
    return {
        "message":    f"{alert.source_ip} has been blocked.",
        "blocked_ip": alert.source_ip,
        "alert_id":   alert_id,
        "already_blocked": False,
    }


# ── GET /alerts/stats/counts ──────────────────────────────────────────────────

class AlertCounts(BaseModel):
    total:       int
    open:        int
    investigating: int
    resolved:    int
    critical:    int
    high:        int
    medium:      int
    low:         int


@router.get(
    "/alerts/stats/counts",
    response_model=AlertCounts,
    summary="Alert count statistics",
)
def alert_stats(db: Session = Depends(get_db)):
    """
    Returns counts of alerts grouped by status and severity.
    Used by the dashboard summary panel.
    """
    def count_where(**kwargs):
        q = db.query(func.count(models.Alert.id))
        for col, val in kwargs.items():
            q = q.filter(getattr(models.Alert, col) == val)
        return q.scalar() or 0

    return AlertCounts(
        total         = count_where(),
        open          = count_where(status=AlertStatus.OPEN),
        investigating = count_where(status=AlertStatus.INVESTIGATING),
        resolved      = count_where(status=AlertStatus.RESOLVED),
        critical      = count_where(severity=SeverityLevel.CRITICAL),
        high          = count_where(severity=SeverityLevel.HIGH),
        medium        = count_where(severity=SeverityLevel.MEDIUM),
        low           = count_where(severity=SeverityLevel.LOW),
    )

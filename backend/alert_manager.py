"""
alert_manager.py — Alert Creation & Deduplication
====================================================
Responsible for:
  1. Creating new Alert rows in the database.
  2. Deduplication — don't create a duplicate OPEN alert for the same
     IP + alert_type if one already exists (avoids alert storms).
  3. Providing a clean interface for the detection engine.

Interview tip:
  "Alert deduplication is a key SIEM concern. Without it, a sustained
   brute-force attack (1000 login failures) would generate 1000 alerts
   and bury the analyst. We check for an existing OPEN alert with the
   same type + source IP and skip creating a duplicate."
"""

import json
import logging
from datetime import datetime, timezone
from sqlalchemy.orm import Session

from backend import models
from backend.models import SeverityLevel, AlertStatus

logger = logging.getLogger("mini-siem.alert_manager")


def create_alert(
    db: Session,
    alert_type: str,
    severity: SeverityLevel,
    description: str,
    source_ip: str | None = None,
    username: str | None = None,
    evidence: dict | None = None,
    deduplicate: bool = True,
) -> tuple[models.Alert | None, bool]:
    """
    Create a new alert in the database (with optional deduplication).

    Parameters
    ----------
    db          : Active SQLAlchemy session.
    alert_type  : Short identifier e.g. "Brute Force", "Port Scan".
    severity    : SeverityLevel enum value.
    description : Human-readable explanation of the alert.
    source_ip   : IP address that triggered the alert.
    username    : Account involved (if any).
    evidence    : Dict of supporting data (event counts, IDs, etc.).
    deduplicate : If True, skip creation if an identical OPEN alert exists.

    Returns
    -------
    (alert, created)
      alert   : The Alert ORM object (new or existing if deduplicated).
      created : True if a new alert was created, False if deduplicated.
    """
    # ── Deduplication check ───────────────────────────────────────────────────
    if deduplicate:
        existing = (
            db.query(models.Alert)
            .filter(
                models.Alert.alert_type == alert_type,
                models.Alert.source_ip  == source_ip,
                models.Alert.status     == AlertStatus.OPEN,
            )
            .first()
        )
        if existing:
            logger.debug(
                "Deduplicated alert: type=%s ip=%s (existing id=%d)",
                alert_type, source_ip, existing.id,
            )
            return existing, False

    # ── Create new alert ──────────────────────────────────────────────────────
    alert = models.Alert(
        timestamp   = datetime.now(timezone.utc),
        alert_type  = alert_type,
        severity    = severity,
        source_ip   = source_ip,
        username    = username,
        description = description,
        evidence    = json.dumps(evidence) if evidence else None,
        status      = AlertStatus.OPEN,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)

    logger.warning(
        "ALERT CREATED  #%d  [%s]  %s  ip=%s  user=%s",
        alert.id, severity.value, alert_type, source_ip, username,
    )
    return alert, True

"""
protection.py — Threat Protection Logic
=========================================
Handles the "is this IP blocked?" check used by the event pipeline.

In this educational project, "blocking" means:
  1. The IP is stored in the blocked_ips table with status=ACTIVE.
  2. Whenever a new event arrives from a blocked IP, the system flags it.
  3. The dashboard shows a "TRAFFIC BLOCKED" warning for that event.

In a production SOC tool, this module would also:
  - Call iptables via subprocess (Linux)
  - Push a firewall rule via API (pfSense, Palo Alto, Cisco)
  - Update an AWS WAF IPSet
  - Send a signal to an endpoint detection agent (CrowdStrike, SentinelOne)

Interview tip:
  "I deliberately kept blocking in-application so the demo requires no
   root access or real network changes. The architecture is the same —
   you'd just swap the 'write to DB table' step for an iptables call."
"""

import logging
from sqlalchemy.orm import Session
from backend import models

logger = logging.getLogger("mini-siem.protection")


def is_ip_blocked(db: Session, ip_address: str) -> bool:
    """
    Return True if the given IP is currently in the ACTIVE block list.
    Called by the event ingestion pipeline before processing each event.
    """
    if not ip_address:
        return False
    result = (
        db.query(models.BlockedIP)
        .filter(
            models.BlockedIP.ip_address == ip_address,
            models.BlockedIP.status     == models.BlockedIPStatus.ACTIVE,
        )
        .first()
    )
    return result is not None


def get_block_info(db: Session, ip_address: str) -> models.BlockedIP | None:
    """Return the BlockedIP record for this IP (or None if not blocked)."""
    return (
        db.query(models.BlockedIP)
        .filter(
            models.BlockedIP.ip_address == ip_address,
            models.BlockedIP.status     == models.BlockedIPStatus.ACTIVE,
        )
        .first()
    )


def block_ip(
    db: Session,
    ip_address: str,
    reason: str | None = None,
    blocked_by: str | None = None,
) -> tuple[models.BlockedIP, bool]:
    """
    Add an IP to the block list.

    Returns (BlockedIP record, was_newly_created).
    If the IP is already blocked, returns the existing record with created=False.
    """
    existing = (
        db.query(models.BlockedIP)
        .filter(models.BlockedIP.ip_address == ip_address)
        .first()
    )

    if existing:
        if existing.status == models.BlockedIPStatus.ACTIVE:
            logger.info("IP %s is already blocked", ip_address)
            return existing, False
        else:
            # Re-activate a previously unblocked IP
            from datetime import datetime, timezone
            existing.status       = models.BlockedIPStatus.ACTIVE
            existing.reason       = reason or existing.reason
            existing.blocked_by   = blocked_by
            existing.blocked_at   = datetime.now(timezone.utc)
            existing.unblocked_at = None
            db.commit()
            db.refresh(existing)
            logger.warning("IP %s re-blocked", ip_address)
            return existing, True

    new_block = models.BlockedIP(
        ip_address  = ip_address,
        reason      = reason,
        blocked_by  = blocked_by,
        status      = models.BlockedIPStatus.ACTIVE,
    )
    db.add(new_block)
    db.commit()
    db.refresh(new_block)
    logger.warning("IP BLOCKED: %s  reason=%s", ip_address, reason)
    return new_block, True


def unblock_ip(
    db: Session,
    ip_address: str,
) -> tuple[models.BlockedIP | None, bool]:
    """
    Remove an IP from the active block list.

    Returns (record, was_unblocked).
    """
    from datetime import datetime, timezone
    record = (
        db.query(models.BlockedIP)
        .filter(
            models.BlockedIP.ip_address == ip_address,
            models.BlockedIP.status     == models.BlockedIPStatus.ACTIVE,
        )
        .first()
    )
    if not record:
        return None, False

    record.status       = models.BlockedIPStatus.UNBLOCKED
    record.unblocked_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(record)
    logger.info("IP UNBLOCKED: %s", ip_address)
    return record, True

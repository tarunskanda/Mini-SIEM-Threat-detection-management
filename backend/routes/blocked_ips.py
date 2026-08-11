"""
routes/blocked_ips.py — Blocked IP Management API
===================================================
Endpoints:

  GET    /blocked-ips              → List all blocked IPs
  POST   /blocked-ips              → Manually block an IP
  GET    /blocked-ips/{ip}         → Check if specific IP is blocked
  DELETE /blocked-ips/{ip}         → Unblock an IP
  GET    /blocked-ips/check/{ip}   → Quick blocked status check (used by events pipeline)
"""

import logging
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.database import get_db
from backend import models
from backend.schemas import BlockedIPCreate, BlockedIPResponse
from backend.protection import block_ip, unblock_ip, get_block_info

logger = logging.getLogger("mini-siem.blocked_ips")

router = APIRouter()


# ── GET /blocked-ips ──────────────────────────────────────────────────────────

@router.get(
    "/blocked-ips",
    response_model=list[BlockedIPResponse],
    summary="List blocked IPs",
)
def list_blocked_ips(
    include_unblocked: bool = False,
    db: Session = Depends(get_db),
):
    """
    Return all blocked IPs.
    By default only shows ACTIVE blocks. Pass include_unblocked=true to see history.
    """
    query = db.query(models.BlockedIP)
    if not include_unblocked:
        query = query.filter(models.BlockedIP.status == models.BlockedIPStatus.ACTIVE)
    return query.order_by(desc(models.BlockedIP.blocked_at)).all()


# ── POST /blocked-ips ─────────────────────────────────────────────────────────

@router.post(
    "/blocked-ips",
    response_model=BlockedIPResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Manually block an IP address",
)
def create_block(body: BlockedIPCreate, db: Session = Depends(get_db)):
    """
    Manually add an IP to the block list.

    This is used when the analyst wants to proactively block an IP
    without waiting for an alert (e.g., based on a threat intelligence feed).
    """
    record, created = block_ip(
        db          = db,
        ip_address  = body.ip_address,
        reason      = body.reason,
        blocked_by  = "analyst",   # Phase 9 will use the actual logged-in user
    )
    if not created:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"{body.ip_address} is already blocked.",
        )
    return record


# ── GET /blocked-ips/check/{ip} — Quick status check ─────────────────────────

from pydantic import BaseModel

class BlockCheckResponse(BaseModel):
    ip_address: str
    is_blocked: bool
    reason:     str | None
    blocked_at: str | None


@router.get(
    "/blocked-ips/check/{ip_address}",
    response_model=BlockCheckResponse,
    summary="Check if an IP is blocked",
    description="Used by the events pipeline to tag events from blocked IPs.",
)
def check_ip(ip_address: str, db: Session = Depends(get_db)):
    record = get_block_info(db, ip_address)
    return BlockCheckResponse(
        ip_address = ip_address,
        is_blocked = record is not None,
        reason     = record.reason if record else None,
        blocked_at = str(record.blocked_at) if record else None,
    )


# ── GET /blocked-ips/{ip} ─────────────────────────────────────────────────────

@router.get(
    "/blocked-ips/{ip_address}",
    response_model=BlockedIPResponse,
    summary="Get blocked IP details",
)
def get_blocked_ip(ip_address: str, db: Session = Depends(get_db)):
    record = (
        db.query(models.BlockedIP)
        .filter(models.BlockedIP.ip_address == ip_address)
        .order_by(desc(models.BlockedIP.blocked_at))
        .first()
    )
    if not record:
        raise HTTPException(
            status_code=404,
            detail=f"No block record found for {ip_address}.",
        )
    return record


# ── DELETE /blocked-ips/{ip} — Unblock ───────────────────────────────────────

@router.delete(
    "/blocked-ips/{ip_address}",
    summary="Unblock an IP address",
)
def unblock(ip_address: str, db: Session = Depends(get_db)):
    """
    Remove an IP from the active block list.

    The record is NOT deleted — it's marked UNBLOCKED so there is a full
    audit trail of who was blocked and when.

    Interview tip:
      "I use soft-delete (status=UNBLOCKED) rather than hard-delete so
       we retain a complete history for forensic analysis. A SOC team
       needs to know 'when was this IP first blocked, who unblocked it,
       and was it blocked again later?'"
    """
    _, was_unblocked = unblock_ip(db, ip_address)
    if not was_unblocked:
        raise HTTPException(
            status_code=404,
            detail=f"{ip_address} is not currently blocked.",
        )
    return {"message": f"{ip_address} has been unblocked.", "ip_address": ip_address}

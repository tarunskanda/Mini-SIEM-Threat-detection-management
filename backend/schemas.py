"""
schemas.py — Pydantic Schemas (Request & Response Models)
==========================================================
Pydantic schemas are the "contracts" for the API.

Why separate schemas from ORM models?
  - ORM models (models.py) define how data is stored in the DB.
  - Pydantic schemas (schemas.py) define how data enters/leaves the API.
  - This separation lets us:
      • Hide internal DB columns (e.g., raw_log, received_at) from clients.
      • Accept a subset of fields on creation (no id, no auto timestamps).
      • Return different shapes for list vs detail views.
  - Security benefit: users cannot inject arbitrary columns because
    Pydantic strips any fields not declared in the schema.

Interview tip:
  "Pydantic validates all incoming data before it touches the database.
   A field typed as `int` will reject the string 'drop table' immediately,
   before any SQL is executed."
"""

from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field, field_validator
import re

from backend.models import SeverityLevel, AlertStatus, BlockedIPStatus


# ── Validators ────────────────────────────────────────────────────────────────

# Simple regex for IPv4 and IPv6 addresses.
_IP_RE = re.compile(
    r"^(\d{1,3}\.){3}\d{1,3}$"          # IPv4
    r"|^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$"  # IPv6 (simplified)
)


def validate_ip(v: Optional[str]) -> Optional[str]:
    """Return the IP if valid, raise ValueError otherwise."""
    if v is None:
        return v
    if not _IP_RE.match(v):
        raise ValueError(f"'{v}' is not a valid IP address")
    return v


# ══════════════════════════════════════════════════════════════════════════════
#  EVENT Schemas
# ══════════════════════════════════════════════════════════════════════════════

class EventCreate(BaseModel):
    """
    Fields required to ingest a raw log line via POST /logs.
    The parser populates all these fields.
    """
    timestamp:      datetime
    event_type:     str       = Field(..., min_length=1, max_length=64)
    username:       Optional[str] = Field(None, max_length=128)
    source_ip:      Optional[str] = Field(None, max_length=45)
    destination_ip: Optional[str] = Field(None, max_length=45)
    port:           Optional[int] = Field(None, ge=1, le=65535)
    process_name:   Optional[str] = Field(None, max_length=256)
    details:        Optional[str] = None   # JSON string
    raw_log:        Optional[str] = None

    @field_validator("source_ip", "destination_ip", mode="before")
    @classmethod
    def check_ip(cls, v):
        return validate_ip(v)

    @field_validator("event_type", mode="before")
    @classmethod
    def uppercase_event_type(cls, v):
        return v.strip().upper() if v else v

    model_config = {"from_attributes": True}


class EventResponse(BaseModel):
    """What the API returns when listing / fetching events."""
    id:             int
    timestamp:      datetime
    received_at:    datetime
    event_type:     str
    username:       Optional[str]
    source_ip:      Optional[str]
    destination_ip: Optional[str]
    port:           Optional[int]
    process_name:   Optional[str]
    details:        Optional[str]

    model_config = {"from_attributes": True}


# ══════════════════════════════════════════════════════════════════════════════
#  ALERT Schemas
# ══════════════════════════════════════════════════════════════════════════════

class AlertCreate(BaseModel):
    """Used internally by the detection engine — not exposed via API directly."""
    alert_type:  str          = Field(..., min_length=1, max_length=128)
    severity:    SeverityLevel
    source_ip:   Optional[str] = Field(None, max_length=45)
    username:    Optional[str] = Field(None, max_length=128)
    description: str          = Field(..., min_length=1)
    evidence:    Optional[str] = None   # JSON string

    @field_validator("source_ip", mode="before")
    @classmethod
    def check_ip(cls, v):
        return validate_ip(v)

    model_config = {"from_attributes": True}


class AlertResponse(BaseModel):
    """Returned by GET /alerts and GET /alerts/{id}."""
    id:          int
    timestamp:   datetime
    alert_type:  str
    severity:    SeverityLevel
    source_ip:   Optional[str]
    username:    Optional[str]
    description: str
    evidence:    Optional[str]
    status:      AlertStatus
    resolved_at: Optional[datetime]
    notes:       Optional[str]

    model_config = {"from_attributes": True}


class AlertStatusUpdate(BaseModel):
    """
    Body for PATCH /alerts/{id}/status.
    Allows the analyst to change the status and add notes.
    """
    status: AlertStatus
    notes:  Optional[str] = Field(None, max_length=1000)


# ══════════════════════════════════════════════════════════════════════════════
#  BLOCKED IP Schemas
# ══════════════════════════════════════════════════════════════════════════════

class BlockedIPCreate(BaseModel):
    """POST /blocked-ips body — analyst manually blocks an IP."""
    ip_address: str  = Field(..., max_length=45)
    reason:     Optional[str] = Field(None, max_length=500)

    @field_validator("ip_address", mode="before")
    @classmethod
    def check_ip(cls, v):
        return validate_ip(v)

    model_config = {"from_attributes": True}


class BlockedIPResponse(BaseModel):
    """Returned when listing or fetching blocked IPs."""
    id:           int
    ip_address:   str
    reason:       Optional[str]
    blocked_at:   datetime
    blocked_by:   Optional[str]
    status:       BlockedIPStatus
    unblocked_at: Optional[datetime]

    model_config = {"from_attributes": True}


# ══════════════════════════════════════════════════════════════════════════════
#  DASHBOARD Stats Schema
# ══════════════════════════════════════════════════════════════════════════════

class DashboardStats(BaseModel):
    """Returned by GET /dashboard/stats."""
    total_events:      int
    total_alerts:      int
    open_alerts:       int
    critical_alerts:   int
    high_alerts:       int
    medium_alerts:     int
    low_alerts:        int
    blocked_ips:       int
    top_suspicious_ips: list[dict]   # [{ip, alert_count}, ...]
    alerts_by_type:    list[dict]   # [{alert_type, count}, ...]

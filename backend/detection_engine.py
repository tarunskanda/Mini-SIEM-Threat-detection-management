"""
detection_engine.py — Rule-Based Detection Engine
====================================================
The detection engine evaluates every incoming event against a set of
predefined rules. When a rule fires, it calls alert_manager to create
an alert.

Architecture:
  Event arrives
       │
       ▼
  run_detection(db, event)
       │
       ├─► rule_brute_force(db, event)
       ├─► rule_account_compromise(db, event)
       ├─► rule_port_scan(db, event)
       ├─► rule_privilege_escalation(db, event)
       ├─► rule_suspicious_process(db, event)
       └─► rule_unusual_file_access(db, event)

Each rule function:
  - Receives the current DB session and the triggering event.
  - Queries recent events to gather evidence.
  - Calls alert_manager.create_alert() if the rule threshold is crossed.
  - Returns True if an alert was fired, False otherwise.

Why rule-based?
  "Rule-based detection is transparent and explainable — essential for
   a SOC analyst who needs to understand WHY an alert fired, not just
   that it did. ML-based detection adds accuracy but removes explainability.
   A real SIEM uses both: rules for known TTPs (MITRE ATT&CK), ML for
   anomaly detection."

Thresholds are read from config.py so they can be tuned via .env without
touching code.
"""

import logging
from datetime import datetime, timezone, timedelta
from sqlalchemy.orm import Session
from sqlalchemy import func

from backend import models
from backend.models import SeverityLevel
from backend.alert_manager import create_alert
from backend.config import get_settings

logger = logging.getLogger("mini-siem.detection")
settings = get_settings()

# ── Suspicious process names (harmless simulated names for demo) ──────────────
SUSPICIOUS_PROCESSES = {
    "mimikatz.exe",       # credential dumper
    "pwdump.exe",         # password dumper
    "netcat.exe",         # reverse shell tool
    "nc.exe",             # netcat alias
    "psexec.exe",         # lateral movement
    "wce.exe",            # Windows Credential Editor
    "procdump.exe",       # memory dumper
    "meterpreter.exe",    # Metasploit payload
    "cobalt_strike.exe",  # C2 framework beacon
    "empire.exe",         # post-exploitation framework
    "lazagne.exe",        # credential harvester
    "bloodhound.exe",     # AD reconnaissance
}


def _window_start(seconds: int) -> datetime:
    """Return a UTC datetime N seconds ago (used for time-window queries)."""
    return datetime.now(timezone.utc) - timedelta(seconds=seconds)


# ══════════════════════════════════════════════════════════════════════════════
#  RULE 1 — Brute Force Detection
# ══════════════════════════════════════════════════════════════════════════════

def rule_brute_force(db: Session, event: models.Event) -> bool:
    """
    Rule: If the same IP generates >= brute_force_threshold LOGIN_FAILED
          events within brute_force_window_seconds → HIGH alert.

    Interview explanation:
      "I query the events table for LOGIN_FAILED events from the same
       source IP within the last 60 seconds. If there are 5 or more,
       we flag it as a brute-force attempt. The time window prevents
       false positives from legitimate users who forget their password
       once a week."
    """
    if event.event_type != "LOGIN_FAILED" or not event.source_ip:
        return False

    window = _window_start(settings.brute_force_window_seconds)

    count = (
        db.query(func.count(models.Event.id))
        .filter(
            models.Event.event_type == "LOGIN_FAILED",
            models.Event.source_ip  == event.source_ip,
            models.Event.received_at  >= window,
        )
        .scalar()
    )

    if count >= settings.brute_force_threshold:
        _, created = create_alert(
            db          = db,
            alert_type  = "Brute Force",
            severity    = SeverityLevel.HIGH,
            source_ip   = event.source_ip,
            username    = event.username,
            description = (
                f"Possible brute-force attack detected. "
                f"{count} failed login attempts from {event.source_ip} "
                f"within {settings.brute_force_window_seconds} seconds."
            ),
            evidence    = {
                "failed_attempts": count,
                "window_seconds":  settings.brute_force_window_seconds,
                "threshold":       settings.brute_force_threshold,
                "target_user":     event.username,
                "source_ip":       event.source_ip,
            },
        )
        if created:
            logger.warning("Rule BRUTE_FORCE fired: ip=%s count=%d", event.source_ip, count)
        return created
    return False


# ══════════════════════════════════════════════════════════════════════════════
#  RULE 2 — Account Compromise (Brute Force Success)
# ══════════════════════════════════════════════════════════════════════════════

def rule_account_compromise(db: Session, event: models.Event) -> bool:
    """
    Rule: If an IP has multiple LOGIN_FAILED events in the last window
          AND now has a LOGIN_SUCCESS → CRITICAL alert.

    This is more dangerous than brute force alone — it means the attacker
    may have successfully gained access.

    Interview explanation:
      "I check if the IP that just had a successful login also had multiple
       failed logins recently. A success after many failures strongly suggests
       a password was guessed correctly — a potential account compromise."
    """
    if event.event_type != "LOGIN_SUCCESS" or not event.source_ip:
        return False

    window = _window_start(settings.brute_force_window_seconds)

    failed_count = (
        db.query(func.count(models.Event.id))
        .filter(
            models.Event.event_type == "LOGIN_FAILED",
            models.Event.source_ip  == event.source_ip,
            models.Event.received_at  >= window,
        )
        .scalar()
    )

    # Only alert if there were preceding failures (threshold - 1 is fine)
    if failed_count >= max(1, settings.brute_force_threshold - 1):
        _, created = create_alert(
            db          = db,
            alert_type  = "Account Compromise",
            severity    = SeverityLevel.CRITICAL,
            source_ip   = event.source_ip,
            username    = event.username,
            description = (
                f"Possible account compromise. "
                f"{failed_count} failed login attempts from {event.source_ip} "
                f"followed by a successful login as '{event.username}'."
            ),
            evidence    = {
                "preceding_failures": failed_count,
                "successful_login_user": event.username,
                "source_ip": event.source_ip,
                "recommended_action": "Immediately review account activity and consider disabling account.",
            },
        )
        if created:
            logger.warning(
                "Rule ACCOUNT_COMPROMISE fired: ip=%s user=%s failures=%d",
                event.source_ip, event.username, failed_count,
            )
        return created
    return False


# ══════════════════════════════════════════════════════════════════════════════
#  RULE 3 — Port Scan Detection
# ══════════════════════════════════════════════════════════════════════════════

def rule_port_scan(db: Session, event: models.Event) -> bool:
    """
    Rule: If the same IP attempts connections to >= port_scan_threshold
          unique ports within port_scan_window_seconds → HIGH alert.

    Interview explanation:
      "Port scanning is a reconnaissance technique. Attackers scan to find
       open services before launching targeted attacks. I detect it by
       counting how many distinct destination ports a single IP touches
       in a short window. A legitimate host rarely connects to 10+
       different ports in 60 seconds."
    """
    if event.event_type != "PORT_SCAN" or not event.source_ip:
        return False

    window = _window_start(settings.port_scan_window_seconds)

    unique_ports = (
        db.query(func.count(func.distinct(models.Event.port)))
        .filter(
            models.Event.event_type == "PORT_SCAN",
            models.Event.source_ip  == event.source_ip,
            models.Event.received_at  >= window,
            models.Event.port       != None,  # noqa: E711
        )
        .scalar()
    )

    if unique_ports >= settings.port_scan_threshold:
        _, created = create_alert(
            db          = db,
            alert_type  = "Port Scan",
            severity    = SeverityLevel.HIGH,
            source_ip   = event.source_ip,
            description = (
                f"Possible port scan detected. "
                f"{event.source_ip} contacted {unique_ports} unique ports "
                f"within {settings.port_scan_window_seconds} seconds."
            ),
            evidence    = {
                "unique_ports_scanned": unique_ports,
                "threshold":            settings.port_scan_threshold,
                "window_seconds":       settings.port_scan_window_seconds,
                "source_ip":            event.source_ip,
                "destination_ip":       event.destination_ip,
            },
        )
        if created:
            logger.warning(
                "Rule PORT_SCAN fired: ip=%s unique_ports=%d",
                event.source_ip, unique_ports,
            )
        return created
    return False


# ══════════════════════════════════════════════════════════════════════════════
#  RULE 4 — Privilege Escalation
# ══════════════════════════════════════════════════════════════════════════════

def rule_privilege_escalation(db: Session, event: models.Event) -> bool:
    """
    Rule: Any PRIVILEGE_CHANGE event → HIGH alert (always, no threshold).

    Interview explanation:
      "Privilege escalation is always suspicious. In a well-managed
       environment, role changes should go through a change-management
       process. An unexpected PRIVILEGE_CHANGE event outside business
       hours or on a service account warrants immediate investigation."

    Note: This is a threshold-free rule — every event fires an alert.
    Deduplication in alert_manager prevents duplicate alerts for the
    same user's repeated role changes within the open alert window.
    """
    if event.event_type != "PRIVILEGE_CHANGE":
        return False

    # Try to extract the new_role from details JSON
    new_role = None
    if event.details:
        import json
        try:
            kv = json.loads(event.details).get("kv", {})
            new_role = kv.get("new_role")
        except Exception:
            pass

    _, created = create_alert(
        db          = db,
        alert_type  = "Privilege Escalation",
        severity    = SeverityLevel.HIGH,
        source_ip   = event.source_ip,
        username    = event.username,
        description = (
            f"Privilege escalation detected. "
            f"User '{event.username}' was assigned elevated role"
            + (f" '{new_role}'" if new_role else "")
            + f" from {event.source_ip}."
        ),
        evidence    = {
            "user":     event.username,
            "new_role": new_role,
            "source_ip": event.source_ip,
            "recommended_action": "Verify with the user's manager. Revoke if unauthorised.",
        },
    )
    if created:
        logger.warning(
            "Rule PRIVILEGE_ESCALATION fired: user=%s new_role=%s ip=%s",
            event.username, new_role, event.source_ip,
        )
    return created


# ══════════════════════════════════════════════════════════════════════════════
#  RULE 5 — Suspicious Process
# ══════════════════════════════════════════════════════════════════════════════

def rule_suspicious_process(db: Session, event: models.Event) -> bool:
    """
    Rule: If a process name from the known-bad list is detected → MEDIUM alert.

    Interview explanation:
      "We maintain a blocklist of process names known to be used by attackers.
       In a real SOC this list would come from threat intelligence feeds
       (VirusTotal, MISP, internal IOC database). Here it's a hardcoded
       set for demonstration."
    """
    if event.event_type != "SUSPICIOUS_PROCESS":
        return False

    process = (event.process_name or "").lower()
    if not process:
        return False

    if process in SUSPICIOUS_PROCESSES:
        _, created = create_alert(
            db          = db,
            alert_type  = "Suspicious Process",
            severity    = SeverityLevel.MEDIUM,
            source_ip   = event.source_ip,
            username    = event.username,
            description = (
                f"Suspicious process detected: '{event.process_name}'. "
                f"This process is on the known-bad list. "
                f"Host: {event.source_ip}, User: {event.username}."
            ),
            evidence    = {
                "process_name":       event.process_name,
                "source_ip":          event.source_ip,
                "user":               event.username,
                "blocklist_match":    True,
                "recommended_action": "Isolate host, collect memory dump, investigate lateral movement.",
            },
        )
        if created:
            logger.warning(
                "Rule SUSPICIOUS_PROCESS fired: process=%s ip=%s",
                event.process_name, event.source_ip,
            )
        return created
    return False


# ══════════════════════════════════════════════════════════════════════════════
#  RULE 6 — Unusual File Access
# ══════════════════════════════════════════════════════════════════════════════

def rule_unusual_file_access(db: Session, event: models.Event) -> bool:
    """
    Rule: If the same user accesses >= file_access_threshold files within
          file_access_window_seconds → MEDIUM alert.

    Interview explanation:
      "Mass file access in a short window can indicate data exfiltration,
       ransomware staging (reading files before encrypting them), or an
       insider threat copying files. A legitimate user rarely opens 50+
       files in 60 seconds."
    """
    if event.event_type != "FILE_ACCESS" or not event.username:
        return False

    window = _window_start(settings.file_access_window_seconds)

    count = (
        db.query(func.count(models.Event.id))
        .filter(
            models.Event.event_type == "FILE_ACCESS",
            models.Event.username   == event.username,
            models.Event.received_at  >= window,
        )
        .scalar()
    )

    if count >= settings.file_access_threshold:
        _, created = create_alert(
            db          = db,
            alert_type  = "Suspicious File Activity",
            severity    = SeverityLevel.MEDIUM,
            source_ip   = event.source_ip,
            username    = event.username,
            description = (
                f"Unusual file access volume detected. "
                f"User '{event.username}' accessed {count} files "
                f"within {settings.file_access_window_seconds} seconds."
            ),
            evidence    = {
                "file_access_count": count,
                "threshold":         settings.file_access_threshold,
                "window_seconds":    settings.file_access_window_seconds,
                "user":              event.username,
                "source_ip":         event.source_ip,
                "recommended_action": "Check for ransomware activity or data exfiltration.",
            },
        )
        if created:
            logger.warning(
                "Rule UNUSUAL_FILE_ACCESS fired: user=%s count=%d",
                event.username, count,
            )
        return created
    return False


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

# All rules in priority order (CRITICAL first, then HIGH, then MEDIUM)
ALL_RULES = [
    rule_account_compromise,    # CRITICAL — check this first
    rule_brute_force,           # HIGH
    rule_port_scan,             # HIGH
    rule_privilege_escalation,  # HIGH
    rule_suspicious_process,    # MEDIUM
    rule_unusual_file_access,   # MEDIUM
]


def run_detection(db: Session, event: models.Event) -> list[str]:
    """
    Run all detection rules against a single event.

    Called by the events router immediately after storing each event.

    Returns a list of alert_types that were triggered (empty if none).

    Design note:
      We run ALL rules (not stop at first match) because a single event
      can trigger multiple rules. For example, a LOGIN_SUCCESS after many
      failures triggers both 'Brute Force' (the failures) and
      'Account Compromise' (the success).
    """
    triggered = []
    for rule_fn in ALL_RULES:
        try:
            fired = rule_fn(db, event)
            if fired:
                triggered.append(rule_fn.__name__)
        except Exception:
            logger.exception("Error in rule %s for event %d", rule_fn.__name__, event.id)
    return triggered

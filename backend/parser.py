"""
parser.py — Log Parser
========================
Converts raw log lines into structured Event dictionaries.

This is a critical SIEM component. Real SIEMs (Splunk, QRadar, Elastic SIEM)
have complex parsers that handle hundreds of log formats. Ours handles one
simple format to keep things learnable.

Log Format We Support:
  <TIMESTAMP> <EVENT_TYPE> [key=value pairs...]

Examples:
  2026-08-11 10:10:21 LOGIN_FAILED user=admin ip=192.168.1.20
  2026-08-11 10:10:30 LOGIN_SUCCESS user=admin ip=192.168.1.20
  2026-08-11 10:11:00 PORT_SCAN ip=10.0.0.5 dest_ip=192.168.1.1 port=22
  2026-08-11 10:12:00 FILE_ACCESS user=bob ip=10.0.0.5
  2026-08-11 10:13:00 PRIVILEGE_CHANGE user=bob new_role=admin ip=10.0.0.5
  2026-08-11 10:14:00 SUSPICIOUS_PROCESS process=mimikatz.exe ip=10.0.0.5

Parsed output (dict → stored as Event row):
  {
    "timestamp":      datetime object,
    "event_type":     "LOGIN_FAILED",
    "username":       "admin",
    "source_ip":      "192.168.1.20",
    "destination_ip": None,
    "port":           None,
    "process_name":   None,
    "details":        '{"raw_kv": {"user": "admin", "ip": "192.168.1.20"}}',
    "raw_log":        "2026-08-11 10:10:21 LOGIN_FAILED user=admin ip=192.168.1.20"
  }

Interview tip:
  "Parsing is called 'normalization' in SIEM terminology. Raw logs from
   different sources (Windows Event Log, syslog, web server logs) all look
   different. The parser converts them into a common schema so the detection
   engine can apply the same rules to all sources."
"""

import re
import json
import logging
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger("mini-siem.parser")

# ── Timestamp formats we try to parse ────────────────────────────────────────
TIMESTAMP_FORMATS = [
    "%Y-%m-%d %H:%M:%S",   # 2026-08-11 10:10:21  (our primary format)
    "%Y-%m-%dT%H:%M:%S",   # 2026-08-11T10:10:21  (ISO 8601 no timezone)
    "%Y-%m-%dT%H:%M:%SZ",  # 2026-08-11T10:10:21Z (ISO 8601 UTC)
    "%d/%b/%Y:%H:%M:%S",   # 11/Aug/2026:10:10:21 (Apache common log)
]

# ── Known event types (used for validation / logging) ────────────────────────
KNOWN_EVENT_TYPES = {
    "LOGIN_FAILED",
    "LOGIN_SUCCESS",
    "LOGOUT",
    "FILE_ACCESS",
    "FILE_DELETE",
    "PRIVILEGE_CHANGE",
    "SUSPICIOUS_PROCESS",
    "PORT_SCAN",
    "NETWORK_CONNECT",
    "NETWORK_BLOCK",
    "USER_CREATED",
    "USER_DELETED",
}

# ── Regex: main log line pattern ──────────────────────────────────────────────
# Captures: (date part) (time part) (EVENT_TYPE) (rest of line)
# Group 1: date    e.g. 2026-08-11
# Group 2: time    e.g. 10:10:21
# Group 3: type    e.g. LOGIN_FAILED
# Group 4: tail    e.g. user=admin ip=192.168.1.20
LOG_LINE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})\s+"        # date
    r"(\d{2}:\d{2}:\d{2})\s+"         # time
    r"([A-Z_]+)"                        # event type (ALL_CAPS_WITH_UNDERSCORES)
    r"(?:\s+(.*))?$",                   # optional key=value tail
    re.DOTALL,
)

# ── Regex: key=value pairs ────────────────────────────────────────────────────
# Matches: key=value  OR  key="quoted value"
KV_RE = re.compile(r'(\w+)=(?:"([^"]*)"|([\S]*))')


class ParseError(ValueError):
    """Raised when a log line cannot be parsed."""
    pass


def _parse_timestamp(date_str: str, time_str: str) -> datetime:
    """
    Try to parse the date+time string into a UTC-aware datetime.
    Raises ParseError if no format matches.
    """
    combined = f"{date_str} {time_str}"
    for fmt in TIMESTAMP_FORMATS:
        try:
            dt = datetime.strptime(combined, fmt)
            # Treat all parsed times as UTC (our simulated logs are UTC).
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise ParseError(f"Cannot parse timestamp: '{combined}'")


def _extract_kv(tail: str) -> dict:
    """
    Extract all key=value pairs from the tail of a log line.

    Example:
      "user=admin ip=192.168.1.20 port=22"
      → {"user": "admin", "ip": "192.168.1.20", "port": "22"}
    """
    result = {}
    for match in KV_RE.finditer(tail):
        key = match.group(1)
        # Group 2 = quoted value, group 3 = unquoted value
        value = match.group(2) if match.group(2) is not None else match.group(3)
        result[key] = value
    return result


def parse_log_line(raw_line: str) -> dict:
    """
    Parse a single raw log line into a structured event dictionary.

    Parameters
    ----------
    raw_line : str
        The raw log line, e.g.:
        "2026-08-11 10:10:21 LOGIN_FAILED user=admin ip=192.168.1.20"

    Returns
    -------
    dict
        A dictionary with keys matching the Event model fields:
        timestamp, event_type, username, source_ip, destination_ip,
        port, process_name, details, raw_log

    Raises
    ------
    ParseError
        If the line doesn't match the expected format.
    """
    raw_line = raw_line.strip()
    if not raw_line or raw_line.startswith("#"):
        raise ParseError("Empty line or comment")

    match = LOG_LINE_RE.match(raw_line)
    if not match:
        raise ParseError(f"Line does not match expected format: '{raw_line[:80]}'")

    date_str   = match.group(1)
    time_str   = match.group(2)
    event_type = match.group(3).upper()
    tail       = match.group(4) or ""

    # Parse timestamp
    timestamp = _parse_timestamp(date_str, time_str)

    # Extract key=value pairs from the tail
    kv = _extract_kv(tail)

    if event_type not in KNOWN_EVENT_TYPES:
        logger.warning("Unknown event type '%s' — storing anyway", event_type)

    # ── Map well-known keys to dedicated columns ──────────────────────────
    # We check multiple aliases because different log sources use different names.
    username = (
        kv.get("user")
        or kv.get("username")
        or kv.get("usr")
    )

    source_ip = (
        kv.get("ip")
        or kv.get("src_ip")
        or kv.get("source_ip")
        or kv.get("src")
    )

    destination_ip = (
        kv.get("dest_ip")
        or kv.get("dst_ip")
        or kv.get("destination_ip")
        or kv.get("dst")
    )

    port: Optional[int] = None
    raw_port = kv.get("port") or kv.get("dst_port") or kv.get("dport")
    if raw_port:
        try:
            port = int(raw_port)
        except ValueError:
            logger.warning("Cannot parse port value '%s'", raw_port)

    process_name = (
        kv.get("process")
        or kv.get("proc")
        or kv.get("process_name")
        or kv.get("exe")
    )

    # Store all extracted key-value pairs in the details JSON column
    # (even the ones that were promoted to dedicated columns).
    # This preserves full fidelity for forensic investigation.
    details = json.dumps({"kv": kv}) if kv else None

    return {
        "timestamp":      timestamp,
        "event_type":     event_type,
        "username":       username,
        "source_ip":      source_ip,
        "destination_ip": destination_ip,
        "port":           port,
        "process_name":   process_name,
        "details":        details,
        "raw_log":        raw_line,
    }


def parse_log_batch(lines: list[str]) -> tuple[list[dict], list[dict]]:
    """
    Parse a list of raw log lines.

    Returns
    -------
    (successes, errors)
      successes : list of successfully parsed event dicts
      errors    : list of {"line": ..., "error": ...} for failed lines

    Interview tip:
      "Batch processing is important for SIEM systems. Instead of
       committing one DB transaction per log line, we parse all lines
       then do one bulk insert. This is much faster for high-volume logs."
    """
    successes = []
    errors    = []

    for i, line in enumerate(lines):
        try:
            event = parse_log_line(line)
            successes.append(event)
        except ParseError as exc:
            errors.append({"line_number": i + 1, "raw": line[:200], "error": str(exc)})

    logger.info(
        "Batch parsed %d lines: %d OK, %d failed",
        len(lines), len(successes), len(errors),
    )
    return successes, errors

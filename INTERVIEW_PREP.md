# 🎯 Mini SIEM — Interview Preparation Guide

> **How to use this guide:** For each question, practice speaking the answer out loud in 60–90 seconds. Lead with the "one-liner", then expand if the interviewer looks interested.

---

## Section 1 — Architecture & Design

### Q1. Walk me through the architecture of your SIEM project.

**One-liner:** "It's a 3-tier system: a React dashboard, a FastAPI REST backend, and a SQLite database — all connected via a Vite proxy."

**Full answer:**
```
Browser (React 18)
    │  HTTP via Vite proxy (/api → :8000)
    ▼
FastAPI (Python)
    │  Three middleware layers:
    │    - Rate limiting (200 req/60s per IP, sliding window)
    │    - Security headers (X-Frame-Options, nosniff, etc.)
    │    - CORS (only allow localhost:3000)
    ▼
4 route groups → Detection Engine → Alert Manager
    ▼
SQLite (3 tables: events, alerts, blocked_ips)
```

*"The key design choice was keeping it monolithic and simple. A real SIEM would have Kafka between the ingestor and the detection engine, but for a portfolio project, synchronous processing is much easier to understand and explain."*

---

### Q2. Why did you choose FastAPI over Flask or Django?

Three reasons:
1. **Automatic docs** — Swagger UI at `/docs` is generated from code. Interviewers can interact with the API instantly.
2. **Pydantic validation** — Invalid input is rejected before it touches the database. No manual type-checking.
3. **Type hints** — The code is self-documenting. `source_ip: str | None` tells you exactly what a field can be.

*"Django would've been overkill — I don't need migrations, admin panel, or template engine. Flask would work but you'd add validation manually."*

---

### Q3. Why SQLite instead of PostgreSQL or Elasticsearch?

"SQLite is the right choice for a portfolio demo because:
- Zero setup — the database is a single file, `database/siem.db`
- Everyone can run it without installing a database server
- SQLAlchemy makes it trivial to swap to PostgreSQL — you only change `DATABASE_URL` in `.env`

In production I'd use PostgreSQL for multi-user write concurrency and Elasticsearch for full-text log search. SQLite has a single-writer lock which would bottleneck a real SIEM under high event volume."

---

### Q4. How does the data flow work from raw log to alert?

```
1. POST /logs/raw   → parser.py parses each line into a dict
2. dict             → Event stored in DB
3. Event            → protection.py checks if source_ip is blocked
4. Event            → detection_engine.py runs 6 rules in a loop
5. Rule match       → alert_manager.py checks: does an open alert
                       already exist for this (type + IP) pair?
6. If new           → Alert created with severity, description, evidence
7. Alert            → status = OPEN, appears in dashboard
```

*"The deduplication step in alert_manager is important — without it, a brute force with 100 attempts would create 100 alerts instead of 1."*

---

### Q5. How does the frontend communicate with the backend?

"Via Vite's dev proxy. The React app calls `/api/alerts`, and Vite rewrites that to `http://localhost:8000/alerts`. This avoids CORS issues during development.

In production, you'd put an nginx reverse proxy in front of both servers, or host the React build as static files served by FastAPI itself using `StaticFiles`."

---

## Section 2 — Detection Logic

### Q6. Walk me through your Brute Force detection rule.

```python
# In detection_engine.py:
failed_count = db.query(Event).filter(
    Event.event_type == "LOGIN_FAILED",
    Event.source_ip  == event.source_ip,
    Event.received_at >= cutoff_time     # last 60 seconds
).count()

if failed_count >= settings.brute_force_threshold:  # default: 5
    alert_manager.create_alert("Brute Force", "HIGH", ...)
```

*"I used `received_at` (server-side timestamp) instead of `timestamp` (from the log line). This is important because test events with old timestamps still trigger rules correctly since they were received now."*

---

### Q7. How does Account Compromise detection differ from Brute Force?

"It's a compound rule — it requires *two conditions* in sequence:
1. The brute force threshold is already met (≥5 failed logins)
2. A `LOGIN_SUCCESS` event arrives from the same IP within the window

This models the real threat: an attacker who successfully cracked a password after multiple attempts. A standalone `LOGIN_SUCCESS` is not suspicious — it's the *combination* that's alarming. That's why it gets CRITICAL severity."

---

### Q8. What is alert deduplication and why does it matter?

"Before creating a new alert, `alert_manager.py` queries for an existing OPEN alert with the same `(alert_type, source_ip)` pair. If one exists, it skips creation.

Without deduplication:
- A port scanner hitting 100 ports → 100 'Port Scan' alerts
- Analyst inbox floods, real alerts get buried
- This is called **alert fatigue** — a real problem in SOC environments

With deduplication: 1 open alert per (type, IP) until an analyst resolves it."

---

### Q9. How would you add a new detection rule?

"It's a single function in `detection_engine.py`. The pattern is always the same:
```python
def _check_my_new_rule(db, event, settings):
    if event.event_type != 'EXPECTED_TYPE':
        return None
    count = db.query(Event).filter(...time window...).count()
    if count >= threshold:
        return alert_manager.create_alert(db, 'My Rule Name', 'HIGH', ...)
    return None
```

Then add it to the `RULES` list at the bottom of the file. The engine loops over all rules for every ingested event."

---

### Q10. What's a false positive and how would you tune your rules?

"A false positive is an alert triggered by legitimate activity — e.g., a developer running tests that generate 50 failed logins.

To reduce false positives:
1. **Tune thresholds** — raise `BRUTE_FORCE_THRESHOLD` from 5 to 15 in test environments
2. **IP allowlist** — skip detection for known internal testing IPs
3. **Time-of-day rules** — privilege escalation at 2am is more suspicious than 9am
4. **Baseline deviation** — compare against a rolling average of events per IP

In my config, all thresholds are in `config.py` so they can be tuned via `.env` without touching code."

---

## Section 3 — Security Implementation

### Q11. Explain the API key authentication you built.

"I used FastAPI's `Security` dependency system with two extraction strategies: `APIKeyHeader` (checks `X-API-Key`) and `APIKeyQuery` (checks `?api_key=`).

The critical detail is how I compare keys:
```python
hmac.compare_digest(
    hashlib.sha256(provided.encode()).digest(),
    hashlib.sha256(expected.encode()).digest()
)
```

I use `hmac.compare_digest` instead of `==` to prevent **timing attacks**. A naive `==` exits early when it finds a mismatch, so an attacker can measure response times to deduce correct characters. `compare_digest` always runs in constant time."

---

### Q12. What is a timing attack?

"A timing attack exploits the fact that string comparisons short-circuit. If `'wrong' == 'right_key'` returns in 1μs (first char mismatch) vs `'right_ke9' == 'right_key'` taking 9μs (8 chars matched), an attacker can make thousands of requests, measure response times, and reconstruct the key one character at a time — without brute force.

`hmac.compare_digest` solves this by comparing every byte regardless of where a mismatch occurs."

---

### Q13. Explain your rate limiting implementation.

"I implemented a **sliding window** rate limiter in middleware:
```python
_rate_limit_store[client_ip] = [
    t for t in timestamps if t > (now - 60)  # keep only last 60s
]
if len(timestamps) >= 200:  # 200 req/60s
    return 429
```

It's in-process (not Redis), which means:
- ✅ Zero dependencies, easy to demo
- ❌ Doesn't survive server restart
- ❌ Doesn't work across multiple server instances

Production fix: Redis `INCR` + `EXPIRE` gives an atomic, distributed sliding window counter."

---

### Q14. What security headers do you set and why?

| Header | Attack Prevented |
|--------|----------------|
| `X-Content-Type-Options: nosniff` | MIME-type confusion — browser won't execute JS served as `text/plain` |
| `X-Frame-Options: DENY` | Clickjacking — prevents the dashboard loading in a malicious `<iframe>` |
| `X-XSS-Protection: 1; mode=block` | Reflected XSS (legacy browsers) |
| `Referrer-Policy: strict-origin` | Prevents leaking dashboard URLs to third-party servers |
| `Cache-Control: no-store` | Prevents sensitive alert data from being cached in browser |

---

### Q15. How does your IP blocking protect the system?

"When an analyst clicks 'Block IP', `protection.py` writes a record to the `blocked_ips` table with `status = ACTIVE`. From then on, every new event from that IP is flagged.

Key design decisions:
1. **Soft delete** — unblocking sets `status = UNBLOCKED` and records `unblocked_at`. History is never deleted — this is your compliance audit trail.
2. **Database as source of truth** — every ingestor checks the same DB, so blocking is immediate.

Production integration: call `iptables -A INPUT -s 1.2.3.4 -j DROP` or the AWS WAF API to actually drop packets. The DB record is the management plane; the firewall rule is the data plane."

---

## Section 4 — SQL, ORM, and Data

### Q16. How does SQLAlchemy prevent SQL injection?

"SQLAlchemy uses parameterized queries. When you write:
```python
db.query(Event).filter(Event.source_ip == source_ip)
```

SQLAlchemy generates:
```sql
SELECT * FROM events WHERE source_ip = ?   -- value bound separately
```

Even if `source_ip` contains `'; DROP TABLE events; --`, it's treated as a literal string to match, not SQL syntax. I never concatenate user input into SQL strings."

---

### Q17. Walk me through your database schema.

```sql
events     (id, timestamp, received_at, event_type, source_ip,
            destination_ip, username, process_name, port, details)

alerts     (id, timestamp, alert_type, severity, source_ip, username,
            description, evidence, status, resolved_at, notes)

blocked_ips (id, ip_address, status, reason, blocked_by,
             blocked_at, unblocked_at)
```

*"The separation between `events` and `alerts` is the core SIEM pattern. Events are raw observations — millions per day. Alerts are analyst-facing, deduplicated, actionable items. A single alert might have 50 backing events."*

---

### Q18. Why use `received_at` instead of `timestamp` in detection rules?

"The `timestamp` field comes from the log line itself — it can be hours or days old if logs are shipped with delay. The `received_at` field is set by the server when the event arrives.

My detection rules ask: 'Did we receive 5 failed logins in the last 60 seconds?' That's about *arrival time*, not *origin time*. Using `timestamp` would mean test logs never trigger rules."

---

## Section 5 — Scalability & Production

### Q19. How would you scale this to handle 1M events/day?

"The main bottleneck is synchronous detection — we run 6 rules on every event in the request thread. At 1M events/day (~12/sec), that's fine. At 10M+, you'd need:

1. **Event queue** — Kafka or Redis Streams receives logs asynchronously
2. **Detection workers** — Consumer group pulls from Kafka, runs rules
3. **PostgreSQL** — Replace SQLite for concurrent write access
4. **Elasticsearch** — Full-text search on log messages
5. **Horizontal scaling** — Multiple FastAPI instances behind load balancer

The architecture I built anticipates this — parser, detection engine, and alert manager are separate modules, easy to move into microservices."

---

### Q20. What would you add for a production SOC environment?

"Five key additions:
1. **Log agents** — Filebeat/Fluentd to ship logs from every server automatically
2. **JWT auth + RBAC** — Analysts view alerts, only admins can block IPs
3. **Alerting integration** — PagerDuty webhook for CRITICAL alerts
4. **Threat intelligence feed** — Enrich IPs against VirusTotal / AbuseIPDB
5. **Retention policy** — Events older than 90 days archived to S3, alerts kept for 1 year (compliance)"

---

## Section 6 — General Security Concepts

### Q21. What is the difference between SIEM, IDS, and IPS?

| System | What it does |
|--------|-------------|
| **SIEM** | Collects, correlates, and alerts on security events. Read-only. |
| **IDS** | Monitors traffic and alerts on suspicious patterns. Read-only. |
| **IPS** | Sits inline with traffic, actively blocks threats. |

*"My project is a simplified SIEM with one IPS feature: IP blocking. A full IPS would drop packets at the network layer before they reach the application."*

---

### Q22. What is the CIA Triad and how does your SIEM address it?

- **Confidentiality** — API key auth prevents unauthorised access. Security headers prevent data leaking via caching or framing.
- **Integrity** — Soft-delete audit trail ensures records are never altered. Pydantic validates all input before DB writes.
- **Availability** — Rate limiting prevents a single client from exhausting the server. Health endpoint enables automated restart on failure.

---

### Q23. What is alert fatigue and how does your SIEM address it?

"Alert fatigue happens when analysts receive too many alerts and start ignoring them — eventually missing real threats. My SIEM addresses it with:
1. **Deduplication** — One open alert per (type, IP), not one per event
2. **Severity levels** — CRITICAL/HIGH surface first, LOW can be reviewed later
3. **Status workflow** — OPEN → INVESTIGATING → RESOLVED prevents alerts from being forgotten
4. **Dashboard aggregation** — Top IPs and alert type charts show patterns at a glance"

---

## ⚡ Quick-Fire Answers

| Question | Answer |
|----------|--------|
| What port does FastAPI run on? | 8000 |
| What port does React run on? | 3000 |
| How many detection rules? | 6 |
| Default brute force threshold? | 5 failed logins in 60 seconds |
| How is alert deduplication done? | Query for open alert with same type+IP before creating |
| HTTP status for wrong API key? | 403 Forbidden |
| HTTP status for missing API key? | 401 Unauthorized |
| HTTP status for rate limit exceeded? | 429 Too Many Requests |
| How is IP blocking persisted? | `blocked_ips` table with `status = ACTIVE` |
| Can you unblock an IP? | Yes — soft delete, sets `status = UNBLOCKED`, history kept |
| What prevents SQL injection? | SQLAlchemy parameterized queries |
| What prevents timing attacks? | `hmac.compare_digest` on SHA-256 hashes |

---

## 🚀 Live Demo Script (5 minutes)

Follow this sequence in your interview demo:

1. **Open dashboard** at `http://localhost:3000` — show the overview with stats
2. **Run APT scenario**: `python attack_simulator.py -s apt` in a terminal
3. **Refresh dashboard** — show new alerts appearing, severity donut, timeline
4. **Open Alerts page** — filter for CRITICAL, click an alert to open the modal
5. **Click "Block IP"** — switch to Blocked IPs page, show the record
6. **Ingest another event** from that IP → show "TRAFFIC BLOCKED" flag in Events
7. **Swagger docs** at `http://localhost:8000/docs` — show the API is self-documenting
8. **Test auth**: `curl -H "X-API-Key: wrong" http://localhost:8000/auth/verify` → 403

---

*Mini SIEM Portfolio Project — August 2026*

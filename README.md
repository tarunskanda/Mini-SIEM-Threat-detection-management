# 🛡️ Mini SIEM — Security Information & Event Management Platform

> **Portfolio project** for Cybersecurity / Security Engineer interviews.
> Demonstrates end-to-end SIEM architecture: log ingestion, threat detection, alert management, and IP blocking — all explainable in an interview.

[![Python](https://img.shields.io/badge/Python-3.11+-blue?logo=python)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-green?logo=fastapi)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18+-61DAFB?logo=react)](https://react.dev)
[![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite)](https://sqlite.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

---

## 📸 Dashboard Preview

The dashboard shows real-time metrics, alert feed, severity distribution, timeline, and top suspicious IPs — all auto-refreshing every 30 seconds.

---

## 🗂️ Project Structure

```
mini-siem/
├── backend/                    # FastAPI application
│   ├── main.py                 # App entry point, middleware, routing
│   ├── config.py               # Pydantic settings (reads from .env)
│   ├── database.py             # SQLAlchemy engine + session
│   ├── models.py               # ORM models: Event, Alert, BlockedIP
│   ├── parser.py               # Log line normaliser
│   ├── detection_engine.py     # 6 detection rules
│   ├── alert_manager.py        # Alert creation + deduplication
│   ├── protection.py           # IP block/unblock logic
│   ├── auth.py                 # API key authentication (Phase 9)
│   └── routes/
│       ├── events.py           # POST /logs/raw, GET /events
│       ├── alerts.py           # GET/PATCH /alerts, POST /alerts/{id}/block
│       ├── blocked_ips.py      # GET/POST/DELETE /blocked-ips
│       └── dashboard.py        # GET /dashboard/stats
│
├── frontend/                   # React + Vite dashboard
│   ├── src/
│   │   ├── api.js              # Centralised API client
│   │   ├── App.jsx             # Root shell (routing, header)
│   │   ├── components/
│   │   │   └── Sidebar.jsx     # Navigation with live alert badge
│   │   ├── hooks/
│   │   │   └── useToast.jsx    # Toast notifications
│   │   └── pages/
│   │       ├── Dashboard.jsx   # Main overview page
│   │       ├── Alerts.jsx      # Alert management + modal
│   │       ├── Events.jsx      # Raw event log
│   │       ├── BlockedIPs.jsx  # IP block management
│   │       └── IngestLogs.jsx  # Log ingestion + attack simulator
│   └── vite.config.js          # Vite proxy to FastAPI
│
├── attack_simulator.py         # CLI attack scenario tool (Phase 8)
├── test_phases_456.py          # Integration tests
├── .env.example                # Environment template
└── requirements.txt            # Python dependencies
```

---

## 🚀 Quick Start

### Prerequisites
- Python 3.11+
- Node.js 18+

### 1. Clone and setup

```bash
git clone https://github.com/yourname/mini-siem.git
cd mini-siem

# Create virtual environment
python -m venv venv

# Activate (Windows)
.\venv\Scripts\activate
# Activate (Linux/Mac)
source venv/bin/activate

# Install Python dependencies
pip install -r requirements.txt
```

### 2. Configure environment

```bash
# Copy the template
copy .env.example .env    # Windows
cp .env.example .env      # Linux/Mac

# (Optional) Generate a secure API key
python -c "import secrets; print(secrets.token_hex(32))"
# Paste the output into .env as API_KEY=...
```

### 3. Start the backend

```bash
uvicorn backend.main:app --host 0.0.0.0 --port 8000
# API docs available at: http://localhost:8000/docs
```

### 4. Start the frontend

```bash
cd frontend
npm install
npm run dev
# Dashboard: http://localhost:3000
```

### 5. Populate with demo data

```bash
# From the mini-siem root:
python attack_simulator.py --all      # Run all 6 attack scenarios
python attack_simulator.py --list     # See available scenarios
python attack_simulator.py -s apt     # Run only the APT chain
```

---

## 🏗️ Architecture

```
Browser (React)
    │  HTTP (Vite proxy → localhost:8000)
    ▼
FastAPI (main.py)
    │  Rate Limiting Middleware (200 req/60s per IP)
    │  Security Headers Middleware (X-Frame-Options, CSP, etc.)
    │  CORS Middleware
    ▼
Route Handlers (routes/)
    │  POST /logs/raw ──► parser.py ──► models.Event (SQLite)
    │                                    └──► detection_engine.py
    │                                              └──► alert_manager.py ──► models.Alert
    │  GET  /alerts ─────────────────────────────────────────── models.Alert
    │  POST /blocked-ips ──► protection.py ──► models.BlockedIP
    │  GET  /dashboard/stats ──────────────────────── aggregated SQL queries
    ▼
SQLite Database (database/siem.db)
    ├── events      — all ingested security events
    ├── alerts      — triggered security alerts with lifecycle
    └── blocked_ips — IP block list with soft-delete audit trail
```

### Data Flow (Event → Alert)

```
Raw Log Line
    │
    ▼ parser.py
Parsed Event dict
    │  (event_type, source_ip, username, process, port, timestamp)
    ▼ routes/events.py
Event stored in DB  ──► is_ip_blocked check ──► flag if blocked
    │
    ▼ detection_engine.py  (runs 6 rules in parallel)
Rule match?
    │ YES
    ▼ alert_manager.py
Deduplicate (is there a recent open alert for same type+IP?)
    │ NEW
    ▼
Alert created in DB  ──► severity assigned ──► status = OPEN
```

---

## 🔍 Detection Rules

| Rule | Trigger | Severity | Window |
|------|---------|----------|--------|
| **Brute Force** | ≥5 `LOGIN_FAILED` from same IP | HIGH | 60s |
| **Account Compromise** | Brute force followed by `LOGIN_SUCCESS` | CRITICAL | 60s |
| **Port Scan** | ≥10 unique ports scanned from same IP | HIGH | 60s |
| **Privilege Escalation** | `PRIVILEGE_CHANGE` to admin/root | HIGH | — |
| **Suspicious Process** | Known malware tool names detected | MEDIUM | — |
| **Unusual File Access** | ≥10 `FILE_ACCESS` events from same IP | MEDIUM | 60s |

---

## 🔒 Security Features (Phase 9)

### API Key Authentication
All protected endpoints require an `X-API-Key` header:
```bash
curl -H "X-API-Key: mini-siem-dev-key-change-me" \
     http://localhost:8000/auth/verify
```

Or via query param (less secure, for testing):
```bash
curl "http://localhost:8000/auth/verify?api_key=mini-siem-dev-key-change-me"
```

**How it works:**
- Keys are compared using `hmac.compare_digest` (constant-time comparison) to prevent **timing attacks**
- The key is loaded from `.env`, never hardcoded in source

### Rate Limiting
- 200 requests per 60 seconds per IP address
- Returns `429 Too Many Requests` with `Retry-After: 60` on violation
- Uses a sliding window in-memory store (per-process)

### Security Headers
Every response includes:
```
X-Content-Type-Options: nosniff        # Prevents MIME sniffing
X-Frame-Options: DENY                  # Prevents clickjacking
X-XSS-Protection: 1; mode=block       # XSS filter (legacy browsers)
Referrer-Policy: strict-origin-when-cross-origin
Cache-Control: no-store                # Don't cache sensitive data
```

---

## 🎯 Attack Simulator (Phase 8)

```bash
python attack_simulator.py --list

# Scenarios:
#  brute        Brute Force + Account Compromise (CRITICAL)
#  portscan     Port Scan Detection (HIGH)
#  privilege    Privilege Escalation (HIGH)
#  malware      Suspicious Process / Malware (MEDIUM)
#  fileaccess   Unusual File Access / Exfiltration (MEDIUM)
#  apt          Full APT Multi-Stage Attack Chain (ALL SEVERITIES)

# Run a specific scenario
python attack_simulator.py -s brute

# Run all scenarios
python attack_simulator.py --all
```

### APT Chain (6 Stages)
The `apt` scenario simulates a realistic multi-stage attack:

1. **Reconnaissance** — Port scan to map open services
2. **Initial Access** — SSH brute force
3. **Compromise** — Successful login after brute force
4. **Lateral Movement** — Privilege escalation to root
5. **Persistence** — Deploy malware / backdoor
6. **Exfiltration** — Bulk file access of sensitive data

Each stage fires a different detection rule, producing alerts of multiple severities.

---

## 📡 API Reference

### Events
| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/logs/raw` | Ingest raw log lines |
| `GET`  | `/events` | List events (filter: `event_type`, `source_ip`, `username`, `limit`) |

### Alerts
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET`    | `/alerts` | List alerts (filter: `severity`, `status`, `alert_type`, `source_ip`) |
| `GET`    | `/alerts/{id}` | Get single alert with evidence |
| `PATCH`  | `/alerts/{id}/status` | Update status (`OPEN` → `INVESTIGATING` → `RESOLVED`) |
| `POST`   | `/alerts/{id}/block` | Block the source IP of an alert |
| `GET`    | `/alerts/stats/counts` | Counts by severity and status |

### Blocked IPs
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET`    | `/blocked-ips` | List blocked IPs |
| `POST`   | `/blocked-ips` | Manually block an IP |
| `DELETE` | `/blocked-ips/{ip}` | Unblock an IP (soft-delete, audit trail preserved) |
| `GET`    | `/blocked-ips/check/{ip}` | Check if an IP is currently blocked |

### Dashboard
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/dashboard/stats` | All aggregated metrics in one call |

### Auth & Health
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | Liveness probe + DB status |
| `GET` | `/auth/verify` | Verify API key |

---

## 🧪 Testing

```bash
# Run integration test suite for Phases 4, 5, 6
python test_phases_456.py

# Manual attack simulation
python attack_simulator.py --all
```

---

## 🗣️ Interview Q&A

See [INTERVIEW_PREP.md](INTERVIEW_PREP.md) for 25+ questions with detailed answers covering:
- Architecture decisions
- Detection rule design
- Security features
- Scalability paths
- SQL injection prevention
- Why not Elasticsearch/Kafka

---

## 📦 Tech Stack

| Layer | Technology | Why |
|-------|-----------|-----|
| Backend API | FastAPI | Auto-docs, type-safe, async, fast |
| Database | SQLite | Zero setup, portable, perfect for demos |
| ORM | SQLAlchemy | Prevents SQL injection, clean queries |
| Data Validation | Pydantic | Invalid input rejected before it hits DB |
| Frontend | React + Vite | Fast HMR, component-based, industry standard |
| Styling | Vanilla CSS | Full control, no framework lock-in |
| HTTP Client | httpx | Sync/async, used in simulator |

---

## 🔭 Production Roadmap

| Feature | How you'd do it in prod |
|---------|------------------------|
| Database | Replace SQLite with **PostgreSQL** |
| Event Scale | Add **Kafka** or **Redis Streams** as event queue |
| Search | **Elasticsearch** for full-text log search |
| Auth | JWT (RS256) + **Auth0** or **Keycloak** |
| Rate Limiting | **Redis** sliding window (distributed) |
| IP Blocking | Integrate **iptables / AWS WAF / Cloudflare** |
| Log Agents | **Filebeat / Fluentd** to ship host logs |
| Alerting | **PagerDuty / Opsgenie** webhook integration |
| Deployment | **Docker Compose** or **Kubernetes** |
| Monitoring | **Prometheus + Grafana** for SIEM metrics |

---

## 📄 License

MIT — free to use in your portfolio.

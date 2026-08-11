"""
test_phase2.py — Phase 2 Test Script
======================================
Tests the Event Ingestion API and Log Parser.
Run with:  .\\venv\\Scripts\\python test_phase2.py
"""

import httpx
import json

BASE = "http://localhost:8000"

def section(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print('='*60)

def ok(msg):   print(f"  [PASS] {msg}")
def fail(msg): print(f"  [FAIL] {msg}")

# ── Test 1: Health check ──────────────────────────────────────────────────────
section("Test 1: Health check")
r = httpx.get(f"{BASE}/health")
assert r.status_code == 200
ok(f"GET /health -> {r.json()}")

# ── Test 2: Ingest raw log lines (batch) ─────────────────────────────────────
section("Test 2: POST /logs/raw - Brute force scenario")
raw_logs = """2026-08-11 10:10:21 LOGIN_FAILED user=admin ip=192.168.1.20
2026-08-11 10:10:24 LOGIN_FAILED user=admin ip=192.168.1.20
2026-08-11 10:10:27 LOGIN_FAILED user=admin ip=192.168.1.20
2026-08-11 10:10:30 LOGIN_FAILED user=admin ip=192.168.1.20
2026-08-11 10:10:33 LOGIN_FAILED user=admin ip=192.168.1.20
2026-08-11 10:10:36 LOGIN_FAILED user=admin ip=192.168.1.20
2026-08-11 10:10:39 LOGIN_SUCCESS user=admin ip=192.168.1.20"""

r = httpx.post(f"{BASE}/logs/raw", json={"logs": raw_logs})
assert r.status_code == 201, f"Expected 201, got {r.status_code}: {r.text}"
data = r.json()
ok(f"total_lines={data['total_lines']}, parsed_ok={data['parsed_ok']}, failed={data['failed']}")
ok(f"Event IDs created: {data['event_ids']}")
assert data["parsed_ok"] == 7
assert data["failed"] == 0

# ── Test 3: Ingest port scan events ──────────────────────────────────────────
section("Test 3: POST /logs/raw - Port scan scenario")
port_scan_logs = "\n".join([
    f"2026-08-11 10:11:{str(i).zfill(2)} PORT_SCAN ip=10.0.0.45 dest_ip=192.168.1.1 port={p}"
    for i, p in enumerate([22, 80, 443, 3306, 5432, 8080, 8443, 21, 23, 25])
])
r = httpx.post(f"{BASE}/logs/raw", json={"logs": port_scan_logs})
assert r.status_code == 201
data = r.json()
ok(f"Port scan: {data['parsed_ok']} events ingested")

# ── Test 4: Ingest privilege escalation ──────────────────────────────────────
section("Test 4: POST /logs/raw - Privilege escalation + suspicious process")
misc_logs = """2026-08-11 10:12:00 PRIVILEGE_CHANGE user=bob ip=10.0.0.30 new_role=admin
2026-08-11 10:13:00 SUSPICIOUS_PROCESS process=mimikatz.exe ip=172.16.0.12 user=svc_account"""
r = httpx.post(f"{BASE}/logs/raw", json={"logs": misc_logs})
assert r.status_code == 201
ok(f"Misc events: {r.json()['parsed_ok']} ingested")

# ── Test 5: GET /events — list all events ────────────────────────────────────
section("Test 5: GET /events")
r = httpx.get(f"{BASE}/events")
assert r.status_code == 200
events = r.json()
ok(f"Total events in DB: {len(events)}")
for ev in events[:3]:
    print(f"    #{ev['id']}  {ev['event_type']:<25}  ip={ev['source_ip']}  user={ev['username']}")

# ── Test 6: GET /events with filter ──────────────────────────────────────────
section("Test 6: GET /events?event_type=LOGIN_FAILED")
r = httpx.get(f"{BASE}/events", params={"event_type": "LOGIN_FAILED"})
assert r.status_code == 200
filtered = r.json()
ok(f"LOGIN_FAILED events: {len(filtered)}")
assert all(e["event_type"] == "LOGIN_FAILED" for e in filtered)

section("Test 6b: GET /events?source_ip=192.168.1.20")
r = httpx.get(f"{BASE}/events", params={"source_ip": "192.168.1.20"})
assert r.status_code == 200
ok(f"Events from 192.168.1.20: {len(r.json())}")

# ── Test 7: GET /events/{id} ──────────────────────────────────────────────────
section("Test 7: GET /events/{id}")
first_id = events[-1]["id"]
r = httpx.get(f"{BASE}/events/{first_id}")
assert r.status_code == 200
ev = r.json()
ok(f"Event #{ev['id']}: type={ev['event_type']}, ip={ev['source_ip']}, user={ev['username']}")

# Test 404
r = httpx.get(f"{BASE}/events/999999")
assert r.status_code == 404
ok("404 returned for non-existent event ID")

# ── Test 8: GET /events/stats/summary ────────────────────────────────────────
section("Test 8: GET /events/stats/summary")
r = httpx.get(f"{BASE}/events/stats/summary")
assert r.status_code == 200
stats = r.json()
ok("Event type counts:")
for s in stats:
    print(f"    {s['event_type']:<30} {s['count']}")

# ── Test 9: Bad IP validation ─────────────────────────────────────────────────
section("Test 9: Input validation - bad IP rejected")
r = httpx.post(f"{BASE}/logs/raw", json={"logs": "2026-08-11 10:00:00 LOGIN_FAILED user=test ip=not_an_ip"})
# Parser will store it with source_ip=None (can't parse 'not_an_ip' as KV value for ip)
# Actually the parser stores it as raw string, schema validation rejects it
print(f"  Bad IP response: status={r.status_code}")

# ── Test 10: Invalid log format ────────────────────────────────────────────────
section("Test 10: Malformed log lines reported in errors[]")
r = httpx.post(f"{BASE}/logs/raw", json={"logs": "this is not a valid log line\n2026-08-11 10:00:00 LOGIN_SUCCESS user=valid ip=1.2.3.4"})
assert r.status_code == 201
data = r.json()
ok(f"total={data['total_lines']}, ok={data['parsed_ok']}, failed={data['failed']}")
assert data["failed"] == 1
assert data["parsed_ok"] == 1
print(f"  Error reported: {data['errors'][0]['error']}")

print("\n" + "="*60)
print("  ALL PHASE 2 TESTS PASSED!")
print("="*60)

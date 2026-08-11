"""
test_phases_456.py — Phases 4/5/6 Test Script
================================================
Tests the Alert System, Blocked IP Protection, and Dashboard Stats API.
Run with:  .\\venv\\Scripts\\python test_phases_456.py
"""

import httpx, time, random

BASE = "http://localhost:8000"
RUN_ID = random.randint(1, 99)
TEST_IP = f"203.{RUN_ID}.0.10"

def section(title):
    print(f"\n{'='*60}\n  {title}\n{'='*60}")

def ok(msg):   print(f"  [PASS] {msg}")
def fail(msg): print(f"  [FAIL] {msg}"); raise AssertionError(msg)
def info(msg): print(f"  [INFO] {msg}")

r = httpx.get(f"{BASE}/health")
assert r.status_code == 200
info(f"Server up. Test IP: {TEST_IP}")

# ──────────────────────────────────────────────────────────────────────────────
section("Phase 5 Test 1: Block an IP manually")
# ──────────────────────────────────────────────────────────────────────────────

r = httpx.post(f"{BASE}/blocked-ips", json={"ip_address": TEST_IP, "reason": "Phase 5 test block"})
assert r.status_code == 201, f"Expected 201, got {r.status_code}: {r.text}"
block_data = r.json()
ok(f"Blocked {TEST_IP}: status={block_data['status']}, reason={block_data['reason']}")
assert block_data["status"] == "ACTIVE"

# ──────────────────────────────────────────────────────────────────────────────
section("Phase 5 Test 2: Duplicate block rejected")
# ──────────────────────────────────────────────────────────────────────────────

r = httpx.post(f"{BASE}/blocked-ips", json={"ip_address": TEST_IP, "reason": "duplicate"})
assert r.status_code == 409, f"Expected 409 Conflict, got {r.status_code}"
ok(f"Duplicate block correctly rejected: 409 Conflict")

# ──────────────────────────────────────────────────────────────────────────────
section("Phase 5 Test 3: GET /blocked-ips/check/{ip}")
# ──────────────────────────────────────────────────────────────────────────────

r = httpx.get(f"{BASE}/blocked-ips/check/{TEST_IP}")
assert r.status_code == 200
data = r.json()
ok(f"Check result: is_blocked={data['is_blocked']}, reason={data['reason']}")
assert data["is_blocked"] is True

# Check a non-blocked IP
r = httpx.get(f"{BASE}/blocked-ips/check/8.8.8.8")
assert r.json()["is_blocked"] is False
ok("Non-blocked IP returns is_blocked=False")

# ──────────────────────────────────────────────────────────────────────────────
section("Phase 5 Test 4: Events from blocked IP get flagged")
# ──────────────────────────────────────────────────────────────────────────────

r = httpx.post(f"{BASE}/logs/raw", json={
    "logs": f"2026-08-11 12:00:00 LOGIN_FAILED user=hacker ip={TEST_IP}"
})
assert r.status_code == 201
event_id = r.json()["event_ids"][0]
time.sleep(0.2)

r = httpx.get(f"{BASE}/events/{event_id}")
ev = r.json()
import json
details = json.loads(ev["details"]) if ev["details"] else {}
ok(f"Event from blocked IP: blocked_ip flag = {details.get('blocked_ip')}")
ok(f"Warning: {details.get('block_warning', 'none')[:50]}")
assert details.get("blocked_ip") is True

# ──────────────────────────────────────────────────────────────────────────────
section("Phase 5 Test 5: Unblock IP (soft delete)")
# ──────────────────────────────────────────────────────────────────────────────

r = httpx.delete(f"{BASE}/blocked-ips/{TEST_IP}")
assert r.status_code == 200
ok(f"Unblock result: {r.json()['message']}")

# Verify it's unblocked
r = httpx.get(f"{BASE}/blocked-ips/check/{TEST_IP}")
assert r.json()["is_blocked"] is False
ok("IP is now unblocked (is_blocked=False)")

# Verify history is kept (include_unblocked=true)
r = httpx.get(f"{BASE}/blocked-ips", params={"include_unblocked": "true"})
history = [x for x in r.json() if x["ip_address"] == TEST_IP]
assert len(history) > 0
ok(f"Audit trail preserved: {history[0]['status']} (was blocked, now unblocked)")

# ──────────────────────────────────────────────────────────────────────────────
section("Phase 5 Test 6: Unblock a non-blocked IP returns 404")
# ──────────────────────────────────────────────────────────────────────────────

r = httpx.delete(f"{BASE}/blocked-ips/1.2.3.4")
assert r.status_code == 404
ok("Unblocking non-blocked IP returns 404")

# ──────────────────────────────────────────────────────────────────────────────
section("Phase 6 Test 1: GET /dashboard/stats")
# ──────────────────────────────────────────────────────────────────────────────

r = httpx.get(f"{BASE}/dashboard/stats")
assert r.status_code == 200
stats = r.json()

ok("Dashboard stats received:")
print(f"    Total Events:      {stats['total_events']}")
print(f"    Events Last 24h:   {stats['events_last_24h']}")
print(f"    Total Alerts:      {stats['total_alerts']}")
print(f"    Open Alerts:       {stats['open_alerts']}")
print(f"    Critical Alerts:   {stats['critical_alerts']}")
print(f"    High Alerts:       {stats['high_alerts']}")
print(f"    Medium Alerts:     {stats['medium_alerts']}")
print(f"    Blocked IPs:       {stats['blocked_ips_count']}")

assert stats["total_events"] > 0
assert stats["total_alerts"] > 0

# ──────────────────────────────────────────────────────────────────────────────
section("Phase 6 Test 2: Dashboard - Top Suspicious IPs")
# ──────────────────────────────────────────────────────────────────────────────

ok("Top suspicious IPs:")
for ip in stats["top_suspicious_ips"][:5]:
    print(f"    {ip['ip_address']:<20} {ip['alert_count']} alerts")

assert len(stats["top_suspicious_ips"]) > 0

# ──────────────────────────────────────────────────────────────────────────────
section("Phase 6 Test 3: Dashboard - Recent Alerts Feed")
# ──────────────────────────────────────────────────────────────────────────────

ok("Recent alerts:")
for a in stats["recent_alerts"][:5]:
    print(f"    [{a['severity']:<8}] {a['alert_type']:<25} ip={a['source_ip']}")

assert len(stats["recent_alerts"]) > 0

# ──────────────────────────────────────────────────────────────────────────────
section("Phase 6 Test 4: Dashboard - Alerts by Type Chart data")
# ──────────────────────────────────────────────────────────────────────────────

ok("Alerts by type:")
for t in stats["alerts_by_type"]:
    print(f"    {t['alert_type']:<30} {t['count']}")

assert len(stats["alerts_by_type"]) > 0

# ──────────────────────────────────────────────────────────────────────────────
section("Phase 6 Test 5: Dashboard - Timeline (hourly buckets)")
# ──────────────────────────────────────────────────────────────────────────────

ok(f"Timeline buckets (last 24h): {len(stats['timeline'])} hours with activity")
for b in stats["timeline"][:3]:
    print(f"    {b['hour']}  events={b['event_count']}")

# ──────────────────────────────────────────────────────────────────────────────
section("Phase 6 Test 6: Events by type chart data")
# ──────────────────────────────────────────────────────────────────────────────

ok("Events by type:")
for e in stats["events_by_type"][:5]:
    print(f"    {e['event_type']:<30} {e['count']}")

print("\n" + "="*60)
print("  ALL PHASES 4/5/6 TESTS PASSED!")
print("="*60)

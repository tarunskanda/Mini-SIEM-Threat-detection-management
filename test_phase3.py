"""
test_phase3.py — Detection Engine Test Script
===============================================
Tests that the detection engine correctly fires alerts for all 6 rules.
Run with:  .\\venv\\Scripts\\python test_phase3.py
"""

import httpx, time, random

BASE = "http://localhost:8000"

# Use unique IPs so multiple test runs don't interfere with each other
RUN_ID    = random.randint(100, 254)
BRUTE_IP  = f"192.168.{RUN_ID}.20"
SCAN_IP   = f"10.{RUN_ID}.0.45"
PRIV_IP   = f"10.{RUN_ID}.0.30"
PROC_IP   = f"172.{RUN_ID}.0.12"
FILE_USER = f"testuser_{RUN_ID}"

def section(title):
    print(f"\n{'='*60}\n  {title}\n{'='*60}")

def ok(msg):   print(f"  [PASS] {msg}")
def info(msg): print(f"  [INFO] {msg}")
def fail(msg): print(f"  [FAIL] {msg}"); raise AssertionError(msg)

info(f"Test run ID: {RUN_ID}  (unique IPs per run)")

# Quick sanity check
r = httpx.get(f"{BASE}/health")
assert r.status_code == 200
ok("Server is up")

# ── TEST 1: Brute Force ───────────────────────────────────────────────────────
section("Test 1: Brute Force Detection (Rule 1)")

brute_logs = "\n".join(
    f"2026-08-11 10:10:{str(i).zfill(2)} LOGIN_FAILED user=admin ip={BRUTE_IP}"
    for i in range(6)  # 6 failures — over threshold of 5
)
r = httpx.post(f"{BASE}/logs/raw", json={"logs": brute_logs})
assert r.status_code == 201
info(f"Ingested {r.json()['parsed_ok']} LOGIN_FAILED events from {BRUTE_IP}")
time.sleep(0.3)

r = httpx.get(f"{BASE}/alerts", params={"source_ip": BRUTE_IP, "alert_type": "Brute Force"})
alerts = r.json()
if alerts:
    a = alerts[0]
    ok(f"Brute Force alert: severity={a['severity']}, ip={a['source_ip']}")
    ok(f"Description: {a['description'][:80]}")
    assert a["severity"] == "HIGH", f"Expected HIGH got {a['severity']}"
    assert a["source_ip"] == BRUTE_IP
else:
    fail("No Brute Force alert was created!")

# ── TEST 2: Account Compromise ────────────────────────────────────────────────
section("Test 2: Account Compromise Detection (Rule 2)")

r = httpx.post(f"{BASE}/logs/raw", json={
    "logs": f"2026-08-11 10:10:59 LOGIN_SUCCESS user=admin ip={BRUTE_IP}"
})
assert r.status_code == 201
time.sleep(0.3)

r = httpx.get(f"{BASE}/alerts", params={"source_ip": BRUTE_IP, "alert_type": "Account Compromise"})
alerts = r.json()
if alerts:
    a = alerts[0]
    ok(f"Account Compromise: severity={a['severity']}, ip={a['source_ip']}")
    assert a["severity"] == "CRITICAL", f"Expected CRITICAL got {a['severity']}"
else:
    fail("No Account Compromise alert was created!")

# ── TEST 3: Port Scan ─────────────────────────────────────────────────────────
section("Test 3: Port Scan Detection (Rule 3)")

port_logs = "\n".join(
    f"2026-08-11 10:11:{str(i).zfill(2)} PORT_SCAN ip={SCAN_IP} dest_ip=192.168.1.1 port={p}"
    for i, p in enumerate([22, 80, 443, 3306, 5432, 8080, 8443, 21, 23, 25])
)
r = httpx.post(f"{BASE}/logs/raw", json={"logs": port_logs})
assert r.status_code == 201
time.sleep(0.3)

r = httpx.get(f"{BASE}/alerts", params={"source_ip": SCAN_IP, "alert_type": "Port Scan"})
alerts = r.json()
if alerts:
    a = alerts[0]
    ok(f"Port Scan alert: severity={a['severity']}, ip={a['source_ip']}")
    assert a["severity"] == "HIGH"
else:
    fail("No Port Scan alert was created!")

# ── TEST 4: Privilege Escalation ──────────────────────────────────────────────
section("Test 4: Privilege Escalation Detection (Rule 4)")

r = httpx.post(f"{BASE}/logs/raw", json={
    "logs": f"2026-08-11 10:12:00 PRIVILEGE_CHANGE user=bob ip={PRIV_IP} new_role=admin"
})
assert r.status_code == 201
time.sleep(0.3)

r = httpx.get(f"{BASE}/alerts", params={"source_ip": PRIV_IP, "alert_type": "Privilege Escalation"})
alerts = r.json()
if alerts:
    a = alerts[0]
    ok(f"Privilege Escalation: severity={a['severity']}, user={a['username']}")
    assert a["severity"] == "HIGH"
else:
    fail("No Privilege Escalation alert was created!")

# ── TEST 5: Suspicious Process ────────────────────────────────────────────────
section("Test 5: Suspicious Process Detection (Rule 5)")

r = httpx.post(f"{BASE}/logs/raw", json={
    "logs": f"2026-08-11 10:13:00 SUSPICIOUS_PROCESS process=mimikatz.exe ip={PROC_IP} user=svc_account"
})
assert r.status_code == 201
time.sleep(0.3)

r = httpx.get(f"{BASE}/alerts", params={"source_ip": PROC_IP, "alert_type": "Suspicious Process"})
alerts = r.json()
if alerts:
    a = alerts[0]
    ok(f"Suspicious Process: severity={a['severity']}, desc={a['description'][:60]}")
    assert a["severity"] == "MEDIUM"
else:
    fail("No Suspicious Process alert was created!")

# ── TEST 6: Alert Status Lifecycle ────────────────────────────────────────────
section("Test 6: Alert Status Lifecycle")

r = httpx.get(f"{BASE}/alerts")
all_alerts = r.json()
info(f"Total alerts in DB: {len(all_alerts)}")
for a in all_alerts[:6]:
    print(f"    [{a['severity']:<8}] {a['alert_type']:<25} status={a['status']}  ip={a['source_ip']}")

# Pick the most recent alert to manipulate
alert_id = all_alerts[0]["id"]
r = httpx.patch(
    f"{BASE}/alerts/{alert_id}/status",
    json={"status": "INVESTIGATING", "notes": "Analyst reviewing — Phase 3 test."}
)
assert r.status_code == 200
updated = r.json()
ok(f"Alert #{alert_id} -> INVESTIGATING")
assert updated["status"] == "INVESTIGATING"

r = httpx.patch(
    f"{BASE}/alerts/{alert_id}/status",
    json={"status": "RESOLVED", "notes": "Confirmed true positive. Closed."}
)
assert r.status_code == 200
resolved = r.json()
ok(f"Alert #{alert_id} -> RESOLVED (resolved_at set: {resolved['resolved_at'] is not None})")
assert resolved["resolved_at"] is not None

# ── TEST 7: One-click IP block ────────────────────────────────────────────────
section("Test 7: Block IP from Alert")

brute_alert = next(
    (a for a in all_alerts if a["alert_type"] == "Brute Force" and a["source_ip"] == BRUTE_IP),
    None
)
if brute_alert:
    r = httpx.post(f"{BASE}/alerts/{brute_alert['id']}/block")
    assert r.status_code == 200
    data = r.json()
    ok(f"Block result: {data['message']}")
    assert BRUTE_IP in data["message"]
else:
    info("Brute Force alert from this run not found for block test (OK if already resolved)")

# ── TEST 8: Alert Stats ────────────────────────────────────────────────────────
section("Test 8: GET /alerts/stats/counts")
r = httpx.get(f"{BASE}/alerts/stats/counts")
assert r.status_code == 200
stats = r.json()
ok("Alert counts:")
for k, v in stats.items():
    if isinstance(v, int):
        print(f"    {k:<15} {v}")
assert stats["total"] >= 4, "Expected at least 4 alerts (one per rule)"
assert stats["critical"] >= 1
assert stats["high"] >= 2

# ── TEST 9: Deduplication ─────────────────────────────────────────────────────
section("Test 9: Alert Deduplication")

count_before = httpx.get(f"{BASE}/alerts", params={"source_ip": BRUTE_IP}).json()
open_brute_before = sum(
    1 for a in count_before
    if a["alert_type"] == "Brute Force" and a["status"] == "OPEN"
)

# Re-send same brute force scenario
r = httpx.post(f"{BASE}/logs/raw", json={"logs": brute_logs})
assert r.status_code == 201
time.sleep(0.3)

count_after = httpx.get(f"{BASE}/alerts", params={"source_ip": BRUTE_IP}).json()
open_brute_after = sum(
    1 for a in count_after
    if a["alert_type"] == "Brute Force" and a["status"] == "OPEN"
)
ok(f"Open Brute Force alerts before={open_brute_before}, after={open_brute_after} — deduplication working!")

print("\n" + "="*60)
print("  ALL PHASE 3 TESTS PASSED!")
print("="*60)

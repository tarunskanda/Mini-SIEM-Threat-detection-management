"""
attack_simulator.py — Mini SIEM Attack Scenario CLI
=====================================================
Simulates realistic multi-stage attacks against the running SIEM backend.
Each scenario injects log events that trigger detection rules.

Usage:
    python attack_simulator.py                  # Run all scenarios
    python attack_simulator.py --scenario brute # Run one scenario
    python attack_simulator.py --list           # List available scenarios
    python attack_simulator.py --url http://... # Target a different server

Available scenarios:
  brute         - Brute force + account compromise (CRITICAL)
  portscan      - Systematic port scan (HIGH)
  privilege     - Privilege escalation (HIGH)
  malware       - Suspicious process execution (MEDIUM)
  fileaccess    - Unusual bulk file access (MEDIUM)
  apt           - Full APT chain: recon -> compromise -> persistence -> exfil

Interview tip:
  "The attack simulator demonstrates end-to-end SIEM coverage. I can show
   an interviewer exactly how each rule fires by running a specific scenario
   and watching the alert appear in the dashboard in real time."
"""

import argparse
import httpx
import time
import random
from datetime import datetime, timezone

BASE_URL = "http://localhost:8000"

# ── ANSI Colors ───────────────────────────────────────────────────────────────
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

def header(msg):
    print(f"\n{BOLD}{CYAN}{'='*60}{RESET}")
    print(f"{BOLD}{CYAN}  {msg}{RESET}")
    print(f"{BOLD}{CYAN}{'='*60}{RESET}")

def step(msg):     print(f"  {CYAN}[*]{RESET} {msg}")
def success(msg):  print(f"  {GREEN}[+]{RESET} {msg}")
def warn(msg):     print(f"  {YELLOW}[!]{RESET} {msg}")
def err(msg):      print(f"  {RED}[-]{RESET} {msg}")

def now_ts():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

def ingest(client, logs_text: str) -> dict:
    r = client.post("/logs/raw", json={"logs": logs_text})
    if r.status_code == 201:
        d = r.json()
        success(f"Ingested {d['parsed_ok']} events -> event IDs: {d['event_ids'][:3]}...")
        return d
    else:
        err(f"Ingest failed: {r.status_code} {r.text[:80]}")
        return {}

def check_alerts(client, source_ip: str, alert_type: str) -> list:
    r = client.get("/alerts", params={"source_ip": source_ip, "alert_type": alert_type})
    return r.json() if r.is_success else []

def sleep(secs: float, reason: str = ""):
    if reason:
        step(f"Waiting {secs}s {reason}...")
    time.sleep(secs)


# ── SCENARIO 1: Brute Force + Account Compromise ──────────────────────────────

def scenario_brute_force(client):
    header("SCENARIO 1: Brute Force + Account Compromise")
    ip = f"10.{random.randint(10,99)}.{random.randint(1,254)}.{random.randint(1,254)}"
    user = random.choice(["admin", "root", "administrator", "sysadmin"])
    step(f"Attacker IP: {ip}  Target user: {user}")

    # Phase 1: Failed attempts (threshold = 5)
    step("Phase 1 — Sending 7 failed login attempts (over brute force threshold)...")
    logs = "\n".join(
        f"{now_ts()} LOGIN_FAILED user={user} ip={ip}"
        for _ in range(7)
    )
    ingest(client, logs)
    sleep(0.5)

    alerts = check_alerts(client, ip, "Brute Force")
    if alerts:
        a = alerts[0]
        success(f"BRUTE FORCE ALERT TRIGGERED! severity={a['severity']} id=#{a['id']}")
    else:
        warn("Brute Force alert not found (may already exist for this IP)")

    # Phase 2: Successful login = Account Compromise
    step("Phase 2 — Sending successful login after brute force (Account Compromise)...")
    sleep(0.3)
    ingest(client, f"{now_ts()} LOGIN_SUCCESS user={user} ip={ip}")
    sleep(0.5)

    alerts = check_alerts(client, ip, "Account Compromise")
    if alerts:
        a = alerts[0]
        success(f"ACCOUNT COMPROMISE ALERT! severity={a['severity']} (CRITICAL) id=#{a['id']}")
    else:
        warn("Account Compromise alert not found")

    return ip


# ── SCENARIO 2: Port Scan ─────────────────────────────────────────────────────

def scenario_port_scan(client):
    header("SCENARIO 2: Systematic Port Scan")
    ip = f"172.{random.randint(16,31)}.{random.randint(0,255)}.{random.randint(1,254)}"
    target = "192.168.1.1"
    ports  = [21, 22, 23, 25, 53, 80, 443, 445, 1433, 3306, 3389, 5432, 8080, 8443]

    step(f"Scanner IP: {ip}  Target: {target}  Ports: {len(ports)}")
    step(f"Phase 1 — Scanning {len(ports)} ports (threshold = 10)...")

    logs = "\n".join(
        f"{now_ts()} PORT_SCAN ip={ip} dest_ip={target} port={p}"
        for p in ports
    )
    ingest(client, logs)
    sleep(0.5)

    alerts = check_alerts(client, ip, "Port Scan")
    if alerts:
        a = alerts[0]
        success(f"PORT SCAN ALERT! severity={a['severity']} id=#{a['id']}")
        success(f"  Description: {a['description'][:70]}")
    else:
        warn("Port Scan alert not found")

    return ip


# ── SCENARIO 3: Privilege Escalation ─────────────────────────────────────────

def scenario_privilege_escalation(client):
    header("SCENARIO 3: Insider Threat — Privilege Escalation")
    ip   = f"10.0.{random.randint(1,10)}.{random.randint(50,100)}"
    user = random.choice(["jsmith", "mwilliams", "contractor1", "intern_dev"])

    step(f"Insider IP: {ip}  User: {user}")
    step(f"Sending PRIVILEGE_CHANGE to admin role...")

    ingest(client, f"{now_ts()} PRIVILEGE_CHANGE user={user} ip={ip} new_role=admin")
    sleep(0.5)

    alerts = check_alerts(client, ip, "Privilege Escalation")
    if alerts:
        a = alerts[0]
        success(f"PRIVILEGE ESCALATION ALERT! severity={a['severity']} user={a['username']}")
    else:
        warn("Privilege Escalation alert not found")

    return ip


# ── SCENARIO 4: Malware / Suspicious Process ──────────────────────────────────

def scenario_malware(client):
    header("SCENARIO 4: Malware Detection — Suspicious Process")
    ip = f"192.168.{random.randint(1,10)}.{random.randint(10,200)}"
    processes = [
        ("mimikatz.exe",     "Credential dumping tool"),
        ("psexec.exe",       "Lateral movement tool"),
        ("meterpreter.exe",  "Metasploit payload"),
        ("cobalt_strike.exe","C2 framework"),
    ]
    proc, desc = random.choice(processes)

    step(f"Endpoint IP: {ip}  Process: {proc} ({desc})")

    ingest(client, f"{now_ts()} SUSPICIOUS_PROCESS process={proc} ip={ip} user=svc_account")
    sleep(0.5)

    alerts = check_alerts(client, ip, "Suspicious Process")
    if alerts:
        a = alerts[0]
        success(f"SUSPICIOUS PROCESS ALERT! severity={a['severity']} process={proc}")
    else:
        warn("Suspicious Process alert not found")

    return ip


# ── SCENARIO 5: Unusual File Access ──────────────────────────────────────────

def scenario_file_access(client):
    header("SCENARIO 5: Data Exfiltration — Unusual File Access")
    ip   = f"10.10.{random.randint(1,5)}.{random.randint(1,50)}"
    user = random.choice(["data_analyst", "hr_manager", "finance_user"])

    step(f"Insider IP: {ip}  User: {user}")
    step(f"Sending 15 rapid FILE_ACCESS events (threshold = 10)...")

    sensitive_files = [
        "salary_data.xlsx", "employee_records.csv", "contracts_2026.pdf",
        "customer_db_export.csv", "trade_secrets.docx", "auth_tokens.txt",
        "aws_credentials.json", "vpn_config.ovpn", "source_code.zip",
        "quarterly_report.xlsx", "board_minutes.docx", "m_and_a_data.pdf",
        "user_passwords.txt", "private_keys.pem", "financial_model.xlsm",
    ]
    logs = "\n".join(
        f"{now_ts()} FILE_ACCESS user={user} ip={ip} file={f}"
        for f in sensitive_files
    )
    ingest(client, logs)
    sleep(0.5)

    alerts = check_alerts(client, ip, "Unusual File Access")
    if alerts:
        a = alerts[0]
        success(f"UNUSUAL FILE ACCESS ALERT! severity={a['severity']} user={a['username']}")
    else:
        warn("File Access alert not found")

    return ip


# ── SCENARIO 6: Full APT Chain ────────────────────────────────────────────────

def scenario_apt_chain(client):
    """
    Advanced Persistent Threat (APT) — multi-stage attack chain:
    1. Reconnaissance: Port scan the network
    2. Initial Access: Brute force SSH
    3. Compromise: Successful SSH login
    4. Lateral Movement: Privilege escalation
    5. Persistence: Deploy malware
    6. Exfiltration: Bulk file access
    """
    header("SCENARIO 6: Full APT Attack Chain (Multi-Stage)")
    attacker_ip  = f"185.{random.randint(100,200)}.{random.randint(1,254)}.{random.randint(1,254)}"
    compromised_ip = f"10.0.1.{random.randint(10,50)}"
    user = "sysadmin"

    warn(f"Simulating Advanced Persistent Threat (APT) attack...")
    warn(f"Attacker:    {attacker_ip}")
    warn(f"Compromised: {compromised_ip}")

    # Stage 1: Reconnaissance
    step(f"\n  Stage 1/6 -- Reconnaissance (Port Scan)...")
    ports = [22, 80, 443, 3306, 3389, 8080, 21, 25, 53, 445, 5432, 6379]
    ingest(client, "\n".join(
        f"{now_ts()} PORT_SCAN ip={attacker_ip} dest_ip={compromised_ip} port={p}"
        for p in ports
    ))
    sleep(1.0)

    # Stage 2: Brute Force
    step(f"\n  Stage 2/6 -- Initial Access (SSH Brute Force)...")
    ingest(client, "\n".join(
        f"{now_ts()} LOGIN_FAILED user={user} ip={attacker_ip}" for _ in range(8)
    ))
    sleep(1.0)

    # Stage 3: Compromise
    step(f"\n  Stage 3/6 -- Successful Compromise...")
    ingest(client, f"{now_ts()} LOGIN_SUCCESS user={user} ip={attacker_ip}")
    sleep(1.0)

    # Stage 4: Privilege escalation from compromised host
    step(f"\n  Stage 4/6 -- Lateral Movement (Privilege Escalation)...")
    ingest(client, f"{now_ts()} PRIVILEGE_CHANGE user={user} ip={compromised_ip} new_role=root")
    sleep(1.0)

    # Stage 5: Deploy malware
    step(f"\n  Stage 5/6 -- Persistence (Malware Deployment)...")
    ingest(client, f"{now_ts()} SUSPICIOUS_PROCESS process=backdoor.py ip={compromised_ip} user=root")
    sleep(1.0)

    # Stage 6: Exfiltration
    step(f"\n  Stage 6/6 -- Exfiltration (Bulk File Access)...")
    files = ["customer_data.csv","api_keys.json","db_backup.sql",
             "ssh_keys.tar.gz","config_prod.env","secrets.yml",
             "employees.xlsx","financials_2026.pdf","codebase.zip",
             "aws_creds.json","admin_passwords.txt"]
    ingest(client, "\n".join(
        f"{now_ts()} FILE_ACCESS user=root ip={compromised_ip} file={f}"
        for f in files
    ))
    sleep(1.0)

    # Summary
    header("APT Chain Complete — Checking All Triggered Alerts")
    r = client.get("/alerts", params={"limit": 20})
    if r.status_code == 200:
        alerts = r.json()
        recent_5 = alerts[:5]
        for a in recent_5:
            sev_color = RED if a["severity"] in ("CRITICAL","HIGH") else YELLOW
            print(f"    {sev_color}[{a['severity']:<8}]{RESET} {a['alert_type']:<25} ip={a['source_ip']}")

    r2 = client.get("/alerts/stats/counts")
    if r2.status_code == 200:
        counts = r2.json()
        success(f"Total alerts in DB: {counts['total']}  Critical: {counts['critical']}  High: {counts['high']}")

    return attacker_ip


# ── Scenario Registry ─────────────────────────────────────────────────────────
SCENARIOS = {
    "brute":     (scenario_brute_force,        "Brute Force + Account Compromise (CRITICAL)"),
    "portscan":  (scenario_port_scan,           "Port Scan Detection (HIGH)"),
    "privilege": (scenario_privilege_escalation,"Privilege Escalation (HIGH)"),
    "malware":   (scenario_malware,             "Suspicious Process / Malware (MEDIUM)"),
    "fileaccess":(scenario_file_access,         "Unusual File Access / Exfiltration (MEDIUM)"),
    "apt":       (scenario_apt_chain,           "Full APT Multi-Stage Attack Chain (ALL SEVERITIES)"),
}


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Mini SIEM Attack Simulator — injects attack scenarios into the SIEM",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--scenario", "-s", choices=list(SCENARIOS.keys()),
                        help="Run a specific scenario")
    parser.add_argument("--list", "-l", action="store_true",
                        help="List all available scenarios")
    parser.add_argument("--url", default=BASE_URL,
                        help=f"SIEM backend URL (default: {BASE_URL})")
    parser.add_argument("--all", "-a", action="store_true",
                        help="Run all scenarios sequentially")
    args = parser.parse_args()

    if args.list:
        print(f"\n{BOLD}Available attack scenarios:{RESET}")
        for key, (_, desc) in SCENARIOS.items():
            print(f"  {CYAN}{key:<12}{RESET} {desc}")
        return

    # Verify server is up
    try:
        r = httpx.get(f"{args.url}/health", timeout=5)
        r.raise_for_status()
        success(f"Connected to SIEM backend at {args.url}")
    except Exception as e:
        err(f"Cannot reach SIEM backend at {args.url}: {e}")
        err("Make sure the FastAPI server is running (uvicorn backend.main:app --port 8000)")
        return

    with httpx.Client(base_url=args.url) as client:
        if args.scenario:
            fn, desc = SCENARIOS[args.scenario]
            step(f"Running scenario: {desc}")
            fn(client)
        elif args.all:
            step("Running ALL attack scenarios...")
            for key, (fn, desc) in SCENARIOS.items():
                if key == "apt":
                    continue  # Run APT last
                fn(client)
                sleep(1.0)
            scenario_apt_chain(client)
        else:
            # Interactive menu
            print(f"\n{BOLD}{CYAN}Mini SIEM Attack Simulator{RESET}")
            print("─" * 40)
            for i, (key, (_, desc)) in enumerate(SCENARIOS.items(), 1):
                print(f"  {i}. {CYAN}{key:<12}{RESET} {desc}")
            print(f"  {len(SCENARIOS)+1}. {CYAN}all{RESET}          Run all scenarios")
            print()

            try:
                choice = input("Select scenario (1-7): ").strip()
                keys = list(SCENARIOS.keys())
                if choice == str(len(SCENARIOS)+1) or choice.lower() == "all":
                    for key, (fn, _) in SCENARIOS.items():
                        fn(client)
                        sleep(1.0)
                elif choice.isdigit() and 1 <= int(choice) <= len(keys):
                    key = keys[int(choice)-1]
                    fn, desc = SCENARIOS[key]
                    fn(client)
                else:
                    err(f"Invalid choice: {choice}")
            except (KeyboardInterrupt, EOFError):
                print("\nAborted.")

    print(f"\n{BOLD}Dashboard: http://localhost:3000{RESET}")
    print(f"{BOLD}API Docs:  http://localhost:8000/docs{RESET}\n")


if __name__ == "__main__":
    main()

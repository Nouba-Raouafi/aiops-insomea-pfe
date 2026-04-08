"""
Step 1 — Synthetic Data Generator (UPGRADED v2)
Now includes: IP addresses, geolocation, domain signals
Nouba — ESPRIT / Insomea PFE 2026
"""

import pandas as pd
import numpy as np
import os, random
from datetime import datetime, timedelta

random.seed(42)
np.random.seed(42)

os.makedirs("data", exist_ok=True)

# ─── User profiles ────────────────────────────────────────────────────────────
USERS = {
    "nouba@insomea.com": {
        "avg_hour": 9.0, "std_hour": 0.5,
        "country": "Tunisia", "auth": "mfa",
        "avg_resources": 2.5, "std_resources": 0.8,
        "known_ips": ["10.0.1.101", "10.0.1.102"],
        "workstation": "WS-NOUBA01",
        "domain_groups": ["Finance", "Users"],
        "normal_processes": ["chrome.exe", "outlook.exe", "excel.exe"]
    },
    "ahmed@insomea.com": {
        "avg_hour": 8.0, "std_hour": 0.6,
        "country": "Tunisia", "auth": "mfa",
        "avg_resources": 4.5, "std_resources": 1.2,
        "known_ips": ["10.0.1.201", "10.0.1.202"],
        "workstation": "WS-AHMED01",
        "domain_groups": ["IT", "Users"],
        "normal_processes": ["chrome.exe", "powershell.exe", "vscode.exe"]
    },
    "karim@insomea.com": {
        "avg_hour": 7.5, "std_hour": 0.6,
        "country": "Tunisia", "auth": "mfa",
        "avg_resources": 7.0, "std_resources": 1.5,
        "known_ips": ["10.0.1.301", "10.0.1.302"],
        "workstation": "WS-KARIM01",
        "domain_groups": ["Network", "Users"],
        "normal_processes": ["chrome.exe", "putty.exe", "wireshark.exe"]
    },
    "lina@insomea.com": {
        "avg_hour": 9.5, "std_hour": 0.8,
        "country": "Tunisia", "auth": "password",
        "avg_resources": 3.0, "std_resources": 0.9,
        "known_ips": ["10.0.1.401", "10.0.1.402"],
        "workstation": "WS-LINA01",
        "domain_groups": ["HR", "Users"],
        "normal_processes": ["chrome.exe", "outlook.exe", "word.exe"]
    },
    "sarra@insomea.com": {
        "avg_hour": 9.0, "std_hour": 1.2,
        "country": "Tunisia", "auth": "sso",
        "avg_resources": 1.5, "std_resources": 0.6,
        "known_ips": ["10.0.1.501", "10.0.1.502"],
        "workstation": "WS-SARRA01",
        "domain_groups": ["Management", "Users"],
        "normal_processes": ["chrome.exe", "outlook.exe", "teams.exe"]
    }
}

# ─── IP reputation database ───────────────────────────────────────────────────
IP_REPUTATION = {
    "185.234.72.19":  {"score": 95, "type": "C2",      "blacklisted": True},
    "45.77.65.211":   {"score": 88, "type": "exfil",   "blacklisted": True},
    "194.165.16.72":  {"score": 72, "type": "botnet",  "blacklisted": True},
    "91.108.4.100":   {"score": 80, "type": "tor_exit","blacklisted": True},
    "104.218.63.72":  {"score": 45, "type": "vpn",     "blacklisted": False},
    "185.220.101.45": {"score": 50, "type": "vpn",     "blacklisted": False},
}

COUNTRY_IP_PREFIXES = {
    "Tunisia":     ["10.0.1.", "197.0.2.", "196.203."],
    "Russia":      ["185.234.72.", "194.165.16.", "91.108.4."],
    "France":      ["92.184.64.", "77.158.32.", "82.64."],
    "Netherlands": ["45.77.65.", "89.149.32."],
    "Ukraine":     ["194.165.16.", "91.196."],
}

def get_ip(country, known_ips):
    if random.random() < 0.85:
        return random.choice(known_ips)
    prefix = random.choice(COUNTRY_IP_PREFIXES.get(country, ["10.0.1."]))
    return prefix + str(random.randint(1, 254))

def get_reputation(ip):
    if ip in IP_REPUTATION:
        return IP_REPUTATION[ip]
    if any(ip.startswith(p) for p in ["10.", "192.168.", "172."]):
        return {"score": 0, "type": "internal", "blacklisted": False}
    return {"score": random.randint(0, 15), "type": "clean", "blacklisted": False}

# ─── Generate 30-day baseline ─────────────────────────────────────────────────
def generate_baseline(days=30):
    records = []
    base_date = datetime(2026, 1, 1)

    for day in range(days):
        date = base_date + timedelta(days=day)
        is_weekend = date.weekday() >= 5

        for user, p in USERS.items():
            if is_weekend and random.random() < 0.92:
                continue

            hour = float(np.clip(np.random.normal(p["avg_hour"], p["std_hour"]), 6, 20))
            ip   = get_ip(p["country"], p["known_ips"])
            rep  = get_reputation(ip)
            res  = max(1, int(np.random.normal(p["avg_resources"], p["std_resources"])))

            records.append({
                "timestamp":            (date.replace(hour=int(hour), minute=random.randint(0,59))).isoformat(),
                "user":                 user,
                "hour":                 round(hour, 2),
                "country":              p["country"],
                "auth_method":          p["auth"],
                "resources_accessed":   res,
                "ip_address":           ip,
                "ip_reputation_score":  rep["score"],
                "ip_type":              rep["type"],
                "ip_blacklisted":       rep["blacklisted"],
                "workstation":          p["workstation"],
                "domain_groups":        ",".join(p["domain_groups"]),
                "process_name":         random.choice(p["normal_processes"]),
                "privilege_changed":    False,
                "new_group_added":      "",
                "failed_logins":        random.randint(0, 1),
                "is_weekend":           is_weekend,
                "is_service_account":   False,
                "simultaneous_session": False,
                "scenario":             "normal"
            })

    return pd.DataFrame(records)

# ─── Generate live attack scenarios ──────────────────────────────────────────
def generate_live_events():
    base = datetime(2026, 2, 1)
    events = []

    # A — Late login — LOW (normal)
    events.append({
        "timestamp": (base + timedelta(hours=11, minutes=5)).isoformat(),
        "user": "nouba@insomea.com", "hour": 11.08,
        "country": "Tunisia", "auth_method": "mfa", "resources_accessed": 3,
        "ip_address": "10.0.1.101", "ip_reputation_score": 0,
        "ip_type": "internal", "ip_blacklisted": False,
        "workstation": "WS-NOUBA01", "domain_groups": "Finance,Users",
        "process_name": "chrome.exe", "privilege_changed": False,
        "new_group_added": "", "failed_logins": 0, "is_weekend": False,
        "is_service_account": False, "simultaneous_session": False,
        "scenario": "A_late_login"
    })

    # B — Critical attack — CRITICAL (credential theft + brute force)
    events.append({
        "timestamp": (base + timedelta(hours=3, minutes=17)).isoformat(),
        "user": "nouba@insomea.com", "hour": 3.28,
        "country": "Russia", "auth_method": "password", "resources_accessed": 23,
        "ip_address": "185.234.72.19", "ip_reputation_score": 95,
        "ip_type": "C2", "ip_blacklisted": True,
        "workstation": "UNKNOWN-RU-PC", "domain_groups": "Finance,Users,Domain Admins",
        "process_name": "svc_update.exe", "privilege_changed": True,
        "new_group_added": "Domain Admins", "failed_logins": 12, "is_weekend": True,
        "is_service_account": False, "simultaneous_session": True,
        "scenario": "B_critical_attack"
    })

    # C — New country — LOW (business trip)
    events.append({
        "timestamp": (base + timedelta(hours=9, minutes=20)).isoformat(),
        "user": "ahmed@insomea.com", "hour": 9.33,
        "country": "France", "auth_method": "mfa", "resources_accessed": 4,
        "ip_address": "92.184.64.12", "ip_reputation_score": 5,
        "ip_type": "clean", "ip_blacklisted": False,
        "workstation": "WS-AHMED01", "domain_groups": "IT,Users",
        "process_name": "chrome.exe", "privilege_changed": False,
        "new_group_added": "", "failed_logins": 0, "is_weekend": True,
        "is_service_account": False, "simultaneous_session": False,
        "scenario": "C_new_country"
    })

    # D — Lateral movement — HIGH (Pass-the-Hash on DC)
    events.append({
        "timestamp": (base + timedelta(hours=2, minutes=45)).isoformat(),
        "user": "karim@insomea.com", "hour": 2.75,
        "country": "Tunisia", "auth_method": "mfa", "resources_accessed": 40,
        "ip_address": "10.0.1.301", "ip_reputation_score": 0,
        "ip_type": "internal", "ip_blacklisted": False,
        "workstation": "WS-DC01", "domain_groups": "Network,Users,Domain Admins",
        "process_name": "mimikatz.exe", "privilege_changed": True,
        "new_group_added": "Domain Admins", "failed_logins": 0, "is_weekend": False,
        "is_service_account": False, "simultaneous_session": True,
        "scenario": "D_lateral_movement"
    })

    # E — VM spike — HIGH (the Insomea real incident)
    events.append({
        "timestamp": (base + timedelta(hours=2, minutes=5)).isoformat(),
        "user": "sarra@insomea.com", "hour": 2.08,
        "country": "Tunisia", "auth_method": "sso", "resources_accessed": 47,
        "ip_address": "104.218.63.72", "ip_reputation_score": 45,
        "ip_type": "vpn", "ip_blacklisted": False,
        "workstation": "UNKNOWN-SCRIPT", "domain_groups": "Management,Users",
        "process_name": "az_deploy_bot.exe", "privilege_changed": False,
        "new_group_added": "", "failed_logins": 0, "is_weekend": True,
        "is_service_account": True, "simultaneous_session": False,
        "scenario": "E_vm_spike"
    })

    return pd.DataFrame(events)

# ─── Main ─────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("Generating 30-day baseline (normal behaviour)...")
    baseline = generate_baseline(days=30)
    baseline.to_csv("data/baseline_30days.csv", index=False)
    print(f"  Baseline: {len(baseline)} normal events → data/baseline_30days.csv")

    print("\nGenerating live events...")
    live = generate_live_events()
    live.to_csv("data/live_events.csv", index=False)
    print(f"  Live events: {len(live)} saved → data/live_events.csv")
    print("\nScenarios injected:")
    for _, row in live.iterrows():
        print(f"  [{row['scenario']}] user={row['user']} ip={row['ip_address']} "
              f"country={row['country']} workstation={row['workstation']} "
              f"privilege_changed={row['privilege_changed']}")
    print("\nStep 1 complete.")

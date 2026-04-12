import subprocess
import json
import re
import time
import datetime
import os
import pandas as pd
import numpy as np
from pathlib import Path
import joblib

# ─── CONFIGURATION ────────────────────────────────────────────────────────────
VM_IP      = "192.168.56.101"
VM_USER    = os.environ.get("VM_USER", "Administrator")
VM_PASS    = os.environ.get("VM_PASS") or input("VM password: ")
OUTPUT_DIR = Path("./vm_logs")
OUTPUT_DIR.mkdir(exist_ok=True)

# Baseline normale par user (pour calculer les ratios)
USER_BASELINE = {
    "Administrator": {
        "normal_hour": 9,
        "avg_resources": 2.5,
        "avg_failed": 0.1,
        "known_ips": ["192.168.56.101", "10.0.2.15"],
        "known_devices": ["AIOPS-VM"],
        "normal_processes": ["explorer.exe", "chrome.exe", "powershell.exe", "svchost.exe"],
        "normal_groups": ["Administrators"],
        "weekend_rate": 0.02,
    }
}

# ─── COLLECTE LOGS DEPUIS LA VM ───────────────────────────────────────────────
def collect_windows_events(event_id: int, max_events: int = 100) -> list:
    """Collecte les événements Windows depuis la VM via PowerShell remoting."""
    ps_script = f"""
    $password = ConvertTo-SecureString '{VM_PASS}' -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential('{VM_USER}', $password)
    $session = New-PSSession -ComputerName {VM_IP} -Credential $cred

    Invoke-Command -Session $session -ScriptBlock {{
        Get-WinEvent -FilterHashtable @{{LogName='Security'; Id={event_id}}} `
        -MaxEvents {max_events} -ErrorAction SilentlyContinue |
        Select-Object TimeCreated, Id, Message |
        ConvertTo-Json -Depth 3
    }}
    Remove-PSSession $session
    """
    result = subprocess.run(
        ["powershell", "-Command", ps_script],
        capture_output=True, text=True, timeout=60
    )
    if result.returncode != 0 or not result.stdout.strip():
        return []
    try:
        raw = json.loads(result.stdout)
        return raw if isinstance(raw, list) else [raw]
    except json.JSONDecodeError:
        return []


def collect_sysmon_events(event_id: int, max_events: int = 100) -> list:
    """Collecte les événements Sysmon depuis la VM."""
    ps_script = f"""
    $password = ConvertTo-SecureString '{VM_PASS}' -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential('{VM_USER}', $password)
    $session = New-PSSession -ComputerName {VM_IP} -Credential $cred

    Invoke-Command -Session $session -ScriptBlock {{
        Get-WinEvent -FilterHashtable @{{LogName='Microsoft-Windows-Sysmon/Operational'; Id={event_id}}} `
        -MaxEvents {max_events} -ErrorAction SilentlyContinue |
        Select-Object TimeCreated, Id, Message |
        ConvertTo-Json -Depth 3
    }}
    Remove-PSSession $session
    """
    result = subprocess.run(
        ["powershell", "-Command", ps_script],
        capture_output=True, text=True, timeout=60
    )
    if result.returncode != 0 or not result.stdout.strip():
        return []
    try:
        raw = json.loads(result.stdout)
        return raw if isinstance(raw, list) else [raw]
    except json.JSONDecodeError:
        return []


# ─── MAPPING WINDOWS EVENTS → 15 FEATURES ISOLATION FOREST ───────────────────
def extract_features(user: str = "Administrator") -> dict:
    """Extrait les 15 features exactes de ton Isolation Forest depuis les vrais logs."""
    baseline = USER_BASELINE.get(user, USER_BASELINE["Administrator"])
    now = datetime.datetime.now()

    # ── 1. hour_zscore ──────────────────────────────────────────────────────
    login_events = collect_windows_events(4624, max_events=10)
    current_hour = now.hour
    normal_hour  = baseline["normal_hour"]
    hour_zscore  = abs(current_hour - normal_hour) / 2.0

    # ── 2. weekend_anomaly ──────────────────────────────────────────────────
    is_weekend      = now.weekday() >= 5
    weekend_anomaly = 1 if (is_weekend and baseline["weekend_rate"] < 0.05) else 0

    # ── 3. failed_login_ratio ───────────────────────────────────────────────
    failed_events      = collect_windows_events(4625, max_events=50)
    failed_count       = len(failed_events)
    failed_login_ratio = failed_count / max(baseline["avg_failed"], 0.1)

    # ── 4. login_volume_ratio ───────────────────────────────────────────────
    success_events     = collect_windows_events(4624, max_events=50)
    login_count        = len(success_events)
    login_volume_ratio = login_count / max(baseline["avg_resources"], 1)

    # ── 5. lateral_movement ─────────────────────────────────────────────────
    lateral_events   = collect_windows_events(4648, max_events=50)
    lateral_movement = len(lateral_events) / max(baseline["avg_resources"], 1)

    # ── 6. auth_downgrade ───────────────────────────────────────────────────
    auth_downgrade = 0
    for ev in login_events:
        msg = str(ev.get("Message", ""))
        if "NTLM" in msg and "Kerberos" not in msg:
            auth_downgrade = 1
            break

    # ── 7. new_device ───────────────────────────────────────────────────────
    # Parse the "Workstation Name" field from Windows Event 4624 messages.
    # Old logic was inverted: it fired if any known device was absent from a
    # single event message, which is nearly always true.
    # Correct logic: extract the actual workstation from this event and check
    # if it is absent from the baseline. "-" means not provided (network logon).
    new_device = 0
    for ev in login_events:
        msg = str(ev.get("Message", ""))
        ws_match = re.search(r"Workstation Name:\s*(\S+)", msg)
        if ws_match:
            ws_name = ws_match.group(1)
            if ws_name != "-" and ws_name not in baseline["known_devices"]:
                new_device = 1
                break

    # ── 8. unknown_ip ───────────────────────────────────────────────────────
    unknown_ip = 0
    for ev in login_events:
        msg = str(ev.get("Message", ""))
        for known_ip in baseline["known_ips"]:
            if known_ip not in msg:
                unknown_ip = 1
                break

    # ── 9. new_country ──────────────────────────────────────────────────────
    new_country = unknown_ip

    # ── 10. ip_reputation & 11. ip_blacklisted ──────────────────────────────
    BLACKLIST = ["185.234", "91.108", "45.142", "194.165"]
    ip_reputation  = 0.0
    ip_blacklisted = 0
    for ev in login_events:
        msg = str(ev.get("Message", ""))
        for bad_ip in BLACKLIST:
            if bad_ip in msg:
                ip_reputation  = 0.95
                ip_blacklisted = 1
                break

    # ── 12. simultaneous_ip ─────────────────────────────────────────────────
    # LIMITATION: True simultaneous-session detection requires correlating
    # Event 4624 (logon) with Event 4634/4647 (logoff) timestamps to find
    # overlapping sessions. That is not reliably possible from a snapshot of
    # recent events alone because logoff events are often missing or delayed.
    # Proxy heuristic: >3 successful logins in the collection window suggests
    # rapid re-authentication from multiple sources, which is a weak but
    # tractable signal. This will produce false positives for shared/service
    # accounts and false negatives for long-running overlapping sessions.
    simultaneous_ip = 1 if login_count > 3 else 0

    # ── 13. privilege_change ────────────────────────────────────────────────
    priv_events      = collect_windows_events(4728, max_events=20)
    privilege_change = 1 if len(priv_events) > 0 else 0

    # ── 14. new_domain_group ────────────────────────────────────────────────
    group_events     = collect_windows_events(4732, max_events=20)
    new_domain_group = 1 if len(group_events) > 0 else 0

    # ── 15. malicious_process ───────────────────────────────────────────────
    process_events    = collect_sysmon_events(1, max_events=50)
    malicious_process = 0
    for ev in process_events:
        msg = str(ev.get("Message", ""))
        is_normal = any(p.lower() in msg.lower() for p in baseline["normal_processes"])
        if not is_normal and any(x in msg.lower() for x in [
            "mimikatz", "meterpreter", "cobalt", "psexec",
            "wce.exe", "fgdump", "pwdump", "gsecdump"
        ]):
            malicious_process = 1
            break

    return {
        "timestamp":          now.isoformat(),
        "user":               user,
        "hour_zscore":        round(hour_zscore, 3),
        "new_country":        new_country,
        "auth_downgrade":     auth_downgrade,
        "weekend_anomaly":    weekend_anomaly,
        "login_volume_ratio": round(login_volume_ratio, 3),
        "lateral_movement":   round(lateral_movement, 3),
        "failed_login_ratio": round(failed_login_ratio, 3),
        "new_device":         new_device,
        "unknown_ip":         unknown_ip,
        "ip_reputation":      ip_reputation,
        "ip_blacklisted":     ip_blacklisted,
        "simultaneous_ip":    simultaneous_ip,
        "privilege_change":   privilege_change,
        "new_domain_group":   new_domain_group,
        "malicious_process":  malicious_process,
    }


# ─── SCORING ISOLATION FOREST ─────────────────────────────────────────────────
FEATURE_COLS = [
    "hour_zscore", "new_country", "auth_downgrade", "weekend_anomaly",
    "login_volume_ratio", "lateral_movement", "failed_login_ratio",
    "new_device", "unknown_ip", "ip_reputation", "ip_blacklisted",
    "simultaneous_ip", "privilege_change", "new_domain_group", "malicious_process"
]

def score_with_isolation_forest(features: dict) -> float:
    """Passe les features dans ton Isolation Forest existant."""
    try:
        model, train_min, train_max = joblib.load("models/aiops_agent.pkl")

        df = pd.DataFrame([features])[FEATURE_COLS]

        raw_score  = model.score_samples(df.values)[0]
        normalized = float(np.clip(
            1 - (raw_score - train_min) / (train_max - train_min + 1e-9),
            0, 1
        ))

        return round(normalized, 3)

    except FileNotFoundError:
        print("  [WARN] Modèle introuvable — lance step4_train_and_score.py d'abord")
        return 0.0
    except Exception as e:
        print(f"  [ERROR] Scoring error: {e}")
        return 0.0


def get_severity(score: float) -> str:
    """Convertit le score en niveau de sévérité."""
    if score >= 0.85:
        return "🔴 CRITICAL"
    elif score >= 0.65:
        return "🟠 HIGH"
    elif score >= 0.45:
        return "🟡 MEDIUM"
    else:
        return "🟢 LOW"


# ─── BOUCLE PRINCIPALE ────────────────────────────────────────────────────────
def run_collection_loop(interval_seconds: int = 30):
    """Collecte les logs, score avec Isolation Forest, affiche les alertes."""
    print("=" * 60)
    print("  AIOps VM Attack Detector — Insomea PFE 2026")
    print("  by Nouba Raouafi")
    print("=" * 60)
    print(f"  VM IP     : {VM_IP}")
    print(f"  Intervalle: {interval_seconds}s")
    print("=" * 60)

    all_results = []

    while True:
        print(f"\n[{datetime.datetime.now().strftime('%H:%M:%S')}] Collecte en cours...")

        features = extract_features(user="Administrator")
        score    = score_with_isolation_forest(features)
        severity = get_severity(score)

        print(f"  Score    : {score}")
        print(f"  Sévérité : {severity}")
        print(f"  Features :")
        for col in FEATURE_COLS:
            print(f"    {col:<22} = {features[col]}")

        features["anomaly_score"] = score
        features["severity"]      = severity
        all_results.append(features)

        df = pd.DataFrame(all_results)
        df.to_csv(OUTPUT_DIR / "vm_attack_results.csv", index=False)
        print(f"  💾 Sauvegardé → vm_logs/vm_attack_results.csv")

        if score >= 0.85:
            print(f"\n  🚨 ALERTE CRITIQUE DÉTECTÉE ! 🚨")
            print(f"  Score: {score} — Attaque probable en cours !")

        print(f"\n  💤 Prochaine collecte dans {interval_seconds}s...")
        time.sleep(interval_seconds)


# ─── ENTRY POINT ──────────────────────────────────────────────────────────────
if __name__ == "__main__":
    run_collection_loop(interval_seconds=30)
"""
Step 6 — Root Cause Analysis (UPGRADED v2)
Now includes IP reputation context and domain escalation analysis
Nouba — ESPRIT / Insomea PFE 2026
"""

import sys, pandas as pd
import json
import os
from datetime import datetime
sys.stdout.reconfigure(encoding='utf-8')

os.makedirs("data", exist_ok=True)

ATTACK_PATTERNS = {
    "credential_theft": {
        "pattern": "Credential theft + brute force",
        "mitre":   "T1110 — Brute Force / T1078 — Valid Accounts",
        "detail":  "Classic account takeover via stolen credentials and MFA bypass.",
        "triggers": ["failed_login_ratio", "auth_downgrade", "new_country", "unknown_ip", "ip_blacklisted"]
    },
    "lateral_movement": {
        "pattern": "Lateral movement — Pass-the-Hash",
        "mitre":   "T1550.002 — Pass the Hash / T1021 — Remote Services",
        "detail":  "Attacker uses stolen NTLM hash to authenticate without password across multiple systems.",
        "triggers": ["lateral_movement", "privilege_change", "malicious_process", "new_domain_group"]
    },
    "vm_spike": {
        "pattern": "Automated resource abuse — cryptomining/DDoS",
        "mitre":   "T1578 — Modify Cloud Compute Infrastructure / T1496 — Resource Hijacking",
        "detail":  "Compromised account used to deploy massive cloud resources for cryptomining or DDoS.",
        "triggers": ["login_volume_ratio", "lateral_movement", "weekend_anomaly", "simultaneous_ip"]
    },
    "suspicious": {
        "pattern": "Suspicious behaviour — multiple weak signals",
        "mitre":   "T1078 — Valid Accounts",
        "detail":  "No single dominant pattern but combination of weak signals indicates suspicious activity.",
        "triggers": []
    }
}

SIGNAL_EXPLANATIONS = {
    "hour_zscore":        ("Unusual login hour",          "Attacker operating from different timezone or running automated script"),
    "new_country":        ("Login from new country",       "Stolen credentials used remotely or account accessed from abroad"),
    "auth_downgrade":     ("Authentication downgraded",    "Attacker bypassed MFA — possible AiTM proxy, SIM swap, or stolen session token"),
    "weekend_anomaly":    ("First weekend login",          "Attacker unaware of victim's schedule or automated bot running 24/7"),
    "login_volume_ratio": ("Abnormal login/resource volume","Automated script or compromised account used by multiple attackers"),
    "lateral_movement":   ("Lateral movement detected",    "Post-compromise reconnaissance — attacker mapping internal infrastructure"),
    "failed_login_ratio": ("Excessive failed logins",      "Automated brute-force or credential stuffing attack"),
    "new_device":         ("Unknown workstation",          "Attacker using their own machine — different from victim's usual device"),
    "unknown_ip":         ("Unknown IP address",           "Login from IP never seen in user's 60-day history"),
    "ip_reputation":      ("High IP reputation score",     "Source IP is known malicious, flagged in threat intelligence databases"),
    "ip_blacklisted":     ("IP address blacklisted",       "Source IP is on global blacklists — C2 server, botnet node, or Tor exit"),
    "simultaneous_ip":    ("Simultaneous active session",  "Two sessions active at same time — impossible unless account is compromised"),
    "privilege_change":   ("Privilege escalation",         "Account added to privileged group — classic post-compromise persistence technique"),
    "new_domain_group":   ("New domain group membership",  "User added to group they never belonged to — unauthorized privilege change"),
    "malicious_process":  ("Malicious process detected",   "Process name associated with attack tools (Mimikatz, exploit frameworks, etc.)"),
}

def detect_pattern(row):
    # All thresholds apply to normalized feature values from features.csv.
    # lateral_movement  = int(workstation not in known_ws) * (resources / avg_resources)
    # login_volume_ratio = resources / avg_resources
    #
    # LATERAL_MOVEMENT_THRESHOLD = 3:
    #   E_lateral_movement: 40 resources / avg≈12 → ratio≈3.3 (just above threshold)
    #   Chosen so normal heavy users (SOC: avg 20) don't trigger on a single busy day.
    #
    # VM_SPIKE_RATIO_THRESHOLD = 5, VM_SPIKE_LATERAL_THRESHOLD = 10:
    #   D_vm_spike: 47 resources / avg≈2 → ratio≈23 (well above both thresholds)
    #   Dual condition prevents false positives from high-volume users on known machines.
    LATERAL_MOVEMENT_THRESHOLD  = 3   # >3× baseline on an unknown workstation
    VM_SPIKE_RATIO_THRESHOLD    = 5   # >5× baseline resource volume
    VM_SPIKE_LATERAL_THRESHOLD  = 10  # >10× baseline on unknown workstation

    if row.get("ip_blacklisted", 0) and row.get("auth_downgrade", 0):
        return "credential_theft"
    if row.get("malicious_process", 0) or (row.get("privilege_change", 0) and row.get("lateral_movement", 0) > LATERAL_MOVEMENT_THRESHOLD):
        return "lateral_movement"
    if row.get("login_volume_ratio", 0) > VM_SPIKE_RATIO_THRESHOLD and row.get("lateral_movement", 0) > VM_SPIKE_LATERAL_THRESHOLD:
        return "vm_spike"
    return "suspicious"

def generate_rca(row, features_row, live_row):
    pattern_key = detect_pattern(features_row)
    pattern     = ATTACK_PATTERNS[pattern_key]

    fired = []
    for sig, (label, reason) in SIGNAL_EXPLANATIONS.items():
        val = features_row.get(sig, 0)
        if val and float(val) > 0.05:
            fired.append((sig, label, reason, float(val)))

    fired.sort(key=lambda x: -x[3])

    # IP context (ip_address is available in scored_results via features.csv)
    ip_context = ""
    if features_row.get("ip_blacklisted", 0):
        ip_context = f"SOURCE IP {row.get('ip_address','?')} IS BLACKLISTED — known C2/botnet node"
    elif features_row.get("ip_reputation", 0) > 0.4:
        ip_context = f"SOURCE IP {row.get('ip_address','?')} has HIGH reputation score — VPN or suspicious"
    elif features_row.get("unknown_ip", 0):
        ip_context = f"SOURCE IP {row.get('ip_address','?')} never seen in user's 60-day history"

    # Domain context (new_group_added and process_name are raw event fields — use live_row)
    domain_context = ""
    if features_row.get("privilege_change", 0):
        domain_context = f"PRIVILEGE ESCALATION: account added to '{live_row.get('new_group_added','Domain Admins')}'"
    if features_row.get("malicious_process", 0):
        proc = live_row.get("process_name", "unknown")
        domain_context += f" | MALICIOUS PROCESS: {proc} detected"

    actions = build_actions(pattern_key, features_row, row, live_row)

    return {
        "user":           row.get("user"),
        "ip_address":     row.get("ip_address"),
        "workstation":    row.get("workstation"),
        "score":          row.get("anomaly_score"),
        "severity":       row.get("severity"),
        "scenario":       row.get("scenario"),
        "pattern":        pattern["pattern"],
        "mitre":          pattern["mitre"],
        "detail":         pattern["detail"],
        "ip_context":     ip_context,
        "domain_context": domain_context,
        "signals_fired":  len(fired),
        "causal_chain":   [(label, reason, val) for sig, label, reason, val in fired],
        "actions":        actions
    }

def build_actions(pattern_key, features_row, event_row, live_row):
    base = [
        "Suspend the user account pending investigation",
        "Notify SOC Tier-1 analyst within 5 minutes",
    ]
    if features_row.get("ip_blacklisted", 0):
        base.append(f"Block source IP {event_row.get('ip_address','?')} on all interfaces immediately")
    if features_row.get("simultaneous_ip", 0):
        base.append("Revoke ALL active sessions and refresh tokens")
    if features_row.get("privilege_change", 0):
        base.append(f"Remove account from '{live_row.get('new_group_added','Domain Admins')}' immediately")
        base.append("Audit all actions taken while account had elevated privileges")
    if features_row.get("malicious_process", 0):
        base.append(f"Kill process {live_row.get('process_name','?')} on {event_row.get('workstation','?')}")
        base.append("Run full malware scan on the affected workstation")
    if features_row.get("lateral_movement", 0) > 5:
        base.append("Audit all resources accessed in the last hour from this account")
        base.append("Check for data exfiltration: outbound traffic spike")
    base += [
        "Contact user via secondary channel (phone) to verify login",
        "Preserve all logs for forensic analysis — do not rotate for 90 days",
        "Open incident ticket and assign to security team",
        "Add event to analyst feedback → model retraining queue",
    ]
    return base

if __name__ == "__main__":
    print("Running Root Cause Analysis engine (v2)...")
    print("-" * 60)

    results     = pd.read_csv("data/scored_results.csv")
    features    = pd.read_csv("data/features.csv")
    live_events = pd.read_csv("data/live_events.csv")
    alerts      = results[results["anomaly_score"] >= 0.4]

    rca_results = []
    lines = []
    lines.append("=" * 65)
    lines.append("  AIOps Platform v2 — Root Cause Analysis Report")
    lines.append(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("=" * 65)

    for idx, alert_row in alerts.iterrows():
        feat_row = features[features["scenario"] == alert_row["scenario"]].iloc[0].to_dict()
        live_row = live_events[live_events["scenario"] == alert_row["scenario"]].iloc[0].to_dict()
        rca      = generate_rca(alert_row.to_dict(), feat_row, live_row)
        rca_results.append(rca)

        lines.append(f"\n{'─'*65}")
        lines.append(f"  USER      : {rca['user']}")
        lines.append(f"  IP        : {rca['ip_address']}  |  WORKSTATION: {rca['workstation']}")
        lines.append(f"  SCORE     : {rca['score']}  |  SEVERITY: {rca['severity']}")
        lines.append(f"  SCENARIO  : {rca['scenario']}")
        lines.append(f"\n  ATTACK PATTERN: {rca['pattern']}")
        lines.append(f"  MITRE ATT&CK  : {rca['mitre']}")
        lines.append(f"  Detail        : {rca['detail']}")
        if rca["ip_context"]:
            lines.append(f"\n  ⚠ IP CONTEXT   : {rca['ip_context']}")
        if rca["domain_context"]:
            lines.append(f"  ⚠ DOMAIN       : {rca['domain_context']}")
        lines.append(f"\n  CAUSAL CHAIN ({rca['signals_fired']} signals fired)")
        for i, (label, reason, val) in enumerate(rca["causal_chain"], 1):
            lines.append(f"  Step {i} — {label}")
            lines.append(f"           → {reason}  (value: {val:.2f})")
        lines.append(f"\n  RECOMMENDED ACTIONS")
        for i, action in enumerate(rca["actions"], 1):
            lines.append(f"  {i:2}. {action}")

    lines.append(f"\n{'='*65}")
    lines.append(f"  Total alerts analysed : {len(rca_results)}")
    lines.append(f"  RCA report saved      : data/rca_report.json")
    lines.append("=" * 65)

    report_text = "\n".join(lines)
    print(report_text)

    with open("data/rca_report.txt", "w", encoding="utf-8") as f:
        f.write(report_text)

    with open("data/rca_report.json", "w", encoding="utf-8") as f:
        json.dump(rca_results, f, indent=2, default=str)

    print("\nStep 6 complete.")
    print("  data/rca_report.json — machine-readable for dashboard")
    print("  data/rca_report.txt  — human-readable for SOC analyst")

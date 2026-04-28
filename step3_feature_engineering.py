"""
Step 3 — Feature Engineering (UPGRADED v2)
15 signals: 8 original + 4 IP signals + 3 domain signals
Nouba — ESPRIT / Insomea PFE 2026
"""

import sys, pandas as pd
import numpy as np
import os
from pathlib import Path
sys.stdout.reconfigure(encoding='utf-8')

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

def compute_features(live_df, personas_df):
    persona_map = personas_df.set_index("user").to_dict("index")
    rows = []

    for _, event in live_df.iterrows():
        user    = event["user"]
        if user not in persona_map:
            continue
        p       = persona_map[user]

        std_h   = p["std_hour"] if p["std_hour"] > 0 else 0.1
        std_r   = p["std_resources"] if p["std_resources"] > 0 else 0.1
        std_f   = p["std_failed_logins"] if p["std_failed_logins"] > 0 else 0.1
        std_l   = p["std_logins_per_day"] if p["std_logins_per_day"] > 0 else 0.1

        known_ips = p["known_ips"].split("|")
        known_ws  = p["known_workstations"].split("|")
        norm_grps = set(p["normal_groups"].split("|"))
        norm_proc = p["normal_processes"].split("|")

        # ── Original 8 signals ───────────────────────────────────────────────
        hour_zscore        = abs(event["hour"] - p["avg_hour"]) / std_h
        new_country        = int(event["country"] != p["top_country"])
        auth_downgrade     = int(event["auth_method"] != p["top_auth"])
        weekend_anomaly    = int(event["is_weekend"] and p["weekend_rate"] < 0.05)
        login_volume_ratio = event["resources_accessed"] / max(p["avg_resources"], 1)
        # z-score of resource access: how many std deviations above baseline
        lateral_movement   = (event["resources_accessed"] - p["avg_resources"]) / max(std_r, 0.1)
        failed_login_ratio = event["failed_logins"] / max(p["avg_failed_logins"], 0.1)
        new_device         = int(event["workstation"] not in known_ws)

        # ── IP signals (4 new) ───────────────────────────────────────────────
        unknown_ip         = int(event["ip_address"] not in known_ips)
        ip_reputation      = event["ip_reputation_score"] / 100.0
        ip_blacklisted     = int(event["ip_blacklisted"])
        simultaneous_ip    = int(event["simultaneous_session"])

        # ── Domain signals (3 new) ───────────────────────────────────────────
        privilege_change   = int(event["privilege_changed"])
        new_domain_group   = int(bool(event["new_group_added"]) and
                                 event["new_group_added"] not in norm_grps)
        malicious_process  = int(event["process_name"] not in norm_proc and
                                 event["process_name"] not in
                                 ["chrome.exe","outlook.exe","teams.exe","word.exe","excel.exe"])

        rows.append({
            "scenario":           event["scenario"],
            "user":               user,
            "ip_address":         event["ip_address"],
            "workstation":        event["workstation"],
            # Original 8
            "hour_zscore":        round(hour_zscore, 2),
            "new_country":        new_country,
            "auth_downgrade":     auth_downgrade,
            "weekend_anomaly":    weekend_anomaly,
            "login_volume_ratio": round(login_volume_ratio, 2),
            "lateral_movement":   round(lateral_movement, 2),
            "failed_login_ratio": round(failed_login_ratio, 2),
            "new_device":         new_device,
            # IP signals
            "unknown_ip":         unknown_ip,
            "ip_reputation":      round(ip_reputation, 2),
            "ip_blacklisted":     ip_blacklisted,
            "simultaneous_ip":    simultaneous_ip,
            # Domain signals
            "privilege_change":   privilege_change,
            "new_domain_group":   new_domain_group,
            "malicious_process":  malicious_process,
        })

    return pd.DataFrame(rows)

if __name__ == "__main__":
    print("Loading live events and personas...")
    live     = pd.read_csv(DATA_DIR / "live_events.csv")
    personas = pd.read_csv(DATA_DIR / "personas.csv")

    print("Computing 15 deviation signals for each event...\n")
    features = compute_features(live, personas)
    features.to_csv(DATA_DIR / "features.csv", index=False)

    print("── Feature Matrix (15 signals) ─────────────────────────────────────────────────────────")
    print(f"{'Scenario':<22} {'HrZ':>5} {'NewC':>5} {'AuthD':>5} {'Wknd':>5} {'Dev':>5} "
          f"{'Lat':>5} {'Fail':>5} {'UnkIP':>6} {'IPRep':>6} {'IPBlk':>6} "
          f"{'SimIP':>6} {'Priv':>5} {'Grp':>5} {'Proc':>5}")
    print("-" * 115)
    for _, r in features.iterrows():
        flag = " ← ANOMALY" if any([
            r["ip_blacklisted"], r["privilege_change"],
            r["malicious_process"], r["hour_zscore"] > 5
        ]) else ""
        print(f"{r['scenario']:<22} {r['hour_zscore']:>5.1f} {r['new_country']:>5} "
              f"{r['auth_downgrade']:>5} {r['weekend_anomaly']:>5} {r['new_device']:>5} "
              f"{r['lateral_movement']:>5.1f} {r['failed_login_ratio']:>5.1f} "
              f"{r['unknown_ip']:>6} {r['ip_reputation']:>6.2f} {r['ip_blacklisted']:>6} "
              f"{r['simultaneous_ip']:>6} {r['privilege_change']:>5} "
              f"{r['new_domain_group']:>5} {r['malicious_process']:>5}{flag}")

    print(f"\nFeatures saved → data/features.csv")
    print("Step 3 complete.")

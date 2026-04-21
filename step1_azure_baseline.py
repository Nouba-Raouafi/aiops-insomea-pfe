"""
Step 1 — Azure Baseline Builder
Builds real user baselines from Azure AD sign-in logs
Replaces synthetic data with real Insomea/BEYON TRAINING data
Nouba Raouafi — ESPRIT / Insomea PFE 2026
"""

import json
import pandas as pd
import numpy as np
from pathlib import Path
from datetime import datetime
from collections import defaultdict

# ─── CONFIGURATION ────────────────────────────────────────────────
AZURE_LOGS_DIR = Path("./azure_logs")
OUTPUT_DIR     = Path("./data")
OUTPUT_DIR.mkdir(exist_ok=True)

# ─── CHARGE LES LOGS ──────────────────────────────────────────────
def load_all_logs():
    all_events = []
    for file in AZURE_LOGS_DIR.glob("*.json"):
        print(f"  → Loading {file.name}")
        with open(file, encoding="utf-8") as f:
            try:
                data = json.load(f)
                if isinstance(data, list):
                    all_events.extend(data)
                elif isinstance(data, dict) and "value" in data:
                    all_events.extend(data["value"])
            except Exception as e:
                print(f"  [WARN] {file.name}: {e}")
    return all_events

# ─── CONSTRUIT LA BASELINE PAR USER ───────────────────────────────
def build_user_baselines(events):
    user_data = defaultdict(lambda: {
        "hours": [], "countries": set(), "ips": set(),
        "apps": set(), "auth_methods": set(),
        "failed": 0, "success": 0, "devices": set()
    })

    for ev in events:
        user = ev.get("userPrincipalName", "")
        if not user or user == "":
            continue

        u = user_data[user]

        # Heure
        ts = ev.get("createdDateTime", "")
        if ts:
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                u["hours"].append(dt.hour)
                # Weekend check
                if dt.weekday() >= 5:
                    u.setdefault("weekend_logins", 0)
                    u["weekend_logins"] = u.get("weekend_logins", 0) + 1
            except:
                pass

        # Status
        status = ev.get("status", {})
        if status.get("errorCode", 0) == 0:
            u["success"] += 1
        else:
            u["failed"] += 1

        # Location
        loc = ev.get("location", {})
        country = loc.get("countryOrRegion", "")
        if country:
            u["countries"].add(country)

        # IP
        ip = ev.get("ipAddress", "")
        if ip:
            u["ips"].add(ip)

        # App
        app = ev.get("appDisplayName", "")
        if app:
            u["apps"].add(app)

        # Auth
        auth = ev.get("authenticationProtocol", "") or ev.get("clientAppUsed", "")
        if auth:
            u["auth_methods"].add(auth)

        # Device
        device = ev.get("deviceDetail", {})
        device_id = device.get("deviceId", "")
        if device_id:
            u["devices"].add(device_id)

    return user_data

# ─── GÉNÈRE LE FICHIER BASELINE ───────────────────────────────────
def generate_baseline_csv(user_data):
    records = []
    for user, data in user_data.items():
        hours = data["hours"]
        if not hours:
            continue

        total = data["success"] + data["failed"]
        weekend_rate = data.get("weekend_logins", 0) / max(total, 1)

        records.append({
            "user":              user,
            "avg_hour":          round(np.mean(hours), 2),
            "std_hour":          round(np.std(hours), 2) if len(hours) > 1 else 1.0,
            "top_country":       list(data["countries"])[0] if data["countries"] else "TN",
            "all_countries":     "|".join(data["countries"]),
            "top_auth":          list(data["auth_methods"])[0] if data["auth_methods"] else "Modern",
            "avg_resources":     round(len(data["apps"]) / max(total / 10, 1), 2),
            "avg_failed_logins": round(data["failed"] / max(total / 10, 1), 2),
            "known_ips":         "|".join(list(data["ips"])[:5]),
            "known_devices":     "|".join(list(data["devices"])[:5]),
            "normal_groups":     "Users",
            "weekend_rate":      round(weekend_rate, 3),
            "total_logins":      total,
            "top_workstation":   "Azure-Device",
        })

    df = pd.DataFrame(records)
    df.to_csv(OUTPUT_DIR / "personas.csv", index=False)
    print(f"  ✅ Baseline saved → data/personas.csv ({len(df)} users)")
    return df

# ─── GÉNÈRE LES ÉVÉNEMENTS POUR L'ENTRAÎNEMENT ────────────────────
def generate_training_events(events, user_baselines):
    """Crée les features pour ré-entraîner l'Isolation Forest."""
    records = []
    baseline_dict = user_baselines.set_index("user").to_dict("index")

    for ev in events:
        user = ev.get("userPrincipalName", "")
        if not user or user not in baseline_dict:
            continue

        baseline = baseline_dict[user]

        # Heure
        ts = ev.get("createdDateTime", "")
        current_hour = 9
        is_weekend = 0
        if ts:
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                current_hour = dt.hour
                is_weekend = 1 if dt.weekday() >= 5 else 0
            except:
                pass

        avg_hour = baseline.get("avg_hour", 9)
        std_hour = max(baseline.get("std_hour", 1), 1)
        hour_zscore =0.0
        # Status
        status = ev.get("status", {})
        is_failed = 1 if status.get("errorCode", 0) != 0 else 0

        # Location
        loc = ev.get("location", {})
        country = loc.get("countryOrRegion", "")
        known_countries = baseline.get("all_countries", "TN")
        new_country = 0 if country in known_countries else 1

        # IP
        ip = ev.get("ipAddress", "")
        known_ips = baseline.get("known_ips", "")
        unknown_ip = 0 if ip in known_ips else 1

        # Auth
        auth = ev.get("authenticationProtocol", "") or ev.get("clientAppUsed", "")
        top_auth = baseline.get("top_auth", "Modern")
        auth_downgrade = 1 if ("Legacy" in str(auth) or "Basic" in str(auth)) else 0

        # Weekend
        weekend_rate = baseline.get("weekend_rate", 0.02)
        weekend_anomaly = 1 if (is_weekend and weekend_rate < 0.05) else 0

        records.append({
            "user":               user,
            "timestamp":          ts,
            "hour_zscore":        round(min(hour_zscore, 15.0), 3),
            "new_country":        new_country,
            "auth_downgrade":     auth_downgrade,
            "weekend_anomaly":    weekend_anomaly,
            "login_volume_ratio": 0.0,
            "lateral_movement":   0.0,
            "failed_login_ratio": 0.0,
            "new_device":         0,
            "unknown_ip":         0,
            "ip_reputation":      0.0,
            "ip_blacklisted":     0,
            "simultaneous_ip":    0,
            "privilege_change":   0,
            "new_domain_group":   0,
            "malicious_process":  0,
            "ip_address":         ip,
            "country":            country,
            "app":                ev.get("appDisplayName", ""),
            "status":             "failed" if is_failed else "success",
        })

    df = pd.DataFrame(records)
    df.to_csv(OUTPUT_DIR / "azure_training_events.csv", index=False)
    print(f"  ✅ Training events → data/azure_training_events.csv ({len(df)} events)")
    return df

# ─── MAIN ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 60)
    print("  AIOps Azure Baseline Builder — Insomea PFE 2026")
    print("=" * 60)

    print("\n[1] Loading Azure logs...")
    events = load_all_logs()
    print(f"  Total events: {len(events)}")

    print("\n[2] Building user baselines...")
    user_data = build_user_baselines(events)
    print(f"  Users found: {len(user_data)}")

    print("\n[3] Generating baseline CSV...")
    baselines = generate_baseline_csv(user_data)

    print("\n[4] Generating training events...")
    training_df = generate_training_events(events, baselines)

    print("\n[5] Baseline summary:")
    print(f"  Users with baseline : {len(baselines)}")
    print(f"  Training events     : {len(training_df)}")
    print(f"  Countries detected  : {training_df['country'].nunique()}")
    print(f"  Apps accessed       : {training_df['app'].nunique()}")
    print(f"  Failed logins       : {training_df['failed_login_ratio'].sum():.0f}")

    print("\n✅ Baseline ready — run step2_azure_train.py next!")
    print("=" * 60)